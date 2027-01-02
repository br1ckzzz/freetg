"""Anonymous GitHub Releases update checker, SHA-256 verifier, and self-updater for FreeTG."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import __version__
from .app_config import APP_DIR

log = logging.getLogger("freetg.updater")

GITHUB_REPO = "br1ckzzz/freetg"
LATEST_RELEASE_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases"
RELEASE_DOWNLOAD_URL_PREFIX = f"https://github.com/{GITHUB_REPO}/releases/download/"
_RELEASE_DOWNLOAD_PATH_PREFIX = f"/{GITHUB_REPO}/releases/download/"
AUTO_UPDATE_INITIAL_DELAY_MS = 45_000
AUTO_UPDATE_INTERVAL_MS = 6 * 3600 * 1000  # 6 hours

_VER_RE = re.compile(r"^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")
_PYI_STRIP_ENV_VARS = frozenset({
    "_MEIPASS2",
    "TCL_LIBRARY",
    "TK_LIBRARY",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYINSTALLER_RESET_ENVIRONMENT",
})


@dataclass(frozen=True)
class UpdateInfo:
    tag: str
    version: str
    html_url: str
    download_url: str
    notes_summary: str
    published_at: str
    checksums_url: str = ""
    asset_name: str = "FreeTG.exe"


def parse_version(raw: str) -> Tuple[int, int, int, int]:
    """Parse version string into (major, minor, patch, is_stable) for comparison."""
    s = (raw or "").strip()
    if not s:
        return (0, 0, 0, 0)
    m = _VER_RE.match(s)
    if not m:
        return (0, 0, 0, 0)
    major = int(m.group(1))
    minor = int(m.group(2) or 0)
    patch = int(m.group(3) or 0)
    tail = (m.group(4) or "").strip()
    is_stable = 0 if tail else 1
    return (major, minor, patch, is_stable)


def is_newer_version(latest_tag: str, current_version: str = __version__) -> bool:
    """Return True if latest_tag strictly supersedes current_version."""
    latest = parse_version(latest_tag)
    if latest == (0, 0, 0, 0):
        return False
    return latest > parse_version(current_version)


def _summarize_notes(body: str, *, max_lines: int = 6, max_chars: int = 420) -> str:
    lines = []
    for raw_line in (body or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("### Проверка целостности"):
            if line.startswith("### Проверка целостности"):
                break
            continue
        line = re.sub(r"^#{1,6}\s*", "", line)
        line = line.replace("**", "").replace("`", "")
        lines.append(line)
        if len(lines) >= max_lines:
            break
    summary = "\n".join(lines)
    if len(summary) > max_chars:
        summary = summary[: max_chars - 1].rstrip() + "…"
    return summary or "Доступен новый релиз на GitHub."


def parse_release_payload(
    data: Any, current_version: str = __version__
) -> Optional[UpdateInfo]:
    """Parse a GitHub Release JSON dict and return UpdateInfo if newer than current_version."""
    if not isinstance(data, dict) or data.get("draft"):
        return None
    tag = str(data.get("tag_name") or data.get("name") or "").strip()
    if not tag or not is_newer_version(tag, current_version):
        return None

    html_url = str(data.get("html_url") or RELEASES_PAGE_URL).strip()
    download_url = html_url
    checksums_url = ""
    asset_name = "FreeTG.exe"
    assets = data.get("assets")
    if isinstance(assets, list):
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            raw_name = str(asset.get("name") or "").strip()
            name = raw_name.lower()
            url = str(asset.get("browser_download_url") or "").strip()
            if not url:
                continue
            if name in ("sha256sums.txt", "sha256sums"):
                checksums_url = url
            elif name == "freetg.exe" or (name.endswith(".exe") and download_url == html_url):
                download_url = url
                asset_name = raw_name

    clean_ver = tag.lstrip("vV").strip()
    return UpdateInfo(
        tag=tag,
        version=clean_ver,
        html_url=html_url,
        download_url=download_url,
        notes_summary=_summarize_notes(str(data.get("body") or "")),
        published_at=str(data.get("published_at") or "").strip(),
        checksums_url=checksums_url,
        asset_name=asset_name,
    )


def parse_sha256sums(raw_text: str) -> Dict[str, str]:
    """Parse standard SHA256SUMS.txt content into {filename_lower: sha256_hex_lower}."""
    result: Dict[str, str] = {}
    for line in (raw_text or "").splitlines():
        m = _SHA256_LINE_RE.match(line)
        if m:
            digest = m.group(1).lower()
            fname = os.path.basename(m.group(2).strip().replace("\\", "/")).lower()
            if fname:
                result[fname] = digest
    return result


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def is_allowed_release_download_url(url: str) -> bool:
    """Strictly validate that url points to an official HTTPS GitHub Release asset with no traversal."""
    if not isinstance(url, str) or not url or url != url.strip():
        return False
    if any(ch in url for ch in ("\r", "\n", "\t", " ", "\\", "\x00")):
        return False
    if not url.startswith(RELEASE_DOWNLOAD_URL_PREFIX):
        return False
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != "github.com":
        return False
    if parsed.query or parsed.fragment:
        return False
    raw_path = parsed.path
    if not raw_path.startswith(_RELEASE_DOWNLOAD_PATH_PREFIX):
        return False
    decoded_path = urllib.parse.unquote(raw_path)
    if not decoded_path.startswith(_RELEASE_DOWNLOAD_PATH_PREFIX):
        return False
    if any(tok in decoded_path for tok in ("\\", "\x00", "\r", "\n")):
        return False
    # Reject encoded slash/backslash tricks (e.g. %2f, %5c) that change segment layout
    raw_rel = raw_path[len(_RELEASE_DOWNLOAD_PATH_PREFIX):]
    dec_rel = decoded_path[len(_RELEASE_DOWNLOAD_PATH_PREFIX):]
    raw_segs = raw_rel.split("/")
    dec_segs = dec_rel.split("/")
    if len(raw_segs) < 2 or len(raw_segs) != len(dec_segs):
        return False
    for seg in (*raw_segs, *dec_segs):
        if not seg or seg in (".", "..") or ".." in seg:
            return False
    return True


def verify_file_sha256(path: Path, expected_hex: str) -> bool:
    exp = (expected_hex or "").strip().lower()
    if not _SHA256_HEX_RE.match(exp) or not path.is_file():
        return False
    return compute_file_sha256(path) == exp


def check_for_update_sync(
    current_version: str = __version__,
    *,
    timeout: float = 6.0,
) -> Tuple[Optional[UpdateInfo], Optional[str]]:
    """Query GitHub latest release anonymously; returns (UpdateInfo | None, error | None)."""
    req = urllib.request.Request(
        LATEST_RELEASE_API_URL,
        headers={
            "User-Agent": f"FreeTG/{current_version}",
            "Accept": "application/vnd.github+json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        return parse_release_payload(payload, current_version=current_version), None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, None
        return None, f"GitHub HTTP {exc.code}"
    except Exception as exc:
        log.debug("Update check failed: %r", exc)
        return None, str(exc)


def download_and_verify_update_with_sha(
    info: UpdateInfo,
    dest_dir: Path,
    *,
    timeout: float = 45.0,
) -> Tuple[Optional[Path], Optional[str], Optional[str]]:
    """Download the release .exe into dest_dir and unconditionally verify SHA256SUMS.txt."""
    if not info.download_url or info.download_url == info.html_url:
        return None, None, "В релизе не найден прямой файл FreeTG.exe для скачивания."
    if not is_allowed_release_download_url(info.download_url):
        return (
            None,
            None,
            "Недопустимый URL загрузки обновления: разрешены только официальные HTTPS-ссылки GitHub Releases.",
        )

    if not info.checksums_url or not info.checksums_url.strip():
        return (
            None,
            None,
            "В релизе отсутствует обязательный файл контрольных сумм SHA256SUMS.txt — обновление отклонено.",
        )
    if not is_allowed_release_download_url(info.checksums_url):
        return (
            None,
            None,
            "Недопустимый URL файла SHA256SUMS.txt: разрешены только официальные HTTPS-ссылки GitHub Releases.",
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    target_path = dest_dir / f"FreeTG-{info.version}.exe.new"
    headers = {"User-Agent": f"FreeTG/{__version__}"}

    try:
        req_sum = urllib.request.Request(info.checksums_url, headers=headers)
        with urllib.request.urlopen(req_sum, timeout=10.0) as resp:
            sums_text = resp.read().decode("utf-8", errors="replace")
        sums = parse_sha256sums(sums_text)
        expected_sha = (sums.get(info.asset_name.lower()) or sums.get("freetg.exe") or "").strip().lower()
        if not expected_sha or not _SHA256_HEX_RE.match(expected_sha):
            return None, None, "В SHA256SUMS.txt отсутствует корректная запись SHA-256 для FreeTG.exe."
    except Exception as exc:
        return None, None, f"Не удалось загрузить SHA256SUMS.txt: {exc}"

    try:
        req_bin = urllib.request.Request(info.download_url, headers=headers)
        with urllib.request.urlopen(req_bin, timeout=timeout) as resp, target_path.open("wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                out.write(chunk)
    except Exception as exc:
        try:
            if target_path.exists():
                target_path.unlink()
        except OSError:
            pass
        return None, None, f"Ошибка загрузки обновления: {exc}"

    if not verify_file_sha256(target_path, expected_sha):
        try:
            target_path.unlink()
        except OSError:
            pass
        return None, None, "Проверка контрольной суммы SHA-256 не пройдена — скачанный файл удалён."

    return target_path, expected_sha, None


def download_and_verify_update(
    info: UpdateInfo,
    dest_dir: Path,
    *,
    timeout: float = 45.0,
) -> Tuple[Optional[Path], Optional[str]]:
    """Download the release .exe into dest_dir and unconditionally verify SHA256SUMS.txt."""
    path, _sha, err = download_and_verify_update_with_sha(info, dest_dir, timeout=timeout)
    return path, err


def cleanup_stale_update_artifacts(exe_path: Optional[Path] = None) -> None:
    """Remove leftover .old / .new / temporary updater scripts after a successful update."""
    dirs_to_scan = []
    if exe_path is not None:
        dirs_to_scan.append(exe_path.resolve().parent)
    elif getattr(sys, "frozen", False) and sys.executable:
        dirs_to_scan.append(Path(sys.executable).resolve().parent)

    for folder in dirs_to_scan:
        if not folder.is_dir():
            continue
        for pattern in ("*.exe.old", "FreeTG-*.exe.new"):
            for item in folder.glob(pattern):
                try:
                    item.unlink()
                except OSError:
                    pass

    script_dirs = [APP_DIR, Path(tempfile.gettempdir())]
    for script_dir in script_dirs:
        if not script_dir.is_dir():
            continue
        for pattern in ("freetg_update_*.cmd", "freetg_update_*.ps1"):
            for item in script_dir.glob(pattern):
                try:
                    # Only remove stale updater scripts older than 60s so an active one isn't touched
                    if (os.path.getmtime(item) + 60.0) < time.time():
                        item.unlink()
                except OSError:
                    pass


def _ps_single_quote(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


def _is_pyinstaller_mei_path(entry: str, target_mei_norm: str, temp_norm: str) -> bool:
    cleaned = entry.strip()
    if not cleaned:
        return False
    norm = os.path.normcase(os.path.normpath(cleaned))
    if target_mei_norm and (norm == target_mei_norm or norm.startswith(target_mei_norm + os.sep)):
        return True
    parts = [p for p in re.split(r"[\\/]+", norm) if p]
    for idx, part in enumerate(parts):
        if part.startswith("_mei"):
            if part[4:].isdigit():
                return True
            if temp_norm and (norm == temp_norm or norm.startswith(temp_norm + os.sep)):
                return True
            if idx > 0 and parts[idx - 1] in ("temp", "tmp"):
                return True
    return False


def _clean_pyinstaller_env(
    base_env: Optional[Dict[str, str]] = None,
    *,
    meipass: Optional[str] = None,
) -> Dict[str, str]:
    """Return an environment stripped of PyInstaller onefile vars and _MEI* PATH entries."""
    env: Dict[str, str] = dict(os.environ if base_env is None else base_env)
    for key in list(env.keys()):
        ku = key.upper()
        if ku in _PYI_STRIP_ENV_VARS or ku.startswith("_PYI_"):
            env.pop(key, None)

    target_mei = meipass if meipass is not None else getattr(sys, "_MEIPASS", None)
    target_mei_norm = os.path.normcase(os.path.normpath(str(target_mei))) if target_mei else ""
    temp_dir = tempfile.gettempdir()
    temp_norm = os.path.normcase(os.path.normpath(temp_dir)) if temp_dir else ""

    for key in list(env.keys()):
        if key.upper() == "PATH":
            raw_path = env[key]
            kept = [
                entry
                for entry in raw_path.split(os.pathsep)
                if not _is_pyinstaller_mei_path(entry, target_mei_norm, temp_norm)
            ]
            env[key] = os.pathsep.join(kept)

    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    return env


def schedule_windows_self_replace(
    new_exe: Path,
    current_exe: Path,
    *,
    expected_sha256: Optional[str] = None,
    parent_pid: Optional[int] = None,
    relaunch: bool = True,
) -> Tuple[bool, Optional[str]]:
    """Spawn an invisible PowerShell helper in APP_DIR that verifies SHA-256, swaps FreeTG.exe, and cleans up."""
    if sys.platform != "win32":
        return False, "Автозамена бинарного файла поддерживается только на Windows."
    if not new_exe.is_file():
        return False, "Новый файл обновления не найден."

    if expected_sha256 is not None:
        exp_sha = expected_sha256.strip().lower()
        if not _SHA256_HEX_RE.match(exp_sha):
            return False, "Некорректная ожидаемая контрольная сумма SHA-256."
        if not verify_file_sha256(new_exe, exp_sha):
            return False, "Проверка контрольной суммы SHA-256 не пройдена перед заменой файла."
    else:
        exp_sha = compute_file_sha256(new_exe)

    cur_pid = int(parent_pid or os.getpid())
    # In PyInstaller --onefile, os.getppid() is the bootloader process holding FreeTG.exe open
    wait_pids = [cur_pid]
    if parent_pid is None and getattr(sys, "frozen", False):
        ppid = os.getppid()
        if ppid and ppid != cur_pid:
            wait_pids.append(int(ppid))

    bak_exe = current_exe.with_suffix(".exe.old")
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return False, f"Не удалось создать каталог обновления {APP_DIR}: {exc}"
    ps1_path = APP_DIR / f"freetg_update_{cur_pid}.ps1"
    pids_literal = ", ".join(str(p) for p in wait_pids)
    relaunch_block = (
        "  $env:_MEIPASS2 = $null\r\n"
        "  $env:_PYI_APPLICATION_HOME_DIR = $null\r\n"
        "  $env:_PYI_PARENT_PROCESS_LEVEL = $null\r\n"
        "  $env:_PYI_ARCHIVE_FILE = $null\r\n"
        "  $env:TCL_LIBRARY = $null\r\n"
        "  $env:TK_LIBRARY = $null\r\n"
        "  $env:PYTHONHOME = $null\r\n"
        "  $env:PYTHONPATH = $null\r\n"
        "  $env:PYINSTALLER_RESET_ENVIRONMENT = '1'\r\n"
        "  $dstHashOk = $false\r\n"
        "  try {\r\n"
        "    $dstHashOk = ((Get-FileHash -Algorithm SHA256 -LiteralPath $dst -ErrorAction Stop).Hash.ToLowerInvariant() -eq $ExpectedSha)\r\n"
        "  } catch {\r\n"
        "    $dstHashOk = $false\r\n"
        "  }\r\n"
        "  if ($dstHashOk) {\r\n"
        '    Start-Process -FilePath $dst -WorkingDirectory (Split-Path -Parent $dst)\r\n'
        "  }\r\n"
        if relaunch
        else ""
    )

    script = (
        "$ErrorActionPreference = 'SilentlyContinue'\r\n"
        f"$pids = @({pids_literal})\r\n"
        f"$NewExe = {_ps_single_quote(str(new_exe.resolve()))}\r\n"
        "$src = $NewExe\r\n"
        f"$dst = {_ps_single_quote(str(current_exe.resolve()))}\r\n"
        f"$bak = {_ps_single_quote(str(bak_exe.resolve()))}\r\n"
        f"$ExpectedSha = {_ps_single_quote(exp_sha)}\r\n"
        "\r\n"
        "for ($w = 0; $w -lt 60; $w++) {\r\n"
        "  $alive = $false\r\n"
        "  foreach ($id in $pids) {\r\n"
        "    if (Get-Process -Id $id -ErrorAction SilentlyContinue) { $alive = $true; break }\r\n"
        "  }\r\n"
        "  if (-not $alive) { break }\r\n"
        "  Start-Sleep -Milliseconds 300\r\n"
        "}\r\n"
        "Start-Sleep -Milliseconds 250\r\n"
        "\r\n"
        "$shaOk = $false\r\n"
        "try {\r\n"
        "  $shaOk = ((Get-FileHash -Algorithm SHA256 -LiteralPath $NewExe -ErrorAction Stop).Hash.ToLowerInvariant() -eq $ExpectedSha)\r\n"
        "} catch {\r\n"
        "  try {\r\n"
        "    $shaOk = ((Get-FileHash -Algorithm SHA256 -Path $NewExe -ErrorAction Stop).Hash.ToLowerInvariant() -eq $ExpectedSha)\r\n"
        "  } catch {\r\n"
        "    $shaOk = $false\r\n"
        "  }\r\n"
        "}\r\n"
        "if (-not $shaOk) {\r\n"
        "  Remove-Item -LiteralPath $NewExe -Force -ErrorAction SilentlyContinue\r\n"
        "  Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue\r\n"
        "  exit 1\r\n"
        "}\r\n"
        "\r\n"
        "$swapped = $false\r\n"
        "for ($t = 0; $t -lt 20; $t++) {\r\n"
        "  if (Test-Path -LiteralPath $bak) {\r\n"
        "    Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue\r\n"
        "  }\r\n"
        "  if (Test-Path -LiteralPath $dst) {\r\n"
        "    try {\r\n"
        "      Move-Item -LiteralPath $dst -Destination $bak -Force -ErrorAction Stop\r\n"
        "    } catch {\r\n"
        "      Start-Sleep -Milliseconds 400\r\n"
        "      continue\r\n"
        "    }\r\n"
        "  }\r\n"
        "  try {\r\n"
        "    Move-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop\r\n"
        "    $swapped = $true\r\n"
        "    break\r\n"
        "  } catch {\r\n"
        "    if ((Test-Path -LiteralPath $bak) -and (-not (Test-Path -LiteralPath $dst))) {\r\n"
        "      Move-Item -LiteralPath $bak -Destination $dst -Force -ErrorAction SilentlyContinue\r\n"
        "    }\r\n"
        "    Start-Sleep -Milliseconds 400\r\n"
        "  }\r\n"
        "}\r\n"
        "\r\n"
        "if ($swapped -and (Test-Path -LiteralPath $dst)) {\r\n"
        "  for ($d = 0; $d -lt 10; $d++) {\r\n"
        "    if (-not (Test-Path -LiteralPath $bak)) { break }\r\n"
        "    Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue\r\n"
        "    Start-Sleep -Milliseconds 250\r\n"
        "  }\r\n"
        f"{relaunch_block}"
        "} elseif ((Test-Path -LiteralPath $bak) -and (-not (Test-Path -LiteralPath $dst))) {\r\n"
        "  Move-Item -LiteralPath $bak -Destination $dst -Force -ErrorAction SilentlyContinue\r\n"
        "}\r\n"
        "Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue\r\n"
    )
    try:
        # Write UTF-8 with BOM so Windows PowerShell 5.1 reads Cyrillic/Unicode paths cleanly
        with ps1_path.open("w", encoding="utf-8-sig", newline="") as fh:
            fh.write(script)
        # IMPORTANT: Do NOT combine CREATE_NO_WINDOW with DETACHED_PROCESS (Windows ignores
        # CREATE_NO_WINDOW and spawns a visible Windows Terminal console when both are set).
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle", "Hidden",
                "-ExecutionPolicy", "Bypass",
                "-File", str(ps1_path),
            ],
            env=_clean_pyinstaller_env(),
            creationflags=flags,
            startupinfo=si,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        return True, None
    except Exception as exc:
        return False, f"Не удалось запустить скрипт обновления: {exc}"
