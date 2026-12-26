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
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import __version__

log = logging.getLogger("freetg.updater")

GITHUB_REPO = "br1ckzzz/freetg"
LATEST_RELEASE_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases"
AUTO_UPDATE_INITIAL_DELAY_MS = 45_000
AUTO_UPDATE_INTERVAL_MS = 6 * 3600 * 1000  # 6 hours

_VER_RE = re.compile(r"^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$", re.IGNORECASE)
_SHA256_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")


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


def verify_file_sha256(path: Path, expected_hex: str) -> bool:
    exp = (expected_hex or "").strip().lower()
    if len(exp) != 64 or not path.is_file():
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


def download_and_verify_update(
    info: UpdateInfo,
    dest_dir: Path,
    *,
    timeout: float = 45.0,
) -> Tuple[Optional[Path], Optional[str]]:
    """Download the release .exe into dest_dir and verify SHA256SUMS.txt if published."""
    if not info.download_url or info.download_url == info.html_url:
        return None, "В релизе не найден прямой файл FreeTG.exe для скачивания."

    dest_dir.mkdir(parents=True, exist_ok=True)
    target_path = dest_dir / f"FreeTG-{info.version}.exe.new"
    headers = {"User-Agent": f"FreeTG/{__version__}"}

    expected_sha: Optional[str] = None
    if info.checksums_url:
        try:
            req_sum = urllib.request.Request(info.checksums_url, headers=headers)
            with urllib.request.urlopen(req_sum, timeout=10.0) as resp:
                sums_text = resp.read().decode("utf-8", errors="replace")
            sums = parse_sha256sums(sums_text)
            expected_sha = sums.get(info.asset_name.lower()) or sums.get("freetg.exe")
            if not expected_sha:
                return None, "В SHA256SUMS.txt отсутствует запись для FreeTG.exe."
        except Exception as exc:
            return None, f"Не удалось загрузить SHA256SUMS.txt: {exc}"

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
        return None, f"Ошибка загрузки обновления: {exc}"

    if expected_sha and not verify_file_sha256(target_path, expected_sha):
        try:
            target_path.unlink()
        except OSError:
            pass
        return None, "Проверка контрольной суммы SHA-256 не пройдена — скачанный файл удалён."

    return target_path, None


def schedule_windows_self_replace(
    new_exe: Path,
    current_exe: Path,
    *,
    parent_pid: Optional[int] = None,
) -> Tuple[bool, Optional[str]]:
    """Spawn a detached Windows helper that swaps FreeTG.exe after current PID exits."""
    if sys.platform != "win32":
        return False, "Автозамена бинарного файла поддерживается только на Windows."
    if not new_exe.is_file():
        return False, "Новый файл обновления не найден."

    pid = int(parent_pid or os.getpid())
    bak_exe = current_exe.with_suffix(".exe.old")
    bat_path = Path(tempfile.gettempdir()) / f"freetg_update_{pid}.cmd"
    # Use chcp 65001 + UTF-8 so Cyrillic and arbitrary Unicode folder names work cleanly in cmd.exe
    script = (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        "setlocal\r\n"
        f'set "PID={pid}"\r\n'
        f'set "SRC={new_exe}"\r\n'
        f'set "DST={current_exe}"\r\n'
        f'set "BAK={bak_exe}"\r\n'
        "set /a WAITS=0\r\n"
        ":waitloop\r\n"
        'tasklist /FI "PID eq %PID%" 2>nul | find "%PID%" >nul\r\n'
        "if not errorlevel 1 (\r\n"
        "  set /a WAITS+=1\r\n"
        "  if %WAITS% LSS 40 (\r\n"
        "    ping -n 2 127.0.0.1 >nul\r\n"
        "    goto waitloop\r\n"
        "  )\r\n"
        ")\r\n"
        "set /a TRIES=0\r\n"
        ":swaploop\r\n"
        'if exist "%BAK%" del /f /q "%BAK%" >nul 2>&1\r\n'
        'if exist "%DST%" move /y "%DST%" "%BAK%" >nul 2>&1\r\n'
        'move /y "%SRC%" "%DST%" >nul 2>&1\r\n'
        'if not exist "%DST%" (\r\n'
        "  set /a TRIES+=1\r\n"
        "  if %TRIES% LSS 6 (\r\n"
        "    ping -n 2 127.0.0.1 >nul\r\n"
        "    goto swaploop\r\n"
        "  )\r\n"
        ")\r\n"
        'if exist "%DST%" (\r\n'
        '  start "" "%DST%"\r\n'
        '  if exist "%BAK%" del /f /q "%BAK%" >nul 2>&1\r\n'
        ") else (\r\n"
        '  if exist "%BAK%" move /y "%BAK%" "%DST%" >nul 2>&1\r\n'
        ")\r\n"
        'del /f /q "%~f0" >nul 2>&1\r\n'
    )
    try:
        bat_path.write_text(script, encoding="utf-8")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
        subprocess.Popen(
            ["cmd.exe", "/c", str(bat_path)],
            creationflags=flags,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        return True, None
    except Exception as exc:
        return False, f"Не удалось запустить скрипт обновления: {exc}"
