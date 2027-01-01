"""Embedded zapret2 (winws2 + Lua) DPI desync manager with safe coexistence & cleanup."""

from __future__ import annotations

import atexit
import ctypes
import hashlib
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

if sys.platform == "win32":
    import ctypes.wintypes as wintypes
else:
    wintypes = None  # type: ignore[assignment]

from .app_config import APP_DIR, ensure_dirs, parse_worker_domains, resource_path, sanitize_worker_domain
from .carousel import CF_ANYCAST_IPS, get_public_cf_domains

log = logging.getLogger("freetg.desync")

TG_WEB_BYPASS_DOMAINS: Tuple[str, ...] = (
    "telegram.org",
    "webappinternal.telegram.org",
    "t.me",
    "telegra.ph",
    "cdn-telegram.org",
    "telesco.pe",
)

_CF_BASE_IPS: Tuple[str, ...] = CF_ANYCAST_IPS

_WINWS2_FILES: Tuple[str, ...] = (
    "winws2.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "cygwin1.dll",
    "lua/zapret-lib.lua",
    "lua/zapret-antidpi.lua",
    "tls_clienthello_www_sferum_ru.bin",
    "tls_clienthello_sochi_park.bin",
    "stun2.bin",
)

_WINWS1_FILES: Tuple[str, ...] = (
    "winws.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "cygwin1.dll",
    "stun2.bin",
    "tls_clienthello_www_sferum_ru.bin",
)

SIDECAR_SHA256: Dict[str, str] = {
    "WinDivert.dll": "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    "WinDivert64.sys": "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    "cygwin1.dll": "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
    "stun2.bin": "b7c2497496039c541f7337ac8536813f0a1cf52363ab2faa5213b7816d458813",
    "tls_clienthello_sochi_park.bin": "ad552922acfe029521da884ea29f4bb28bb6bdcee9b1a70b46adbfd266c11d4d",
    "tls_clienthello_www_sferum_ru.bin": "e6dd8d724eecc6a7340bf64e2ebec81c60bc4e078c6f702b4b6ba9bf184180ad",
    "winws.exe": "affb4f69d2ea302a7abccd5325d81826e140ddae014f1e070bc4a6c0dd555188",
    "winws2.exe": "9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa",
    "lua/zapret-antidpi.lua": "e4e07321921e8f28d2e93844d51674eddff19901d04f8f659ae06d589edd7ce7",
    "lua/zapret-lib.lua": "d6c0c18c94723f918b4d8ae377b13e6f2399e2fcc2d54d5a1d7ba0bf6e174852",
}

ZAPRET2_PROFILE_ORDER: Tuple[str, ...] = (
    "z2_md5_disorder",
    "z2_tlsmod_zero4",
    "z2_hostfakesplit",
    "z2_autottl_fakedsplit",
    "z2_disorder_only",
)

ZAPRET2_PROFILE_LABELS: Dict[str, str] = {
    "z2_md5_disorder": "md5 + multidisorder",
    "z2_tlsmod_zero4": "zero4 + tls_mod + multidisorder (без md5)",
    "z2_hostfakesplit": "hostfakesplit + sochi_park (EXP)",
    "z2_autottl_fakedsplit": "autottl + fakedsplit",
    "z2_disorder_only": "multidisorder (без фейков, для роутера/NAT)",
}

ZAPRET2_PROFILES: Dict[str, Tuple[str, ...]] = {
    "z2_md5_disorder": (
        "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6",
        "--lua-desync=multidisorder:pos=1,midsld",
    ),
    "z2_tlsmod_zero4": (
        "--lua-desync=fake:blob=zero4:tcp_ts=-600000:repeats=4",
        "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ts=-600000:repeats=4",
        "--lua-desync=multidisorder:pos=1,midsld",
    ),
    "z2_hostfakesplit": (
        "--lua-desync=fake:blob=tls_sochi_park:tcp_ts=-600000:repeats=4",
        "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:ip_id=zero",
    ),
    "z2_autottl_fakedsplit": (
        "--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20:tcp_md5",
        "--lua-desync=fakedsplit:pos=1,midsld:ip_autottl=-2,3-20:tcp_md5",
    ),
    "z2_disorder_only": (
        "--lua-desync=multidisorder:pos=1,midsld",
    ),
}

WINWS_RUNTIME_DIR = APP_DIR / "winws_bin"
WINWS_PID_FILE = WINWS_RUNTIME_DIR / "winws.pid"
WINWS_STOP_FILE = WINWS_RUNTIME_DIR / "stop.signal"
WINWS_ARGS_JSON = WINWS_RUNTIME_DIR / "winws_args.json"
WINWS_WATCHDOG_PS1 = WINWS_RUNTIME_DIR / "run_winws_watchdog.ps1"

_WINWS_EXE_NAMES = frozenset({"winws.exe", "winws2.exe"})
_TH32CS_SNAPPROCESS = 0x00000002
_WAIT_TIMEOUT = 0x00000102
_STILL_ACTIVE = 259
_SEE_MASK_NOCLOSEPROCESS = 0x00000040
_SEE_MASK_FLAG_NO_UI = 0x00000400

_WATCHDOG_SCRIPT = r"""param(
    [int]$ParentPid,
    [string]$RuntimeDir,
    [string]$ExeName,
    [string]$PidFile,
    [string]$StopFile,
    [string]$ArgsJsonPath
)
$ErrorActionPreference = 'SilentlyContinue'
$exePath = Join-Path $RuntimeDir $ExeName

# Kill any stale own winws/winws2 left running from our runtime directory
Get-CimInstance Win32_Process -Filter "Name='winws.exe' OR Name='winws2.exe'" | ForEach-Object {
    if ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($RuntimeDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
}

$rawArgs = @(Get-Content -Raw -Encoding UTF8 $ArgsJsonPath | ConvertFrom-Json)
$quotedArgs = ($rawArgs | ForEach-Object {
    $s = [string]$_
    if ($s -match '[\s"]') { '"' + $s.Replace('"', '\"') + '"' } else { $s }
}) -join ' '
if (Test-Path $StopFile) { Remove-Item -Force $StopFile -ErrorAction SilentlyContinue }
if (Test-Path $PidFile) { Remove-Item -Force $PidFile -ErrorAction SilentlyContinue }

$proc = Start-Process -FilePath $exePath -ArgumentList $quotedArgs -WorkingDirectory $RuntimeDir -WindowStyle Hidden -PassThru
if (-not $proc) { exit 1 }
[System.IO.File]::WriteAllText($PidFile, [string]$proc.Id)

try {
    while (-not $proc.HasExited) {
        if (Test-Path $StopFile) { break }
        $parent = Get-Process -Id $ParentPid -ErrorAction SilentlyContinue
        if (-not $parent) { break }
        Start-Sleep -Milliseconds 350
        $proc.Refresh()
    }
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    $others = @(Get-CimInstance Win32_Process -Filter "Name='winws.exe' OR Name='winws2.exe'" | Where-Object {
        $_.ProcessId -ne $proc.Id
    })
    if ($others.Count -eq 0) {
        & sc.exe stop WinDivert 2>&1 | Out-Null
    }
    Remove-Item -Force $PidFile -ErrorAction SilentlyContinue
    Remove-Item -Force $StopFile -ErrorAction SilentlyContinue
}
"""


if sys.platform == "win32" and wintypes is not None:
    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]


    class _SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]
else:
    _PROCESSENTRY32W = None  # type: ignore[assignment,misc]
    _SHELLEXECUTEINFOW = None  # type: ignore[assignment,misc]


def is_user_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _list_matching_pids(names: frozenset[str]) -> List[Tuple[int, str]]:
    """Return (pid, exe_name_lower) for running Windows processes matching names."""
    if sys.platform != "win32":
        return []
    kernel32 = ctypes.windll.kernel32
    snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if snap == ctypes.c_void_p(-1).value or not snap:
        return []
    matches: List[Tuple[int, str]] = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            exe = entry.szExeFile.lower()
            if exe in names:
                matches.append((int(entry.th32ProcessID), exe))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return matches


def _list_winws_pids() -> List[int]:
    """Return PIDs of all running winws.exe and winws2.exe processes."""
    return [pid for pid, _ in _list_matching_pids(_WINWS_EXE_NAMES)]


def check_winws_environment() -> List[str]:
    """Check Windows runtime conditions that commonly break WinDivert/zapret2."""
    if sys.platform != "win32":
        return []
    warnings: List[str] = []
    if not str(WINWS_RUNTIME_DIR).isascii():
        warnings.append(
            f"Путь '{WINWS_RUNTIME_DIR}' содержит кириллицу/не-ASCII — используйте --portable в C:\\FreeTG"
        )
    conflicts = sorted({exe for _, exe in _list_matching_pids(frozenset({"adguardsvc.exe", "goodbyedpi.exe"}))})
    if conflicts:
        warnings.append(f"Конфликтующий процесс: {', '.join(conflicts)}")

    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        res = subprocess.run(
            ["netsh", "interface", "tcp", "show", "global"],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="ignore",
            creationflags=flags,
            timeout=1.5,
        )
        for line in res.stdout.splitlines():
            low = line.lower()
            if "timestamp" in low or "временн" in low:
                if "disabled" in low or "отключ" in low:
                    warnings.append("TCP timestamps отключены (профили tcp_ts могут не работать)")
                break
    except Exception:
        pass

    if not _list_winws_pids():
        try:
            res = subprocess.run(
                ["sc.exe", "query", "WinDivert"],
                capture_output=True,
                text=True,
                errors="ignore",
                creationflags=flags,
                timeout=1.5,
            )
            if "RUNNING" in res.stdout or "STOP_PENDING" in res.stdout:
                warnings.append("Зависшая служба WinDivert без winws/winws2")
        except Exception:
            pass
    return warnings


def _quote_arg(arg: str) -> str:
    if not arg or any(ch in arg for ch in (" ", "\t", '"')):
        return '"' + arg.replace('"', '\\"') + '"'
    return arg


def _build_desync_domains(worker_domain: str, *, include_tg_web: bool = False) -> List[str]:
    """Build targeted domain list (never bare 'co.uk' TLD) for zapret hostlist."""
    domains: List[str] = ["workers.dev", "web.telegram.org"]
    seen = set(domains)
    for dom in get_public_cf_domains():
        low = dom.strip().lower()
        if low and low not in seen:
            seen.add(low)
            domains.append(low)
    for clean_dom in parse_worker_domains(worker_domain):
        low = clean_dom.lower()
        if not any(low == d or low.endswith("." + d) for d in domains):
            seen.add(low)
            domains.append(low)
    if include_tg_web:
        for web_dom in TG_WEB_BYPASS_DOMAINS:
            if web_dom not in seen:
                seen.add(web_dom)
                domains.append(web_dom)
    return domains


def _write_cf_lists(
    worker_domain: str,
    target_dir: Path,
    *,
    include_tg_web: bool = False,
) -> Tuple[Path, Path]:
    """Write cf_ipset.txt and cf_domains.txt inside target_dir for relative Cygwin-safe paths."""
    target_dir.mkdir(parents=True, exist_ok=True)
    ips: List[str] = list(_CF_BASE_IPS)
    seen_ips = set(ips)
    for dom in parse_worker_domains(worker_domain):
        try:
            for info in socket.getaddrinfo(dom, 443, family=socket.AF_INET):
                ip = info[4][0]
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    ips.append(ip)
        except OSError:
            pass
    ipset_path = target_dir / "cf_ipset.txt"
    ipset_path.write_text("\n".join(ips) + "\n", encoding="ascii")

    domains = _build_desync_domains(worker_domain, include_tg_web=include_tg_web)
    domains_path = target_dir / "cf_domains.txt"
    domains_path.write_text("\n".join(domains) + "\n", encoding="ascii")
    return ipset_path, domains_path


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def verify_sidecars(
    engine: str = "zapret2",
    src_dir: Optional[Path] = None,
) -> Tuple[bool, Optional[str]]:
    """Verify bundled zapret sidecar binaries and Lua modules against pinned SHA-256."""
    base = src_dir if src_dir is not None else resource_path("assets/winws")
    required = _WINWS1_FILES if engine == "zapret1" else _WINWS2_FILES
    missing = [name for name in required if not (base / name).exists()]
    if missing:
        return False, f"Отсутствуют файлы встроенного {engine}: {', '.join(missing)}"
    mismatched: List[str] = []
    for name in required:
        expected = SIDECAR_SHA256.get(name)
        if not expected:
            continue
        file_path = base / name
        actual = _sha256_file(file_path)
        if actual != expected and sys.platform != "win32" and name.endswith(".lua"):
            # Git checks out text .lua files with LF on POSIX while SIDECAR_SHA256 pins Windows CRLF bytes.
            raw = file_path.read_bytes()
            actual_crlf = hashlib.sha256(raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest()
            if actual_crlf == expected:
                actual = actual_crlf
        if actual != expected:
            mismatched.append(name)
    if mismatched:
        return False, f"Нарушена контрольная сумма SHA-256 сайдкаров: {', '.join(mismatched)}"
    return True, None


def _stage_winws_files(engine: str = "zapret2") -> Tuple[Optional[Path], Optional[str]]:
    """Verify and copy bundled zapret binaries and Lua modules into %APPDATA%\\FreeTG\\winws_bin."""
    ensure_dirs()
    src_dir = resource_path("assets/winws")
    ok_sha, err_sha = verify_sidecars(engine, src_dir)
    if not ok_sha:
        return None, err_sha

    required = _WINWS1_FILES if engine == "zapret1" else _WINWS2_FILES
    WINWS_RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    for name in required:
        src = src_dir / name
        dst = WINWS_RUNTIME_DIR / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        expected = SIDECAR_SHA256.get(name)
        try:
            needs_copy = not dst.exists() or dst.stat().st_size != src.stat().st_size
            if not needs_copy and expected:
                needs_copy = _sha256_file(dst) != expected
            if needs_copy:
                shutil.copy2(src, dst)
        except OSError as exc:
            if not dst.exists():
                return None, f"Не удалось подготовить {name}: {exc}"
    return WINWS_RUNTIME_DIR, None


def cleanup_stale_winws() -> Tuple[bool, str]:
    """Stop any orphaned FreeTG winws/winws2 processes and stale WinDivert service."""
    if sys.platform != "win32":
        return True, "На данной ОС драйвер WinDivert не используется."

    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    desync_manager.stop()
    actions: List[str] = []

    runtime_str = str(WINWS_RUNTIME_DIR).replace("'", "''")
    ps_cmd = (
        f"$rt = '{runtime_str}'; "
        "Get-CimInstance Win32_Process -Filter \"Name='winws.exe' OR Name='winws2.exe'\" | "
        "ForEach-Object { "
        "  if ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($rt, [System.StringComparison]::OrdinalIgnoreCase)) { "
        "    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; "
        "    Write-Output $_.ProcessId "
        "  } "
        "}"
    )
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            creationflags=flags,
            timeout=5.0,
        )
        killed = [ln.strip() for ln in res.stdout.splitlines() if ln.strip().isdigit()]
        if killed:
            actions.append(f"остановлены процессы winws ({', '.join(killed)})")
    except Exception:
        pass

    for stale in (WINWS_PID_FILE, WINWS_STOP_FILE):
        try:
            if stale.exists():
                stale.unlink()
                actions.append(f"удалён {stale.name}")
        except OSError:
            pass

    if not _list_winws_pids():
        try:
            q = subprocess.run(
                ["sc.exe", "query", "WinDivert"],
                capture_output=True,
                text=True,
                errors="ignore",
                creationflags=flags,
                timeout=2.0,
            )
            if "RUNNING" in q.stdout or "STOP_PENDING" in q.stdout:
                st = subprocess.run(
                    ["sc.exe", "stop", "WinDivert"],
                    capture_output=True,
                    text=True,
                    errors="ignore",
                    creationflags=flags,
                    timeout=3.0,
                )
                if st.returncode == 0:
                    actions.append("служба WinDivert остановлена")
                else:
                    return False, "Зависшая служба WinDivert требует прав администратора (запустите --cleanup от имени администратора)."
        except Exception:
            pass

    if not actions:
        return True, "Зависших процессов winws2 и службы WinDivert не обнаружено."
    return True, "Очистка выполнена: " + "; ".join(actions) + "."


def has_bundled_engine(engine: str) -> bool:
    src_dir = resource_path("assets/winws")
    required = _WINWS1_FILES if engine == "zapret1" else _WINWS2_FILES
    return all((src_dir / name).exists() for name in required)


def _read_pid_file() -> Optional[int]:
    try:
        if WINWS_PID_FILE.exists():
            raw = WINWS_PID_FILE.read_text(encoding="ascii").strip()
            if raw.isdigit():
                return int(raw)
    except OSError:
        pass
    return None


def _normalize_profile(profile: str) -> str:
    p = (profile or "").strip().lower()
    if p in ZAPRET2_PROFILES:
        return p
    return ZAPRET2_PROFILE_ORDER[0]


def _build_zapret2_args(
    winws_dir: Path,
    worker_domain: str,
    profile: str,
    *,
    include_tg_web: bool = False,
) -> List[str]:
    _write_cf_lists(worker_domain, winws_dir, include_tg_web=include_tg_web)
    prof = _normalize_profile(profile)
    desync_calls = list(ZAPRET2_PROFILES[prof])

    return [
        "--wf-tcp-out=443",
        "--blob=zero4:0x00000000",
        "--blob=tls_sferum:@tls_clienthello_www_sferum_ru.bin",
        "--blob=tls_sochi_park:@tls_clienthello_sochi_park.bin",
        "--blob=stun2:@stun2.bin",
        "--lua-init=@lua/zapret-lib.lua",
        "--lua-init=@lua/zapret-antidpi.lua",
        "--name=CF-Domains",
        "--filter-tcp=443",
        "--filter-l7=tls",
        "--hostlist=cf_domains.txt",
        "--out-range=-d10",
        "--payload=tls_client_hello",
        *desync_calls,
        "--new",
        "--name=CF-IPs",
        "--filter-tcp=443",
        "--filter-l7=tls",
        "--ipset=cf_ipset.txt",
        "--out-range=-d10",
        "--payload=tls_client_hello",
        *desync_calls,
    ]


def _build_zapret1_args(
    winws_dir: Path,
    worker_domain: str,
    *,
    include_tg_web: bool = False,
) -> List[str]:
    ipset_path, domains_path = _write_cf_lists(
        worker_domain, winws_dir, include_tg_web=include_tg_web
    )

    desync_opts = [
        "--dpi-desync", "fake,multisplit",
        "--dpi-desync-split-seqovl", "480",
        "--dpi-desync-split-pos", "1",
        "--dpi-desync-fooling", "ts",
        "--dpi-desync-repeats", "4",
        "--dpi-desync-split-seqovl-pattern", "stun2.bin",
        "--dpi-desync-fake-tls", "tls_clienthello_www_sferum_ru.bin",
    ]
    return [
        "--wf-tcp", "443",
        "--filter-tcp", "443",
        "--hostlist", domains_path.name,
        *desync_opts,
        "--new",
        "--filter-tcp", "443",
        "--ipset", ipset_path.name,
        *desync_opts,
    ]


class BuiltinDesyncManager:
    """Starts and cleanly unloads embedded zapret2 (winws2.exe) or zapret1 (winws.exe)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._popen: Optional[subprocess.Popen] = None
        self._win_handle: Optional[int] = None
        self._pid: Optional[int] = None
        self._active_domain: Optional[str] = None
        self._active_profile: Optional[str] = None
        self._active_engine: Optional[str] = None
        self._active_tg_web: bool = False

    def snapshot_state(self) -> Optional[Dict[str, object]]:
        """Capture current running parameters so diagnostic probes can restore them."""
        with self._lock:
            if not self._is_running_locked():
                return None
            return {
                "worker_domain": self._active_domain or "",
                "profile": self._active_profile or ZAPRET2_PROFILE_ORDER[0],
                "engine": self._active_engine or "zapret2",
                "include_tg_web": self._active_tg_web,
            }

    def restore_state(self, state: Optional[Dict[str, object]]) -> None:
        """Restore a previously snapshotted built-in desync state (or stop if it was inactive)."""
        if state is None:
            self.stop()
            return
        self.start(
            str(state.get("worker_domain", "")),
            profile=str(state.get("profile", ZAPRET2_PROFILE_ORDER[0])),
            engine=str(state.get("engine", "zapret2")),
            include_tg_web=bool(state.get("include_tg_web", False)),
        )

    @property
    def active_engine(self) -> Optional[str]:
        return self._active_engine

    @property
    def active_profile(self) -> Optional[str]:
        return self._active_profile

    def _own_winws_pids(self) -> set[int]:
        pids = set()
        if self._popen is not None and self._pid:
            pids.add(self._pid)
        file_pid = _read_pid_file()
        if file_pid:
            pids.add(file_pid)
        return pids

    def is_running(self) -> bool:
        with self._lock:
            return self._is_running_locked()

    def _is_running_locked(self) -> bool:
        if self._popen is not None:
            if self._popen.poll() is None:
                return True
            self._popen = None
            self._pid = None
        if self._win_handle:
            res = ctypes.windll.kernel32.WaitForSingleObject(self._win_handle, 0)
            if res == _WAIT_TIMEOUT:
                return True
            ctypes.windll.kernel32.CloseHandle(self._win_handle)
            self._win_handle = None
            self._pid = None
        file_pid = _read_pid_file()
        if file_pid and file_pid in _list_winws_pids():
            return True
        return False

    def is_external_winws_running(self) -> bool:
        with self._lock:
            running = self._is_running_locked()
            own_pids = self._own_winws_pids() if running else set()
        return any(pid not in own_pids for pid in _list_winws_pids())

    def _build_args(
        self,
        winws_dir: Path,
        worker_domain: str,
        *,
        profile: str,
        engine: str,
        include_tg_web: bool = False,
    ) -> List[str]:
        if engine == "zapret1":
            return _build_zapret1_args(winws_dir, worker_domain, include_tg_web=include_tg_web)
        return _build_zapret2_args(
            winws_dir, worker_domain, profile, include_tg_web=include_tg_web
        )

    def start(
        self,
        worker_domain: str,
        *,
        profile: str = "z2_md5_disorder",
        engine: str = "zapret2",
        include_tg_web: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """Ensure DPI desync is active (yields if an external winws/winws2 is running)."""
        if sys.platform != "win32":
            return False, "Встроенный WinDivert доступен только на Windows."

        clean_domain = sanitize_worker_domain(worker_domain)
        eff_engine = "zapret1" if engine == "zapret1" else "zapret2"
        eff_profile = "z1_legacy" if eff_engine == "zapret1" else _normalize_profile(profile)
        exe_name = "winws.exe" if eff_engine == "zapret1" else "winws2.exe"

        if self.is_external_winws_running():
            log.info("External zapret/zapret2 process detected; skipping built-in launch")
            return True, "Используется внешний zapret"

        with self._lock:
            if self._is_running_locked():
                if (
                    clean_domain == self._active_domain
                    and eff_profile == self._active_profile
                    and eff_engine == self._active_engine
                    and bool(include_tg_web) == self._active_tg_web
                ):
                    return True, None
                self._stop_locked()

            winws_dir, stage_err = _stage_winws_files(eff_engine)
            if winws_dir is None:
                return False, stage_err

            winws_exe = winws_dir / exe_name
            env_warnings = check_winws_environment()
            for w in env_warnings:
                log.warning("WinDivert/env check: %s", w)
            try:
                args = self._build_args(
                    winws_dir,
                    clean_domain,
                    profile=eff_profile,
                    engine=eff_engine,
                    include_tg_web=bool(include_tg_web),
                )
                if WINWS_STOP_FILE.exists():
                    WINWS_STOP_FILE.unlink()
                if WINWS_PID_FILE.exists():
                    WINWS_PID_FILE.unlink()
            except Exception as exc:
                return False, f"Не удалось подготовить параметры {exe_name}: {exc}"

            try:
                if is_user_admin():
                    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                    proc = subprocess.Popen(
                        [str(winws_exe), *args],
                        cwd=str(winws_dir),
                        creationflags=flags,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    self._popen = proc
                    self._pid = int(proc.pid)
                    try:
                        WINWS_PID_FILE.write_text(str(self._pid), encoding="ascii")
                    except OSError:
                        pass
                    time.sleep(0.35)
                    if proc.poll() is not None:
                        rc = proc.returncode
                        self._popen = None
                        self._pid = None
                        hint = f" ({env_warnings[0]})" if env_warnings else ""
                        return False, f"Встроенный {exe_name} завершился сразу (код {rc}){hint}"
                else:
                    WINWS_ARGS_JSON.write_text(
                        json.dumps(args, ensure_ascii=False), encoding="utf-8"
                    )
                    WINWS_WATCHDOG_PS1.write_text(_WATCHDOG_SCRIPT, encoding="utf-8")

                    ps_params = " ".join(
                        _quote_arg(p)
                        for p in (
                            "-NoProfile",
                            "-WindowStyle", "Hidden",
                            "-ExecutionPolicy", "Bypass",
                            "-File", str(WINWS_WATCHDOG_PS1),
                            "-ParentPid", str(os.getpid()),
                            "-RuntimeDir", str(winws_dir),
                            "-ExeName", exe_name,
                            "-PidFile", str(WINWS_PID_FILE),
                            "-StopFile", str(WINWS_STOP_FILE),
                            "-ArgsJsonPath", str(WINWS_ARGS_JSON),
                        )
                    )

                    sei = _SHELLEXECUTEINFOW()
                    sei.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
                    sei.fMask = _SEE_MASK_NOCLOSEPROCESS | _SEE_MASK_FLAG_NO_UI
                    sei.lpVerb = "runas"
                    sei.lpFile = "powershell.exe"
                    sei.lpParameters = ps_params
                    sei.lpDirectory = str(winws_dir)
                    sei.nShow = 0  # SW_HIDE

                    shell32 = ctypes.windll.shell32
                    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SHELLEXECUTEINFOW)]
                    shell32.ShellExecuteExW.restype = wintypes.BOOL
                    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
                        err_code = ctypes.windll.kernel32.GetLastError()
                        if err_code == 1223:  # ERROR_CANCELLED
                            return False, "Запрос прав администратора (UAC) для обхода ТСПУ отклонён пользователем."
                        return False, f"Не удалось запустить встроенный {exe_name} (ошибка Windows {err_code})"

                    if not sei.hProcess:
                        return False, f"ShellExecuteExW не вернул дескриптор watchdog {exe_name}"

                    kernel32 = ctypes.windll.kernel32
                    self._win_handle = int(sei.hProcess)
                    self._pid = int(kernel32.GetProcessId(sei.hProcess))

                    deadline = time.monotonic() + 4.0
                    while time.monotonic() < deadline:
                        if WINWS_PID_FILE.exists():
                            break
                        exit_code = wintypes.DWORD(0)
                        if kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code)):
                            if exit_code.value != _STILL_ACTIVE:
                                kernel32.CloseHandle(sei.hProcess)
                                self._win_handle = None
                                self._pid = None
                                return False, f"Встроенный {exe_name} watchdog завершился (код {exit_code.value})"
                        time.sleep(0.1)

                self._active_domain = clean_domain
                self._active_profile = eff_profile
                self._active_engine = eff_engine
                self._active_tg_web = bool(include_tg_web)
                log.info(
                    "Started built-in %s (pid=%s, profile=%s, domain=%s)",
                    exe_name,
                    _read_pid_file(),
                    eff_profile,
                    clean_domain,
                )
                return True, None
            except Exception as exc:
                self._stop_locked()
                return False, f"Ошибка запуска встроенного {exe_name}: {exc}"

    def _stop_locked(self) -> None:
        winws_pid = _read_pid_file()
        had_anything = bool(self._popen or self._win_handle or winws_pid)

        try:
            if WINWS_RUNTIME_DIR.exists():
                WINWS_STOP_FILE.write_text("stop", encoding="ascii")
        except OSError:
            pass

        if self._popen is not None:
            try:
                if self._popen.poll() is None:
                    self._popen.terminate()
                    self._popen.wait(timeout=2.0)
            except Exception:
                try:
                    self._popen.kill()
                except Exception:
                    pass
            self._popen = None
            if is_user_admin():
                other_pids = [p for p in _list_winws_pids() if p != winws_pid]
                if not other_pids:
                    try:
                        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                        subprocess.run(
                            ["sc.exe", "stop", "WinDivert"],
                            creationflags=flags,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=2.0,
                        )
                    except Exception:
                        pass

        if self._win_handle or (winws_pid and winws_pid in _list_winws_pids()):
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if not WINWS_PID_FILE.exists() and (not winws_pid or winws_pid not in _list_winws_pids()):
                    break
                time.sleep(0.1)

        if self._win_handle:
            kernel32 = ctypes.windll.kernel32
            try:
                kernel32.WaitForSingleObject(self._win_handle, 500)
                kernel32.CloseHandle(self._win_handle)
            except Exception:
                pass
            self._win_handle = None

        for stale in (WINWS_PID_FILE, WINWS_STOP_FILE):
            try:
                if stale.exists():
                    stale.unlink()
            except OSError:
                pass

        if had_anything:
            log.info("Stopped built-in %s (pid=%s)", self._active_engine or "winws", winws_pid or self._pid)
        self._pid = None
        self._active_domain = None
        self._active_profile = None
        self._active_engine = None
        self._active_tg_web = False

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()

    def yield_if_external_running(self) -> bool:
        """Stop built-in process if an external zapret/zapret2 process appears."""
        with self._lock:
            if not self._is_running_locked():
                return False
            own_pids = self._own_winws_pids()
        if any(pid not in own_pids for pid in _list_winws_pids()):
            log.info("External zapret/zapret2 detected; stopping built-in %s", self._active_engine or "winws")
            self.stop()
            return True
        return False


desync_manager = BuiltinDesyncManager()
atexit.register(desync_manager.stop)
