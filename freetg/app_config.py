"""Application configuration, rotating logging, resource lookup, and Windows autostart."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import shutil
import socket
import sys
import tempfile
from copy import deepcopy
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple

from .crypto import normalize_secret
from .server import DEFAULT_SECRET, DEFAULT_WORKER_DOMAIN, FreeTGConfig

if sys.platform == "win32":
    import ctypes.wintypes as wintypes
    import winreg
else:  # pragma: no cover
    wintypes = None
    winreg = None

APP_NAME = "FreeTG"
PORTABLE_DIR_NAME = "FreeTG_data"
IS_FROZEN = bool(getattr(sys, "frozen", False))
PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_CONFIG: Dict[str, Any] = {
    "host": "127.0.0.1",
    "port": 1080,
    "secret": DEFAULT_SECRET,
    "worker_domain": DEFAULT_WORKER_DOMAIN,
    "engine": "auto",
    "mode": "auto",
    "bypass_mode": "auto",
    "desync_profile": "auto",
    "pool_size": 3,
    "frag_tls": False,
    "builtin_desync": True,
    "tg_web_bypass": False,
    "mini_apps_pac": True,
    "auto_tune": True,
    "verbose": False,
    "log_max_mb": 5,
    "autostart": False,
    "check_updates": True,
    "skipped_update_tag": "",
    "theme": "auto",
}

_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_LOG_FMT = "%(asctime)s  %(levelname)-5s  %(name)s: %(message)s"


def resource_path(rel_path: str) -> Path:
    """Resolve bundled data paths in both PyInstaller frozen mode and source tree."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidate = Path(meipass) / rel_path
        if candidate.exists():
            return candidate
    if IS_FROZEN and sys.executable:
        candidate = Path(sys.executable).resolve().parent / rel_path
        if candidate.exists():
            return candidate
    return PROJECT_ROOT / rel_path


def _standard_app_dir() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home())) / APP_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / APP_NAME


def _exe_dir() -> Optional[Path]:
    try:
        base = sys.executable if IS_FROZEN else sys.argv[0]
    except Exception:
        return None
    if not base:
        return None
    try:
        p = Path(base).resolve(strict=False)
    except OSError:
        p = Path(os.path.realpath(base))
    return p.parent if p.is_file() or p.suffix else p


def resolve_bloodcore_binary() -> Optional[Path]:
    """Locate the native freetg-bloodcore binary if available on disk."""
    bin_name = "freetg-bloodcore.exe" if sys.platform == "win32" else "freetg-bloodcore"

    env_val = os.environ.get("FREETG_BLOODCORE_BIN", "").strip()
    if env_val:
        try:
            env_path = Path(env_val).expanduser()
            if env_path.is_file():
                return env_path.resolve()
        except OSError:
            pass

    candidates = []
    exe_dir = _exe_dir()
    if exe_dir is not None:
        candidates.append(exe_dir / bin_name)
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / bin_name)
    candidates.append(PROJECT_ROOT / "bloodcore" / bin_name)

    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate.resolve()
        except OSError:
            continue
    return None


def _migrate_into_portable(portable_dir: Path) -> None:
    try:
        if any(portable_dir.iterdir()):
            return
    except OSError:
        return
    std = _standard_app_dir()
    if not std.exists():
        return
    try:
        for src in std.iterdir():
            if ".log" in src.name or src.is_dir():
                continue
            try:
                shutil.copy2(src, portable_dir / src.name)
            except OSError:
                pass
    except OSError:
        pass


def _detect_portable() -> Optional[Path]:
    exe_dir = _exe_dir()
    if exe_dir is None:
        return None
    portable_dir = exe_dir / PORTABLE_DIR_NAME
    if "--portable" in sys.argv:
        try:
            portable_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None
    if portable_dir.is_dir():
        _migrate_into_portable(portable_dir)
        return portable_dir
    return None


def _app_dir() -> Path:
    return _detect_portable() or _standard_app_dir()


APP_DIR = _app_dir()
IS_PORTABLE = (APP_DIR.name == PORTABLE_DIR_NAME)
CONFIG_FILE = APP_DIR / "config.json"
CONFIG_BACKUP_FILE = APP_DIR / "config.json.bak"
LOG_FILE = APP_DIR / "proxy.log"
FIRST_RUN_MARKER = APP_DIR / ".first_run_done"


def ensure_dirs() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)


def parse_worker_domains(raw: str) -> list[str]:
    """Parse one or more optional Cloudflare Worker domains from user input."""
    text = (raw or "").replace(",", " ").replace(";", " ")
    seen = set()
    result = []
    for token in text.split():
        dom = token.strip()
        low = dom.lower()
        if low.startswith("https://"):
            dom = dom[8:]
        elif low.startswith("http://"):
            dom = dom[7:]
        dom = dom.split("/", 1)[0].strip().rstrip(".")
        key = dom.lower()
        if not dom or "." not in dom or key in seen:
            continue
        seen.add(key)
        result.append(dom)
    return result


def sanitize_worker_domain(raw: str) -> str:
    return ", ".join(parse_worker_domains(raw))


def _read_config_json(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for key, default_val in DEFAULT_CONFIG.items():
                data.setdefault(key, deepcopy(default_val))
            return data
    except Exception:
        return None
    return None


def load_config() -> Dict[str, Any]:
    ensure_dirs()
    cfg = _read_config_json(CONFIG_FILE)
    if cfg is None and CONFIG_BACKUP_FILE.exists():
        cfg = _read_config_json(CONFIG_BACKUP_FILE)
        if cfg is not None:
            logging.getLogger("freetg.config").warning(
                "Primary config.json was corrupted; restored from %s", CONFIG_BACKUP_FILE.name
            )
            try:
                save_config(cfg)
            except OSError:
                pass
    if cfg is None:
        if CONFIG_FILE.exists():
            logging.getLogger("freetg.config").warning(
                "config.json could not be parsed and no valid backup exists; generating fresh config"
            )
        cfg = deepcopy(DEFAULT_CONFIG)
        cfg["secret"] = os.urandom(16).hex()
    cfg["autostart"] = is_autostart_enabled()
    return cfg


def save_config(cfg: Dict[str, Any]) -> None:
    """Atomically persist config.json and maintain a .bak copy to protect the MTProto secret."""
    ensure_dirs()
    payload = json.dumps(cfg, indent=2, ensure_ascii=False)
    if CONFIG_FILE.exists():
        try:
            existing = CONFIG_FILE.read_text(encoding="utf-8")
            if existing.strip().startswith("{"):
                CONFIG_BACKUP_FILE.write_text(existing, encoding="utf-8")
        except OSError:
            pass

    fd, tmp_name = tempfile.mkstemp(prefix=".config_", suffix=".tmp", dir=str(APP_DIR))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(str(tmp_path), str(CONFIG_FILE))
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


_FRAG_STRATEGY_ALIASES: Dict[str, str] = {
    "sni": "sni",
    "tls_frag": "sni",
    "record2": "record2",
    "tls_record_split": "record2",
    "multicut": "multicut",
    "tls_multi_cut": "multicut",
}


def resolve_frag_strategy(cfg: Dict[str, Any]) -> str:
    """Resolve explicit frag_strategy or TLS bypass_mode into a BloodCore --frag-strategy value."""
    raw_strat = str(cfg.get("frag_strategy", "") or "").strip().lower()
    if raw_strat and raw_strat != "none":
        mapped = _FRAG_STRATEGY_ALIASES.get(raw_strat)
        if mapped:
            return mapped
    bypass_mode = str(cfg.get("bypass_mode", "auto") or "auto").strip().lower()
    return _FRAG_STRATEGY_ALIASES.get(bypass_mode, "")


def to_freetg_config(cfg: Dict[str, Any], *, stats_interval: float = 30.0) -> FreeTGConfig:
    domain = sanitize_worker_domain(str(cfg.get("worker_domain", DEFAULT_WORKER_DOMAIN)))
    mode = str(cfg.get("mode", "auto")).lower()
    if mode not in ("auto", "v1", "v2"):
        mode = "auto"
    bypass_mode = str(cfg.get("bypass_mode", "auto")).lower()
    if bypass_mode not in (
        "auto",
        "port80",
        "windivert",
        "windivert1",
        "tls_frag",
        "tls_record_split",
        "tls_multi_cut",
        "direct",
    ):
        bypass_mode = "auto"
    if bypass_mode == "port80":
        frag_tls = False
        prefer_port80_cf = True
        allow_port80_fallback = True
    elif bypass_mode in ("tls_frag", "tls_record_split", "tls_multi_cut"):
        frag_tls = True
        prefer_port80_cf = False
        allow_port80_fallback = False
    elif bypass_mode in ("windivert", "windivert1", "direct"):
        frag_tls = False
        prefer_port80_cf = False
        allow_port80_fallback = False
    else:
        frag_tls = bool(cfg.get("frag_tls", False)) or bool(resolve_frag_strategy(cfg))
        prefer_port80_cf = False
        allow_port80_fallback = True
    return FreeTGConfig(
        host=str(cfg.get("host", "127.0.0.1")).strip() or "127.0.0.1",
        ports=[int(cfg.get("port", 1080))],
        secret_hex=normalize_secret(str(cfg.get("secret", DEFAULT_SECRET))).hex(),
        worker_domain=domain,
        mode=mode,
        pool_size=max(0, min(10, int(cfg.get("pool_size", 3)))),
        frag_tls=frag_tls,
        prefer_port80_cf=prefer_port80_cf,
        allow_port80_fallback=allow_port80_fallback,
        auto_tls_frag=False,
        stats_interval=stats_interval,
        verbose=bool(cfg.get("verbose", False)),
    )


def get_link_host(host: str) -> str:
    cleaned = (host or "").strip()
    if not cleaned or cleaned in ("0.0.0.0", "::"):
        return "127.0.0.1"
    return cleaned


def tg_proxy_url(cfg: Dict[str, Any], *, host_override: Optional[str] = None) -> str:
    host = get_link_host(host_override if host_override is not None else str(cfg.get("host", DEFAULT_CONFIG["host"])))
    port = int(cfg.get("port", DEFAULT_CONFIG["port"]))
    try:
        secret = normalize_secret(str(cfg.get("secret", DEFAULT_CONFIG["secret"]))).hex()
    except ValueError:
        secret = DEFAULT_SECRET
    return f"tg://proxy?server={host}&port={port}&secret=dd{secret}"


def is_port_available(host: str, port: int) -> bool:
    """Return True if (host, port) can be bound right now on TCP IPv4."""
    if not (1 <= int(port) <= 65535):
        return False
    bind_host = (host or "127.0.0.1").strip() or "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                except OSError:
                    pass
            sock.bind((bind_host, int(port)))
            return True
    except OSError:
        return False


def find_free_port(
    host: str = "127.0.0.1",
    preferred: Iterable[int] = (1080, 1088, 1081, 8443, 1443, 10808, 2080),
) -> int:
    """Return the first available preferred port, or an OS-assigned ephemeral port."""
    bind_host = (host or "127.0.0.1").strip() or "127.0.0.1"
    for p in preferred:
        if is_port_available(bind_host, p):
            return int(p)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((bind_host, 0))
            return int(sock.getsockname()[1])
    except OSError:
        return 1088


def detect_local_lan_ip() -> Optional[str]:
    """Best-effort detection of the primary private LAN IPv4 address (no packets sent)."""
    for probe in (("1.1.1.1", 80), ("8.8.8.8", 80), ("192.168.1.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(probe)
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                    return ip
        except OSError:
            continue
    return None


def _process_name_by_pid(pid: int) -> Optional[str]:
    if sys.platform != "win32" or pid <= 0:
        return None
    kernel32 = ctypes.windll.kernel32
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if hproc:
        try:
            buf = ctypes.create_unicode_buffer(260)
            size = wintypes.DWORD(len(buf))
            if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
                return os.path.basename(buf.value)
        except Exception:
            pass
        finally:
            kernel32.CloseHandle(hproc)
    # Fallback via Toolhelp snapshot (works for elevated processes too)
    try:
        class _PE32W(ctypes.Structure):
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

        snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if snap and snap != ctypes.c_void_p(-1).value:
            try:
                entry = _PE32W()
                entry.dwSize = ctypes.sizeof(_PE32W)
                ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
                while ok:
                    if int(entry.th32ProcessID) == int(pid):
                        return str(entry.szExeFile)
                    ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
            finally:
                kernel32.CloseHandle(snap)
    except Exception:
        pass
    return None


def get_port_owner_process(port: int) -> Optional[Tuple[int, str]]:
    """Return (pid, exe_name) of the Windows process listening on TCP IPv4 `port`, or None."""
    if sys.platform != "win32" or not (1 <= int(port) <= 65535):
        return None
    try:
        iphlpapi = ctypes.windll.iphlpapi
        AF_INET = 2
        TCP_TABLE_OWNER_PID_LISTENER = 3
        MIB_TCP_STATE_LISTEN = 2

        class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("dwState", wintypes.DWORD),
                ("dwLocalAddr", wintypes.DWORD),
                ("dwLocalPort", wintypes.DWORD),
                ("dwRemoteAddr", wintypes.DWORD),
                ("dwRemotePort", wintypes.DWORD),
                ("dwOwningPid", wintypes.DWORD),
            ]

        size = wintypes.DWORD(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
        if size.value <= 4:
            return None
        buf = (ctypes.c_ubyte * (size.value + 1024))()
        size.value = len(buf)
        res = iphlpapi.GetExtendedTcpTable(
            ctypes.byref(buf), ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0
        )
        if res != 0:
            return None
        num_entries = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD)).contents.value
        row_size = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
        base_addr = ctypes.addressof(buf) + ctypes.sizeof(wintypes.DWORD)
        for i in range(num_entries):
            row = _MIB_TCPROW_OWNER_PID.from_address(base_addr + i * row_size)
            if row.dwState != MIB_TCP_STATE_LISTEN:
                continue
            local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
            if local_port == int(port):
                pid = int(row.dwOwningPid)
                name = _process_name_by_pid(pid) or f"PID {pid}"
                return pid, name
    except Exception:
        return None
    return None


def set_verbose_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.getLogger().setLevel(level)
    logging.getLogger("freetg").setLevel(level)
    logging.getLogger("asyncio").setLevel(logging.WARNING)


class _SafeRotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler that tolerates Windows WinError 32 if another instance holds proxy.log."""

    def doRollover(self) -> None:
        try:
            super().doRollover()
        except PermissionError:
            pass


def setup_logging(
    verbose: bool = False,
    log_max_mb: float = 5,
    *,
    to_console: Optional[bool] = None,
) -> None:
    ensure_dirs()
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    max_bytes = max(256 * 1024, int(float(log_max_mb or 5) * 1024 * 1024))
    fh = _SafeRotatingFileHandler(
        str(LOG_FILE),
        maxBytes=max_bytes,
        backupCount=1,
        encoding="utf-8",
    )
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(_LOG_FMT, datefmt="%Y-%m-%d %H:%M:%S"))
    root.addHandler(fh)

    if to_console is None:
        to_console = not IS_FROZEN
    if to_console and sys.stdout is not None:
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(logging.DEBUG)
        ch.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-5s  %(message)s", datefmt="%H:%M:%S"))
        root.addHandler(ch)

    set_verbose_logging(verbose)


def autostart_command(*, include_autostart_flag: bool = True) -> str:
    """Return the Windows Run registry command string for FreeTG."""
    extra_flags = []
    if IS_PORTABLE:
        extra_flags.append("--portable")
    if include_autostart_flag:
        extra_flags.append("--autostart")
    suffix = (" " + " ".join(extra_flags)) if extra_flags else ""
    if IS_FROZEN:
        return f'"{Path(sys.executable).resolve()}"{suffix}'
    exe_path = Path(sys.executable).resolve()
    pythonw = exe_path.with_name("pythonw.exe")
    launcher = pythonw if pythonw.exists() else exe_path
    script = (PROJECT_ROOT / "windows_app.py").resolve()
    return f'"{launcher}" "{script}"{suffix}'


def is_autostart_enabled() -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, APP_NAME)
        norm_val = str(val).strip().lower()
        accepted = {
            autostart_command(include_autostart_flag=True).strip().lower(),
            autostart_command(include_autostart_flag=False).strip().lower(),
        }
        return norm_val in accepted
    except (FileNotFoundError, OSError):
        return False


def set_autostart_enabled(enabled: bool) -> Tuple[bool, Optional[str]]:
    if winreg is None:
        return False, "Registry autostart is only supported on Windows."
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as key:
            if enabled:
                winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, autostart_command())
            else:
                try:
                    winreg.DeleteValue(key, APP_NAME)
                except FileNotFoundError:
                    pass
        return True, None
    except OSError as exc:
        return False, str(exc)


def detect_system_theme() -> str:
    """Return 'light' or 'dark' matching Windows Personalize AppsUseLightTheme."""
    if winreg is None:
        return "dark"
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            0,
            winreg.KEY_READ,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
        return "light" if int(val) == 1 else "dark"
    except Exception:
        return "dark"


def resolve_theme(theme_pref: str) -> str:
    """Resolve user preference ('auto' | 'dark' | 'light') into 'dark' or 'light'."""
    pref = (theme_pref or "auto").strip().lower()
    if pref in ("dark", "light"):
        return pref
    return detect_system_theme()
