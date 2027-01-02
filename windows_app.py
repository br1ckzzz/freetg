"""Desktop Windows entry point for FreeTG standalone executable and source mode."""

from __future__ import annotations

import asyncio
import json
import re
import socket
import sys
from pathlib import Path

from freetg import __version__
from freetg.app_config import (
    APP_DIR,
    DEFAULT_CONFIG,
    ensure_dirs,
    load_config,
    resolve_bloodcore_binary,
    resolve_theme,
    resource_path,
    setup_logging,
)
from freetg.crypto import AES_BACKEND_NAME
from freetg.desync import cleanup_stale_winws, verify_sidecars
from freetg.tray_app import ProxyController, run_tray_main


def _safe_print(text: str) -> None:
    if sys.stdout is not None:
        try:
            print(text, flush=True)
        except Exception:
            pass


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_selftest() -> int:
    """Verify bundled crypto backend, assets, config, and local proxy startup/shutdown."""
    ensure_dirs()
    setup_logging(verbose=True, log_max_mb=2)
    logo_path = resource_path("assets/logo.png")
    icon_path = resource_path("icon.ico")

    test_cfg = dict(DEFAULT_CONFIG)
    test_port = _pick_free_port()
    test_cfg["host"] = "127.0.0.1"
    test_cfg["port"] = test_port
    test_cfg["pool_size"] = 0
    test_cfg["mode"] = "v1"
    test_cfg["builtin_desync"] = False
    test_cfg["auto_tune"] = False
    winws2_exe = resource_path("assets/winws/winws2.exe")
    lua_antidpi = resource_path("assets/winws/lua/zapret-antidpi.lua")
    winws1_exe = resource_path("assets/winws/winws.exe")
    bloodcore_bin = resolve_bloodcore_binary()

    controller = ProxyController()
    ok, err = controller.start(test_cfg, stats_interval=0, wait_ready=10.0)
    tcp_ok = False
    engine_active = "none"
    if ok:
        try:
            snap = controller.get_status_snapshot()
            engine_active = str(snap.get("engine") or "python")
            with socket.create_connection(("127.0.0.1", test_port), timeout=3.0) as sock:
                tcp_ok = True
        except OSError:
            tcp_ok = False
        finally:
            controller.stop(timeout=5.0)

    sidecars_ok, sidecars_err = verify_sidecars("zapret2")
    payload = {
        "status": "SELFTEST_OK" if (ok and tcp_ok and sidecars_ok) else "SELFTEST_FAILED",
        "version": __version__,
        "aes_backend": AES_BACKEND_NAME,
        "engine_active": engine_active,
        "bloodcore_exists": bool(bloodcore_bin and bloodcore_bin.exists()),
        "bloodcore_path": str(bloodcore_bin) if bloodcore_bin else "",
        "theme_resolved": resolve_theme("auto"),
        "logo_exists": logo_path.exists(),
        "logo_path": str(logo_path),
        "icon_exists": icon_path.exists(),
        "icon_path": str(icon_path),
        "winws2_exists": winws2_exe.exists(),
        "winws2_lua_exists": lua_antidpi.exists(),
        "winws1_exists": winws1_exe.exists(),
        "sidecars_verified": sidecars_ok,
        "sidecars_error": sidecars_err,
        "bind_ok": ok,
        "tcp_ok": tcp_ok,
        "error": err,
    }
    try:
        (APP_DIR / "selftest.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    except OSError:
        pass

    _safe_print(json.dumps(payload, ensure_ascii=False))
    return 0 if (ok and tcp_ok and sidecars_ok) else 1


_FREETG_LOOPBACK_PAC_RE = re.compile(
    r"^http://127\.0\.0\.1:\d+/freetg-(?:proxy|[0-9a-f]{8,32})\.pac$"
)


def _is_freetg_loopback_pac_url(url: str) -> bool:
    """Return True if url matches a legacy or tokenized FreeTG loopback PAC URL."""
    return bool(_FREETG_LOOPBACK_PAC_RE.match((url or "").strip()))


def _cleanup_stale_win_pac() -> None:
    """Remove any leftover FreeTG loopback AutoConfigURL from HKCU, restoring any saved previous PAC."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        import winreg

        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AutoConfigURL")
            cur_url = str(val or "").strip()
            if not _is_freetg_loopback_pac_url(cur_url):
                return

            prev_url = ""
            has_prev_value = False
            try:
                prev_raw, _ = winreg.QueryValueEx(key, "FreeTGPrevAutoConfigURL")
                has_prev_value = True
                prev_url = str(prev_raw or "").strip()
            except (FileNotFoundError, OSError):
                has_prev_value = False

            if prev_url and not _is_freetg_loopback_pac_url(prev_url):
                winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, prev_url)
                try:
                    winreg.DeleteValue(key, "FreeTGPrevAutoConfigURL")
                except (FileNotFoundError, OSError):
                    pass
            else:
                winreg.DeleteValue(key, "AutoConfigURL")
                if has_prev_value:
                    try:
                        winreg.DeleteValue(key, "FreeTGPrevAutoConfigURL")
                    except (FileNotFoundError, OSError):
                        pass

            try:
                wininet = ctypes.windll.wininet
                wininet.InternetSetOptionW(None, 39, None, 0)
                wininet.InternetSetOptionW(None, 37, None, 0)
            except Exception:
                pass
    except Exception:
        pass


def run_cleanup() -> int:
    """Stop any orphaned winws/winws2 processes, stale WinDivert service, and loopback PAC."""
    _cleanup_stale_win_pac()
    ok, msg = cleanup_stale_winws()
    payload = {
        "status": "CLEANUP_OK" if ok else "CLEANUP_WARN",
        "version": __version__,
        "message": msg,
    }
    _safe_print(json.dumps(payload, ensure_ascii=False))
    return 0 if ok else 1


def main() -> int:
    if "--selftest" in sys.argv:
        return run_selftest()
    if "--cleanup" in sys.argv or "--recover" in sys.argv:
        return run_cleanup()
    return run_tray_main(autostart_boot=("--autostart" in sys.argv))


if __name__ == "__main__":
    sys.exit(main())
