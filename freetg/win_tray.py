"""Zero-dependency native Win32 system tray, High-DPI helper, and dark titlebar styling."""

from __future__ import annotations

import ctypes
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

if sys.platform == "win32":
    import ctypes.wintypes as wintypes
else:  # pragma: no cover
    wintypes = None

MenuItem = Tuple[Optional[str], Optional[Callable[[], None]], bool]

if sys.platform == "win32":
    _user32 = ctypes.windll.user32
    _shell32 = ctypes.windll.shell32
    _kernel32 = ctypes.windll.kernel32
    _gdi32 = ctypes.windll.gdi32
    try:
        _dwmapi = ctypes.windll.dwmapi
    except Exception:
        _dwmapi = None

    _LRESULT = ctypes.c_ssize_t
    _WNDPROC = ctypes.WINFUNCTYPE(_LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    _WM_NULL = 0x0000
    _WM_DESTROY = 0x0002
    _WM_CLOSE = 0x0010
    _WM_QUERYENDSESSION = 0x0011
    _WM_ENDSESSION = 0x0016
    _WM_COMMAND = 0x0111
    _WM_POWERBROADCAST = 0x0218
    _PBT_APMRESUMESUSPEND = 0x0007
    _PBT_APMRESUMEAUTOMATIC = 0x0012
    _WM_LBUTTONUP = 0x0202
    _WM_LBUTTONDBLCLK = 0x0203
    _WM_RBUTTONUP = 0x0205
    _WM_CONTEXTMENU = 0x007B
    _WM_APP = 0x8000
    _WM_TRAY = _WM_APP + 17
    _WM_TRAY_CMD = _WM_APP + 18

    _STATUS_COLORS_BGR: Dict[str, int] = {
        "ok": 0x008ECF3E,      # #3ECF8E (green)
        "warn": 0x0008B3EA,    # #EAB308 (amber)
        "err": 0x006C6CE0,     # #E06C6C (red)
        "update": 0x00F6823B,  # #3B82F6 (blue)
    }

    class _ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", wintypes.BOOL),
            ("xHotspot", wintypes.DWORD),
            ("yHotspot", wintypes.DWORD),
            ("hbmMask", wintypes.HBITMAP),
            ("hbmColor", wintypes.HBITMAP),
        ]

    class _BITMAP(ctypes.Structure):
        _fields_ = [
            ("bmType", ctypes.c_long),
            ("bmWidth", ctypes.c_long),
            ("bmHeight", ctypes.c_long),
            ("bmWidthBytes", ctypes.c_long),
            ("bmPlanes", wintypes.WORD),
            ("bmBitsPixel", wintypes.WORD),
            ("bmBits", ctypes.c_void_p),
        ]

    _IMAGE_ICON = 1
    _LR_LOADFROMFILE = 0x00000010
    _LR_DEFAULTSIZE = 0x00000040
    _IDI_APPLICATION = 32512

    _NIM_ADD = 0x00000000
    _NIM_MODIFY = 0x00000001
    _NIM_DELETE = 0x00000002
    _NIF_MESSAGE = 0x00000001
    _NIF_ICON = 0x00000002
    _NIF_TIP = 0x00000004
    _NIF_INFO = 0x00000010
    _NIIF_NONE = 0x00000000

    _TPM_RETURNCMD = 0x0100
    _TPM_RIGHTBUTTON = 0x0002
    _TPM_BOTTOMALIGN = 0x0020
    _MF_STRING = 0x0000
    _MF_SEPARATOR = 0x0800

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", _GUID),
            ("hBalloonIcon", wintypes.HICON),
        ]

    class _WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", _WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    _kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    _user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.DefWindowProcW.restype = _LRESULT
    _user32.RegisterClassExW.argtypes = [ctypes.POINTER(_WNDCLASSEXW)]
    _user32.RegisterClassExW.restype = wintypes.ATOM
    _user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    _user32.CreateWindowExW.restype = wintypes.HWND
    _user32.DestroyWindow.argtypes = [wintypes.HWND]
    _user32.DestroyWindow.restype = wintypes.BOOL
    _user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    _user32.GetMessageW.restype = wintypes.BOOL
    _user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.PostMessageW.restype = wintypes.BOOL
    _user32.PostQuitMessage.argtypes = [ctypes.c_int]
    _user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    _user32.RegisterWindowMessageW.restype = wintypes.UINT
    _user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
    _user32.LoadImageW.restype = wintypes.HANDLE
    _user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
    _user32.LoadIconW.restype = wintypes.HICON
    _user32.DestroyIcon.argtypes = [wintypes.HICON]
    _user32.GetIconInfo.argtypes = [wintypes.HICON, ctypes.POINTER(_ICONINFO)]
    _user32.GetIconInfo.restype = wintypes.BOOL
    _user32.CreateIconIndirect.argtypes = [ctypes.POINTER(_ICONINFO)]
    _user32.CreateIconIndirect.restype = wintypes.HICON
    _user32.GetDC.argtypes = [wintypes.HWND]
    _user32.GetDC.restype = wintypes.HDC
    _user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    _gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    _gdi32.CreateCompatibleDC.restype = wintypes.HDC
    _gdi32.DeleteDC.argtypes = [wintypes.HDC]
    _gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    _gdi32.SelectObject.restype = wintypes.HGDIOBJ
    _gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    _gdi32.GetObjectW.argtypes = [wintypes.HGDIOBJ, ctypes.c_int, ctypes.c_void_p]
    _gdi32.GetObjectW.restype = ctypes.c_int
    _gdi32.CreateSolidBrush.argtypes = [wintypes.COLORREF]
    _gdi32.CreateSolidBrush.restype = wintypes.HBRUSH
    _gdi32.CreatePen.argtypes = [ctypes.c_int, ctypes.c_int, wintypes.COLORREF]
    _gdi32.CreatePen.restype = wintypes.HPEN
    _gdi32.Ellipse.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
    _gdi32.Ellipse.restype = wintypes.BOOL
    _user32.CreatePopupMenu.restype = wintypes.HMENU
    _user32.DestroyMenu.argtypes = [wintypes.HMENU]
    _user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT, wintypes.LPCWSTR]
    _user32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
    _user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.LPVOID]
    _user32.TrackPopupMenu.restype = wintypes.BOOL
    _user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    _user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    _shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
    _shell32.Shell_NotifyIconW.restype = wintypes.BOOL


def enable_high_dpi() -> None:
    """Enable per-monitor v2 DPI awareness on Windows for sharp text and icons."""
    if sys.platform != "win32":
        return
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        _user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        _user32.SetProcessDPIAware()
    except Exception:
        pass


def apply_titlebar_theme(hwnd: int, *, dark: bool = True) -> None:
    """Enable native Windows 10/11 dark or light window titlebar for an HWND."""
    if sys.platform != "win32" or _dwmapi is None or not hwnd:
        return
    val = ctypes.c_int(1 if dark else 0)
    for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win11 / Win10 1903+)
        try:
            _dwmapi.DwmSetWindowAttribute(
                wintypes.HWND(hwnd),
                ctypes.c_uint(attr),
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
        except Exception:
            pass


def apply_dark_titlebar(hwnd: int) -> None:
    """Backwards-compatible alias enabling dark Windows titlebar."""
    apply_titlebar_theme(hwnd, dark=True)


def _load_hicon(icon_path: Optional[Path]) -> Tuple[int, bool]:
    if sys.platform != "win32":
        return 0, False
    if icon_path is not None and icon_path.exists():
        h = _user32.LoadImageW(
            None,
            str(icon_path),
            _IMAGE_ICON,
            0,
            0,
            _LR_LOADFROMFILE | _LR_DEFAULTSIZE,
        )
        if h:
            return int(h), True
    h_def = _user32.LoadIconW(None, ctypes.cast(_IDI_APPLICATION, wintypes.LPCWSTR))
    return int(h_def or 0), False


def _create_badged_hicon(base_hicon: int, status: str) -> Optional[int]:
    """Return a new HICON with a crisp status dot at bottom-right, or None on failure."""
    if sys.platform != "win32" or not base_hicon:
        return None
    color_bgr = _STATUS_COLORS_BGR.get(status)
    if color_bgr is None:
        return None
    info = _ICONINFO()
    if not _user32.GetIconInfo(wintypes.HICON(base_hicon), ctypes.byref(info)):
        return None
    screen_dc = _user32.GetDC(None)
    color_dc = None
    mask_dc = None
    try:
        if not info.hbmColor or not info.hbmMask:
            return None
        bm = _BITMAP()
        if not _gdi32.GetObjectW(info.hbmColor, ctypes.sizeof(_BITMAP), ctypes.byref(bm)):
            return None
        w, h = int(bm.bmWidth), int(bm.bmHeight)
        if w < 12 or h < 12:
            return None

        r = max(3, int(round(min(w, h) * 0.24)))
        x2, y2 = w - 1, h - 1
        x1, y1 = max(0, x2 - 2 * r), max(0, y2 - 2 * r)

        # Draw dark halo + colored dot on color bitmap
        color_dc = _gdi32.CreateCompatibleDC(screen_dc)
        old_cbmp = _gdi32.SelectObject(color_dc, info.hbmColor)
        pen_border = _gdi32.CreatePen(0, 1, 0x00171514)  # dark outline
        brush_dot = _gdi32.CreateSolidBrush(color_bgr)
        old_pen = _gdi32.SelectObject(color_dc, pen_border)
        old_brush = _gdi32.SelectObject(color_dc, brush_dot)
        _gdi32.Ellipse(color_dc, x1, y1, x2, y2)
        _gdi32.SelectObject(color_dc, old_pen)
        _gdi32.SelectObject(color_dc, old_brush)
        _gdi32.SelectObject(color_dc, old_cbmp)
        _gdi32.DeleteObject(pen_border)
        _gdi32.DeleteObject(brush_dot)

        # Mark badge area opaque (black=0) on mask bitmap
        mask_dc = _gdi32.CreateCompatibleDC(screen_dc)
        old_mbmp = _gdi32.SelectObject(mask_dc, info.hbmMask)
        pen_black = _gdi32.CreatePen(0, 1, 0x00000000)
        brush_black = _gdi32.CreateSolidBrush(0x00000000)
        old_mp = _gdi32.SelectObject(mask_dc, pen_black)
        old_mb = _gdi32.SelectObject(mask_dc, brush_black)
        _gdi32.Ellipse(mask_dc, x1, y1, x2, y2)
        _gdi32.SelectObject(mask_dc, old_mp)
        _gdi32.SelectObject(mask_dc, old_mb)
        _gdi32.SelectObject(mask_dc, old_mbmp)
        _gdi32.DeleteObject(pen_black)
        _gdi32.DeleteObject(brush_black)

        new_hicon = _user32.CreateIconIndirect(ctypes.byref(info))
        return int(new_hicon) if new_hicon else None
    except Exception:
        return None
    finally:
        if color_dc:
            _gdi32.DeleteDC(color_dc)
        if mask_dc:
            _gdi32.DeleteDC(mask_dc)
        if screen_dc:
            _user32.ReleaseDC(None, screen_dc)
        if info.hbmColor:
            _gdi32.DeleteObject(info.hbmColor)
        if info.hbmMask:
            _gdi32.DeleteObject(info.hbmMask)


class Win32TrayIcon:
    """System tray icon running its own hidden message window on a background thread."""

    def __init__(
        self,
        icon_path: Optional[Path],
        tooltip: str,
        *,
        on_activate: Optional[Callable[[], None]] = None,
        menu_builder: Optional[Callable[[], List[MenuItem]]] = None,
        on_system_shutdown: Optional[Callable[[], None]] = None,
        on_system_resume: Optional[Callable[[], None]] = None,
    ) -> None:
        self._icon_path = icon_path
        self._tooltip = (tooltip or "FreeTG")[:127]
        self._on_activate = on_activate
        self._menu_builder = menu_builder
        self._on_system_shutdown = on_system_shutdown
        self._on_system_resume = on_system_resume
        self._shutdown_handled = False
        self._last_resume_ts: float = 0.0
        self._hwnd: int = 0
        self._base_hicon: int = 0
        self._hicon: int = 0
        self._owns_base_icon: bool = False
        self._status_icons: Dict[str, int] = {}
        self._status: str = "idle"
        self._pending_status: Optional[str] = None
        self._ready = threading.Event()
        self._stopped = threading.Event()
        self._pending_tip: Optional[str] = None
        self._pending_balloon: Optional[Tuple[str, str]] = None
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if sys.platform != "win32":
            self._ready.set()
            return
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="freetg-win32-tray")
        self._thread.start()
        self._ready.wait(timeout=3.0)

    def set_tooltip(self, text: str) -> None:
        tip = (text or "FreeTG")[:127]
        with self._lock:
            self._tooltip = tip
            self._pending_tip = tip
        if sys.platform == "win32" and self._hwnd:
            _user32.PostMessageW(self._hwnd, _WM_TRAY_CMD, 1, 0)

    def show_notification(self, title: str, message: str) -> None:
        with self._lock:
            self._pending_balloon = ((title or "FreeTG")[:63], (message or "")[:255])
        if sys.platform == "win32" and self._hwnd:
            _user32.PostMessageW(self._hwnd, _WM_TRAY_CMD, 2, 0)

    def set_status(self, status: str) -> None:
        """Update colored status indicator dot on the tray icon ('idle'|'ok'|'warn'|'err'|'update')."""
        st = (status or "idle").strip().lower()
        with self._lock:
            if st == self._status and self._pending_status is None:
                return
            self._pending_status = st
        if sys.platform == "win32" and self._hwnd:
            _user32.PostMessageW(self._hwnd, _WM_TRAY_CMD, 3, 0)

    def stop(self) -> None:
        self._stopped.set()
        if sys.platform == "win32" and self._hwnd:
            _user32.PostMessageW(self._hwnd, _WM_CLOSE, 0, 0)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def _add_nid(self) -> None:
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
        nid.uCallbackMessage = _WM_TRAY
        nid.hIcon = self._hicon
        nid.szTip = self._tooltip
        _shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid))

    def _modify_tip(self, tip: str) -> None:
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = _NIF_TIP
        nid.szTip = tip[:127]
        _shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid))

    def _modify_balloon(self, title: str, msg: str) -> None:
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = _NIF_INFO
        nid.szInfoTitle = title[:63]
        nid.szInfo = msg[:255]
        nid.dwInfoFlags = _NIIF_NONE
        _shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid))

    def _modify_icon(self, status: str) -> None:
        self._status = status
        if status == "idle" or status not in _STATUS_COLORS_BGR:
            target = self._base_hicon
        else:
            cached = self._status_icons.get(status)
            if not cached:
                cached = _create_badged_hicon(self._base_hicon, status) or 0
                if cached:
                    self._status_icons[status] = cached
            target = cached or self._base_hicon
        self._hicon = target
        if not self._hwnd or not target:
            return
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = _NIF_ICON
        nid.hIcon = target
        _shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid))

    def _remove_nid(self) -> None:
        if not self._hwnd:
            return
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        _shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid))

    def _show_popup_menu(self) -> None:
        if self._menu_builder is None:
            return
        items = self._menu_builder()
        hmenu = _user32.CreatePopupMenu()
        if not hmenu:
            return
        callbacks: dict[int, Callable[[], None]] = {}
        try:
            cmd_id = 100
            default_id = None
            for label, cb, is_bold in items:
                if label is None:
                    _user32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
                else:
                    cid = cmd_id
                    cmd_id += 1
                    _user32.AppendMenuW(hmenu, _MF_STRING, cid, label)
                    if is_bold and default_id is None:
                        default_id = cid
                    if cb is not None:
                        callbacks[cid] = cb
            if default_id is not None:
                _user32.SetMenuDefaultItem(hmenu, default_id, 0)

            pt = wintypes.POINT()
            _user32.GetCursorPos(ctypes.byref(pt))
            _user32.SetForegroundWindow(self._hwnd)
            selected = int(
                _user32.TrackPopupMenu(
                    hmenu,
                    _TPM_RETURNCMD | _TPM_RIGHTBUTTON | _TPM_BOTTOMALIGN,
                    pt.x,
                    pt.y,
                    0,
                    self._hwnd,
                    None,
                )
            )
            _user32.PostMessageW(self._hwnd, _WM_NULL, 0, 0)
            if selected in callbacks:
                callbacks[selected]()
        finally:
            _user32.DestroyMenu(hmenu)

    def _run_loop(self) -> None:
        hinst = _kernel32.GetModuleHandleW(None)
        taskbar_msg = _user32.RegisterWindowMessageW("TaskbarCreated")
        self._base_hicon, self._owns_base_icon = _load_hicon(self._icon_path)
        self._hicon = self._base_hicon

        def _fire_shutdown() -> None:
            if self._shutdown_handled:
                return
            self._shutdown_handled = True
            if self._on_system_shutdown is not None:
                try:
                    self._on_system_shutdown()
                except Exception:
                    pass

        def _fire_resume() -> None:
            now = time.monotonic()
            if (now - self._last_resume_ts) < 3.0:
                return
            self._last_resume_ts = now
            if self._on_system_resume is not None:
                try:
                    self._on_system_resume()
                except Exception:
                    pass

        def _wnd_proc(hwnd, msg, wparam, lparam):
            if msg == _WM_QUERYENDSESSION:
                _fire_shutdown()
                return 1
            if msg == _WM_ENDSESSION:
                if wparam:
                    _fire_shutdown()
                    self._remove_nid()
                return 0
            if msg == _WM_POWERBROADCAST:
                if wparam in (_PBT_APMRESUMEAUTOMATIC, _PBT_APMRESUMESUSPEND):
                    _fire_resume()
                return 1
            if msg == _WM_TRAY:
                ev = lparam & 0xFFFF
                if ev in (_WM_LBUTTONUP, _WM_LBUTTONDBLCLK):
                    if self._on_activate is not None:
                        self._on_activate()
                elif ev in (_WM_RBUTTONUP, _WM_CONTEXTMENU):
                    self._show_popup_menu()
                return 0
            if msg == _WM_TRAY_CMD:
                if wparam == 1:
                    with self._lock:
                        tip = self._pending_tip
                        self._pending_tip = None
                    if tip is not None:
                        self._modify_tip(tip)
                elif wparam == 2:
                    with self._lock:
                        bal = self._pending_balloon
                        self._pending_balloon = None
                    if bal is not None:
                        self._modify_balloon(bal[0], bal[1])
                elif wparam == 3:
                    with self._lock:
                        st = self._pending_status
                        self._pending_status = None
                    if st is not None:
                        self._modify_icon(st)
                return 0
            if taskbar_msg and msg == taskbar_msg:
                self._add_nid()
                return 0
            if msg == _WM_CLOSE:
                self._remove_nid()
                _user32.DestroyWindow(hwnd)
                return 0
            if msg == _WM_DESTROY:
                self._remove_nid()
                _user32.PostQuitMessage(0)
                return 0
            return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        wndproc_ref = _WNDPROC(_wnd_proc)
        cls_name = f"FreeTGTrayWnd_{id(self)}"
        wc = _WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
        wc.lpfnWndProc = wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        _user32.RegisterClassExW(ctypes.byref(wc))

        hwnd = _user32.CreateWindowExW(
            0, cls_name, "FreeTG Tray", 0, 0, 0, 0, 0, None, None, hinst, None
        )
        self._hwnd = int(hwnd or 0)
        if self._hwnd:
            try:
                _kernel32.SetProcessShutdownParameters(0x3FF, 0)
            except Exception:
                pass
            self._add_nid()
        self._ready.set()

        if self._hwnd:
            msg = wintypes.MSG()
            while not self._stopped.is_set():
                ret = _user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if ret <= 0:
                    break
                _user32.TranslateMessage(ctypes.byref(msg))
                _user32.DispatchMessageW(ctypes.byref(msg))
            self._remove_nid()
        for h in list(self._status_icons.values()):
            if h:
                try:
                    _user32.DestroyIcon(h)
                except Exception:
                    pass
        self._status_icons.clear()
        if self._owns_base_icon and self._base_hicon:
            _user32.DestroyIcon(self._base_hicon)
            self._base_hicon = 0
        self._hicon = 0
        self._hwnd = 0
