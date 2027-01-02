"""Lightweight tkinter + native Win32 System Tray UI and ProxyController for FreeTG."""

from __future__ import annotations

import asyncio
import ctypes
import ipaddress
import logging
import os
import queue
import socket
import struct
import sys
import threading
import time
from copy import deepcopy
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import webbrowser

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    _TK_FRAME_BASE = tk.Frame
except ImportError:  # pragma: no cover - headless Linux CI without python3-tk
    tk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]
    _TK_FRAME_BASE = object

from . import __version__
from .app_config import (
    APP_DIR,
    APP_NAME,
    DEFAULT_CONFIG,
    FIRST_RUN_MARKER,
    IS_FROZEN,
    LOG_FILE,
    detect_local_lan_ip,
    ensure_dirs,
    find_free_port,
    get_link_host,
    get_port_owner_process,
    is_port_available,
    load_config,
    resolve_bloodcore_binary,
    resolve_frag_strategy,
    resolve_theme,
    resource_path,
    sanitize_worker_domain,
    save_config,
    set_autostart_enabled,
    set_verbose_logging,
    setup_logging,
    tg_proxy_url,
    to_freetg_config,
)
from .bloodcore_bridge import BloodCoreEngine
from .carousel import DcCarouselPool
from .crypto import (
    AES_BACKEND_NAME,
    PROTO_TAG_SECURE,
    encode_mtproto_reply,
    generate_relay_init,
    normalize_secret,
)
from .desync import (
    ZAPRET2_PROFILE_LABELS,
    ZAPRET2_PROFILE_ORDER,
    check_winws_environment,
    cleanup_stale_winws,
    desync_manager,
    has_bundled_engine,
)
from .errors import ERROR_GUIDE_ENTRIES, HumanizedError, export_redacted_log, humanize_error
from .qr import encode_qr_matrix
from .server import FreeTGProxyServer, _human_bytes
from .updater import (
    AUTO_UPDATE_INITIAL_DELAY_MS,
    AUTO_UPDATE_INTERVAL_MS,
    UpdateInfo,
    check_for_update_sync,
    cleanup_stale_update_artifacts,
    download_and_verify_update,
    download_and_verify_update_with_sha,
    schedule_windows_self_replace,
)
from .win_tray import Win32TrayIcon, apply_titlebar_theme, enable_high_dpi

log = logging.getLogger("freetg.tray")

AUTHOR_GITHUB_URL = "https://github.com/br1ckzzz/freetg"
TELEGRAM_CHANNEL_URL = "https://t.me/lunemi_dns"
_WORKER_PLACEHOLDER = "Свой Worker (пусто = публичный пул CF)"

THEMES: Dict[str, Dict[str, str]] = {
    "dark": {
        "name": "dark",
        "bg": "#141517",
        "surface": "#191A1E",
        "footer_bg": "#17181C",
        "input_bg": "#18191D",
        "border": "#2A2C32",
        "border_strong": "#383B44",
        "text": "#ECEEF2",
        "muted": "#8C9099",
        "dim": "#626772",
        "placeholder": "#5C606A",
        "btn_bg": "#202227",
        "btn_hover": "#2A2D34",
        "btn_fg": "#E6E8ED",
        "primary_bg": "#EAECEF",
        "primary_hover": "#FFFFFF",
        "primary_fg": "#111214",
        "primary_border": "#EAECEF",
        "seg_track": "#1B1C20",
        "seg_active_bg": "#2C2F38",
        "seg_active_fg": "#F5F6F8",
        "status_ok": "#3ECF8E",
        "status_warn": "#EAB308",
        "status_err": "#E06C6C",
        "danger_fg": "#DF6B6B",
        "danger_hover_bg": "#27191C",
        "badge_bg": "#202227",
        "badge_fg": "#9CA1AD",
        "banner_bg": "#1A2520",
        "banner_border": "#2D5A45",
        "banner_fg": "#D1FAE5",
        "select_bg": "#2C2F38",
        "select_fg": "#FFFFFF",
        "check_bg": "#141517",
        "link_fg": "#7C8290",
        "link_hover": "#C9CDD6",
    },
    "light": {
        "name": "light",
        "bg": "#F6F7F9",
        "surface": "#FFFFFF",
        "footer_bg": "#F0F2F5",
        "input_bg": "#FFFFFF",
        "border": "#CFD5E0",
        "border_strong": "#B4BCCB",
        "text": "#15171C",
        "muted": "#5C6270",
        "dim": "#8C93A0",
        "placeholder": "#98A0AE",
        "btn_bg": "#FFFFFF",
        "btn_hover": "#ECEEF2",
        "btn_fg": "#1B1E26",
        "primary_bg": "#1F75CB",
        "primary_hover": "#1963AD",
        "primary_fg": "#FFFFFF",
        "primary_border": "#1F75CB",
        "seg_track": "#E8EBF0",
        "seg_active_bg": "#FFFFFF",
        "seg_active_fg": "#15171C",
        "status_ok": "#1F9D55",
        "status_warn": "#B7791F",
        "status_err": "#C53030",
        "danger_fg": "#C53030",
        "danger_hover_bg": "#FDECEC",
        "badge_bg": "#E9ECF1",
        "badge_fg": "#4F5664",
        "banner_bg": "#EAF3FC",
        "banner_border": "#B7D4F2",
        "banner_fg": "#14487E",
        "select_bg": "#1F75CB",
        "select_fg": "#FFFFFF",
        "check_bg": "#FFFFFF",
        "link_fg": "#7B8291",
        "link_hover": "#2B313E",
    },
}


def get_theme_palette(theme_pref: str = "auto") -> Dict[str, str]:
    """Return active color token palette ('dark' or 'light') for the requested preference."""
    return THEMES[resolve_theme(theme_pref)]


_BG = THEMES["dark"]["bg"]
_CARD_BG = THEMES["dark"]["surface"]

_PROXY_RESTART_KEYS = frozenset({
    "host",
    "port",
    "secret",
    "worker_domain",
    "engine",
    "mode",
    "bypass_mode",
    "desync_profile",
    "pool_size",
    "frag_tls",
    "frag_strategy",
    "builtin_desync",
    "tg_web_bypass",
    "mini_apps_pac",
    "auto_tune",
})

_mutex_handle: Optional[int] = None


def acquire_single_instance_mutex() -> bool:
    """Acquire a per-user Windows named mutex to enforce single instance."""
    global _mutex_handle
    if sys.platform != "win32":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.CreateMutexW(None, False, f"Local\\{APP_NAME}_SingleInstance")
        if not handle:
            return True
        if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            return False
        _mutex_handle = int(handle)
        return True
    except Exception:
        return True


def release_single_instance_mutex() -> None:
    global _mutex_handle
    if sys.platform != "win32" or not _mutex_handle:
        return
    try:
        ctypes.windll.kernel32.CloseHandle(_mutex_handle)
    except Exception:
        pass
    _mutex_handle = None


def show_native_info(text: str, title: str = APP_NAME, error: bool = False) -> None:
    if sys.platform == "win32":
        flags = 0x10 if error else 0x40
        try:
            ctypes.windll.user32.MessageBoxW(None, text, title, flags)
            return
        except Exception:
            pass
    log.info("[%s] %s", title, text)


def _format_listen_error(host: str, port: int, exc: Exception) -> str:
    owner = get_port_owner_process(port)
    owner_hint = f" (занят процессом {owner[1]}, PID {owner[0]})" if owner else ""
    return humanize_error(f"{host}:{port}{owner_hint} — {exc}").format_plain(include_technical=True)


def _open_tg_link(
    cfg: Dict[str, Any],
    tray: Optional[Win32TrayIcon] = None,
    root: Optional[tk.Misc] = None,
) -> None:
    url = tg_proxy_url(cfg)
    log.info("Opening Telegram proxy URL: %s", url)
    try:
        if sys.platform == "win32":
            os.startfile(url)
            return
        if webbrowser.open(url):
            return
    except Exception as exc:
        log.warning("Failed to open tg:// link (%r), copying to clipboard", exc)

    if root is not None:
        try:
            root.clipboard_clear()
            root.clipboard_append(url)
            root.update()
        except Exception:
            pass
    msg = f"Ссылка скопирована в буфер обмена. Вставьте её в Telegram («Избранное») и нажмите:\n{url}"
    if tray is not None:
        tray.show_notification(APP_NAME, msg)
    else:
        show_native_info(msg, APP_NAME)


def _apply_window_branding(win: tk.Wm, *, title: str, dark: bool = True) -> None:
    win.title(title)
    try:
        ico = resource_path("icon.ico")
        if sys.platform == "win32" and ico.exists():
            win.iconbitmap(default=str(ico))
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            win.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(win.winfo_id()) or win.winfo_id()
            apply_titlebar_theme(int(hwnd), dark=dark)
        except Exception:
            pass


def _load_logo_photo(master: Optional[tk.Misc] = None, *, target_px: int = 38) -> Optional[tk.PhotoImage]:
    """Load the original FreeTG padlock+paper-plane logo (identical across all themes)."""
    try:
        logo = resource_path("assets/logo.png")
        if logo.exists():
            pm = tk.PhotoImage(master=master, file=str(logo))
            w = pm.width()
            if w > target_px * 1.4:
                factor = max(1, round(w / target_px))
                pm = pm.subsample(factor, factor)
            return pm
    except Exception:
        pass
    return None


def _style_ttk(root: tk.Misc, palette: Optional[Dict[str, str]] = None) -> None:
    p = palette or THEMES["dark"]
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(
        "FreeTG.TCombobox",
        fieldbackground=p["input_bg"],
        background=p["btn_bg"],
        foreground=p["text"],
        arrowcolor=p["muted"],
        bordercolor=p["border"],
        lightcolor=p["border"],
        darkcolor=p["border"],
        padding=(7, 5),
    )
    style.map(
        "FreeTG.TCombobox",
        fieldbackground=[("readonly", p["input_bg"]), ("focus", p["input_bg"])],
        foreground=[("readonly", p["text"])],
        background=[("active", p["btn_hover"])],
        bordercolor=[("focus", p["border_strong"])],
    )
    style.configure(
        "FreeTG.Vertical.TScrollbar",
        background=p["btn_hover"],
        troughcolor=p["bg"],
        bordercolor=p["bg"],
        lightcolor=p["btn_hover"],
        darkcolor=p["btn_hover"],
        arrowcolor=p["muted"],
        gripcount=0,
        width=9,
    )
    style.map(
        "FreeTG.Vertical.TScrollbar",
        background=[("active", p["border_strong"]), ("!disabled", p["btn_hover"])],
    )
    root.option_add("*TCombobox*Listbox.background", p["surface"])
    root.option_add("*TCombobox*Listbox.foreground", p["text"])
    root.option_add("*TCombobox*Listbox.selectBackground", p["select_bg"])
    root.option_add("*TCombobox*Listbox.selectForeground", p["select_fg"])


def _make_btn(
    parent: tk.Misc,
    text: str,
    command: Callable[[], None],
    *,
    palette: Optional[Dict[str, str]] = None,
    primary: bool = False,
    danger: bool = False,
    ghost: bool = False,
    compact: bool = False,
    image: Optional[tk.PhotoImage] = None,
) -> tk.Button:
    p = palette or THEMES["dark"]
    if primary:
        bg, fg, abg, afg = p["primary_bg"], p["primary_fg"], p["primary_hover"], p["primary_fg"]
        border, bthick = p["primary_border"], 1
        font = ("Segoe UI", 9, "bold")
    elif danger:
        bg = parent.cget("bg") if ghost else p["btn_bg"]
        fg, abg, afg = p["danger_fg"], p["danger_hover_bg"], p["danger_fg"]
        border, bthick = (bg, 0) if ghost else (p["border"], 1)
        font = ("Segoe UI", 9)
    elif ghost:
        bg = parent.cget("bg")
        fg, abg, afg = p["muted"], p["btn_hover"], p["text"]
        border, bthick = bg, 0
        font = ("Segoe UI", 9)
    else:
        bg, fg, abg, afg = p["btn_bg"], p["btn_fg"], p["btn_hover"], p["text"]
        border, bthick = p["border"], 1
        font = ("Segoe UI", 9)

    padx = 10 if compact else 13
    pady = 3 if compact else 5
    kw: Dict[str, Any] = {
        "text": text,
        "command": command,
        "bg": bg,
        "fg": fg,
        "activebackground": abg,
        "activeforeground": afg,
        "disabledforeground": p["dim"],
        "relief": "solid" if bthick else "flat",
        "bd": 0,
        "highlightthickness": bthick,
        "highlightbackground": border,
        "highlightcolor": p["border_strong"],
        "padx": padx,
        "pady": pady,
        "cursor": "hand2",
        "font": font,
    }
    if image is not None:
        kw["image"] = image
        kw["compound"] = "left"
    btn = tk.Button(parent, **kw)
    btn.bind("<Enter>", lambda _e, b=btn, h=abg: b.cget("state") != "disabled" and b.configure(bg=h))
    btn.bind("<Leave>", lambda _e, b=btn, orig=bg: b.configure(bg=orig))
    return btn


def _build_micro_credit(parent: tk.Misc, palette: Dict[str, str], *, bg: Optional[str] = None) -> tk.Frame:
    """Quiet micro-footer credit with separate clickable GitHub author and Telegram links."""
    strip_bg = bg or palette["bg"]
    row = tk.Frame(parent, bg=strip_bg)
    inner = tk.Frame(row, bg=strip_bg)
    inner.pack(anchor="center")

    dim_font = ("Segoe UI", 8)
    link_font = ("Segoe UI", 8, "underline")

    tk.Label(inner, text="by ", bg=strip_bg, fg=palette["dim"], font=dim_font).pack(side="left")

    def _link(label_text: str, url: str) -> tk.Label:
        lbl = tk.Label(
            inner,
            text=label_text,
            bg=strip_bg,
            fg=palette["link_fg"],
            font=link_font,
            cursor="hand2",
        )
        lbl.bind("<Button-1>", lambda _e, u=url: webbrowser.open(u))
        lbl.bind("<Enter>", lambda _e, w=lbl: w.configure(fg=palette["link_hover"]))
        lbl.bind("<Leave>", lambda _e, w=lbl: w.configure(fg=palette["link_fg"]))
        return lbl

    _link("br1ckzzz", AUTHOR_GITHUB_URL).pack(side="left")
    tk.Label(inner, text="  ·  ", bg=strip_bg, fg=palette["dim"], font=dim_font).pack(side="left")
    _link("t.me/lunemi_dns", TELEGRAM_CHANNEL_URL).pack(side="left")
    return row


def _human_bytes_ru(n: int) -> str:
    val = float(max(0, n))
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if abs(val) < 1024.0:
            return f"{val:.1f} {unit}" if unit != "Б" else f"{int(val)} Б"
        val /= 1024.0
    return f"{val:.1f} ТБ"


def _plural_sockets(n: int) -> str:
    m10, m100 = n % 10, n % 100
    if m10 == 1 and m100 != 11:
        return f"{n} сокет"
    if 2 <= m10 <= 4 and not (12 <= m100 <= 14):
        return f"{n} сокета"
    return f"{n} сокетов"


class _WrapFrame(_TK_FRAME_BASE):
    """Responsive flow container that wraps child buttons smoothly when window narrows."""

    def __init__(self, master: tk.Misc, *, bg: str = _CARD_BG, hgap: int = 8, vgap: int = 6) -> None:
        super().__init__(master, bg=bg, bd=0, highlightthickness=0)
        self._hgap = hgap
        self._vgap = vgap
        self._children: List[tk.Widget] = []
        self.bind("<Configure>", self._relayout)

    def add_widget(self, w: tk.Widget) -> tk.Widget:
        self._children.append(w)
        self.after_idle(self._relayout)
        return w

    def _relayout(self, _event=None) -> None:
        width = max(120, self.winfo_width())
        x = 0
        y = 0
        row_h = 0
        for w in self._children:
            if not getattr(w, "_wrap_visible", True):
                w.place_forget()
                continue
            rw = max(w.winfo_reqwidth(), 24)
            rh = max(w.winfo_reqheight(), 28)
            if x > 0 and x + rw > width:
                x = 0
                y += row_h + self._vgap
                row_h = 0
            w.place(x=x, y=y, width=rw, height=rh)
            x += rw + self._hgap
            row_h = max(row_h, rh)
        total_h = y + row_h if row_h > 0 else 1
        if int(self.cget("height") or 0) != total_h:
            self.configure(height=total_h)


class _ScrollableFrame(_TK_FRAME_BASE):
    """Vertical scrollable viewport with auto-hiding scrollbar when content fits."""

    def __init__(self, master: tk.Misc, *, bg: str = _BG) -> None:
        super().__init__(master, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, bd=0, highlightthickness=0)
        self.vbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview, style="FreeTG.Vertical.TScrollbar")
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self._vbar_visible = False
        self.canvas.configure(yscrollcommand=self.vbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)

        self.inner.bind("<Configure>", self._sync_scroll)
        self.canvas.bind("<Configure>", self._on_canvas_resize)
        self._wheel_bound = False
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)
        self.bind("<Destroy>", self._unbind_wheel, add="+")

    def _bind_wheel(self, _event=None) -> None:
        if not self._wheel_bound and self.canvas.winfo_exists():
            self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)
            self._wheel_bound = True

    def _unbind_wheel(self, _event=None) -> None:
        if self._wheel_bound:
            self._wheel_bound = False
            try:
                self.canvas.unbind_all("<MouseWheel>")
            except tk.TclError:
                pass

    def _sync_scroll(self, _event=None) -> None:
        if not self.canvas.winfo_exists():
            return
        bbox = self.canvas.bbox("all")
        if not bbox:
            return
        self.canvas.configure(scrollregion=bbox)
        content_h = bbox[3] - bbox[1]
        view_h = self.canvas.winfo_height()
        need_bar = view_h > 20 and content_h > view_h + 2
        if need_bar and not self._vbar_visible:
            self.vbar.pack(side="right", fill="y", padx=(4, 0))
            self._vbar_visible = True
        elif not need_bar and self._vbar_visible:
            self.vbar.pack_forget()
            self._vbar_visible = False
            self.canvas.yview_moveto(0.0)

    def _on_canvas_resize(self, event) -> None:
        if not self.canvas.winfo_exists():
            return
        self.canvas.itemconfigure(self._win_id, width=max(100, event.width))
        self.after_idle(self._sync_scroll)

    def _on_mousewheel(self, event) -> None:
        if not self.canvas.winfo_exists():
            self._unbind_wheel()
            return
        if self._vbar_visible:
            self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")


class ProxyController:
    """Manages BloodCoreEngine or FreeTGProxyServer lifecycle behind a unified interface."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._op_lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._server: Optional[FreeTGProxyServer] = None
        self._bloodcore: Optional[BloodCoreEngine] = None
        self._active_engine: str = "python"
        self._active_cfg: Dict[str, Any] = {}
        self._last_error: Optional[str] = None
        self._autotune_thread: Optional[threading.Thread] = None
        self._autotune_cancel = threading.Event()
        self._watch_stop = threading.Event()
        self._watch_thread: Optional[threading.Thread] = None
        self._watch_cfg: Dict[str, Any] = {}

    @property
    def active_engine(self) -> str:
        with self._lock:
            return self._active_engine

    def is_running(self) -> bool:
        with self._lock:
            if self._bloodcore is not None:
                return self._bloodcore.is_running()
            return bool(self._thread and self._thread.is_alive() and self._server is not None)

    @property
    def last_error(self) -> Optional[str]:
        return self._last_error

    @staticmethod
    def _select_engine(cfg: Dict[str, Any]) -> Tuple[str, Optional[Path]]:
        pref = str(cfg.get("engine", "auto")).strip().lower()
        if pref not in ("auto", "bloodcore", "python"):
            pref = "auto"
        mode = str(cfg.get("mode", "auto")).strip().lower()
        if pref == "python":
            return "python", None
        bin_path = resolve_bloodcore_binary()
        if pref == "bloodcore":
            if bin_path is not None:
                return "bloodcore", bin_path
            log.warning(
                "Engine 'bloodcore' requested, but freetg-bloodcore binary was not found; "
                "falling back to Python engine"
            )
            return "python", None
        # auto: prefer BloodCore unless stateless V2 (/v2/slice) is explicitly selected
        if mode == "v2":
            log.info("Mode 'v2' selected; using Python engine for stateless /v2/slice support")
            return "python", None
        if bin_path is not None:
            return "bloodcore", bin_path
        return "python", None

    def start(
        self,
        cfg: Dict[str, Any],
        on_error: Optional[Callable[[str], None]] = None,
        *,
        stats_interval: float = 30.0,
        wait_ready: float = 10.0,
    ) -> Tuple[bool, Optional[str]]:
        with self._op_lock:
            return self._start_unlocked(
                cfg, on_error=on_error, stats_interval=stats_interval, wait_ready=wait_ready
            )

    def _start_unlocked(
        self,
        cfg: Dict[str, Any],
        on_error: Optional[Callable[[str], None]] = None,
        *,
        stats_interval: float = 30.0,
        wait_ready: float = 10.0,
    ) -> Tuple[bool, Optional[str]]:
        with self._lock:
            if self._bloodcore is not None and self._bloodcore.is_running():
                return True, None
            if self._thread and self._thread.is_alive():
                return True, None
            self._last_error = None

        bypass_mode = str(cfg.get("bypass_mode", "auto")).lower()
        desync_profile = str(cfg.get("desync_profile", "auto")).lower()
        include_tg_web = bool(cfg.get("tg_web_bypass", False))
        if bypass_mode in ("windivert", "windivert1"):
            eng = "zapret1" if bypass_mode == "windivert1" else "zapret2"
            prof = ZAPRET2_PROFILE_ORDER[0] if desync_profile == "auto" else desync_profile
            if cfg.get("builtin_desync", True) and not desync_manager.is_external_winws_running():
                ok_w, err_w = desync_manager.start(
                    str(cfg.get("worker_domain", "")),
                    profile=prof,
                    engine=eng,
                    include_tg_web=include_tg_web,
                )
                if not ok_w and err_w:
                    log.warning("Failed to start forced %s bypass: %s", eng, err_w)
        elif bypass_mode in ("port80", "tls_frag", "tls_record_split", "tls_multi_cut", "direct") or not cfg.get("builtin_desync", True):
            desync_manager.stop()

        try:
            engine_cfg = to_freetg_config(cfg, stats_interval=stats_interval)
        except Exception as exc:
            err = f"Некорректная конфигурация прокси: {exc}"
            self._last_error = err
            if on_error:
                on_error(err)
            return False, err

        selected_engine, bin_path = self._select_engine(cfg)
        pref_engine = str(cfg.get("engine", "auto")).strip().lower()
        if selected_engine == "bloodcore" and bin_path is not None:
            bc = BloodCoreEngine(bin_path)
            ok_bc, err_bc = bc.start(cfg, stats_interval=1.0, wait_ready=wait_ready)
            if ok_bc:
                with self._lock:
                    self._bloodcore = bc
                    self._active_engine = "bloodcore"
                    self._active_cfg = dict(cfg)
                log.info("ProxyController started BloodCore native engine (%s)", bin_path.name)
                return True, None

            low_err = str(err_bc or "").lower()
            is_port_conflict = any(
                tok in low_err for tok in ("10048", "address already in use", "eaddrinuse", "bind")
            )
            if pref_engine == "auto" and not is_port_conflict:
                log.warning(
                    "BloodCore failed to start (%s); falling back to Python FreeTGProxyServer",
                    err_bc,
                )
            else:
                err_msg = (
                    _format_listen_error(engine_cfg.host, engine_cfg.ports[0], OSError(err_bc))
                    if is_port_conflict
                    else (err_bc or "Не удалось запустить BloodCore")
                )
                self._last_error = err_msg
                if on_error:
                    on_error(err_msg)
                return False, err_msg

        ready = threading.Event()
        start_error: Dict[str, Optional[str]] = {"msg": None}

        def _worker() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            stop_ev = asyncio.Event()
            server = FreeTGProxyServer(engine_cfg)

            with self._lock:
                self._loop = loop
                self._stop_event = stop_ev
                self._server = server
                self._active_engine = "python"
                self._active_cfg = dict(cfg)

            async def _runner() -> None:
                try:
                    await server.start()
                except Exception as exc:
                    err_msg = _format_listen_error(engine_cfg.host, engine_cfg.ports[0], exc)
                    start_error["msg"] = err_msg
                    self._last_error = err_msg
                    log.exception("Failed to start FreeTGProxyServer")
                    ready.set()
                    if on_error:
                        on_error(err_msg)
                    return

                ready.set()
                try:
                    await stop_ev.wait()
                finally:
                    await server.stop()

            try:
                loop.run_until_complete(_runner())
            except Exception as exc:
                err_msg = str(exc)
                if not ready.is_set():
                    start_error["msg"] = err_msg
                    ready.set()
                log.exception("Proxy thread exited unexpectedly")
            finally:
                pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                try:
                    loop.run_until_complete(loop.shutdown_asyncgens())
                except Exception:
                    pass
                loop.close()
                with self._lock:
                    self._loop = None
                    self._stop_event = None
                    self._server = None

        thread = threading.Thread(target=_worker, daemon=True, name="freetg-proxy")
        with self._lock:
            self._thread = thread
        thread.start()

        if wait_ready > 0:
            ready.wait(timeout=wait_ready)
        if start_error["msg"]:
            return False, start_error["msg"]
        return True, None

    def stop(self, timeout: float = 5.0, *, stop_desync: bool = True) -> None:
        with self._op_lock:
            self._stop_unlocked(timeout=timeout, stop_desync=stop_desync)

    def _stop_unlocked(self, timeout: float = 5.0, *, stop_desync: bool = True) -> None:
        self._autotune_cancel.set()
        self.stop_zapret_watcher()
        with self._lock:
            bc = self._bloodcore
            self._bloodcore = None
            loop = self._loop
            stop_ev = self._stop_event
            thread = self._thread

        if bc is not None:
            bc.stop(timeout=timeout)

        if loop is not None and stop_ev is not None:
            try:
                loop.call_soon_threadsafe(stop_ev.set)
            except RuntimeError:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():
                log.warning("Proxy thread did not stop cleanly within %.1fs", timeout)

        with self._lock:
            self._thread = None
            self._server = None
            self._loop = None
            self._stop_event = None

        if stop_desync:
            desync_manager.stop()

    def restart(
        self,
        cfg: Dict[str, Any],
        on_error: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, Optional[str]]:
        with self._op_lock:
            log.info("Restarting FreeTG proxy...")
            self._stop_unlocked(timeout=5.0, stop_desync=False)
            time.sleep(0.25)
            return self._start_unlocked(cfg, on_error=on_error)

    def handle_system_resume(self) -> None:
        """Reset transient cooldowns and flush stale idle sockets immediately after OS wake-up."""
        with self._lock:
            bc = self._bloodcore
            srv = self._server
            loop = self._loop
        if bc is not None and bc.is_running():
            log.info("OS resume detected (WM_POWERBROADCAST); sending BloodCore resume command")
            bc.handle_system_resume()
            return
        if srv is None or loop is None or loop.is_closed():
            return
        log.info("OS resume detected (WM_POWERBROADCAST); flushing stale idle sockets & cooldowns")
        try:
            loop.call_soon_threadsafe(srv.carousel.clear_all_cooldowns)
            asyncio.run_coroutine_threadsafe(srv.carousel.flush_stream_idle(), loop)
        except RuntimeError:
            pass

    def run_auto_tune_async(
        self,
        cfg: Dict[str, Any],
        on_notice: Optional[Callable[[str], None]] = None,
    ) -> None:
        """Router-safe 4-stage probe: Direct 443 -> CF Port 80 -> TLS frag 443 -> zapret2 profiles."""
        if str(cfg.get("bypass_mode", "auto")).lower() != "auto":
            return
        if not cfg.get("auto_tune", True):
            return
        if self._autotune_thread is not None and self._autotune_thread.is_alive():
            return

        cancel_ev = threading.Event()
        self._autotune_cancel = cancel_ev
        include_tg_web = bool(cfg.get("tg_web_bypass", False))

        def _tune() -> None:
            with self._lock:
                bc = self._bloodcore
                srv = self._server
                loop = self._loop
                active_cfg = dict(self._active_cfg)
            bc_active = bc is not None and bc.is_running()
            if (not bc_active and (srv is None or loop is None)) or cancel_ev.is_set():
                return

            if srv is not None:
                worker_domain = srv.config.worker_domain
                active_mode = srv.config.mode
                init_frag = bool(srv.carousel.frag_tls)
            else:
                worker_domain = sanitize_worker_domain(str(active_cfg.get("worker_domain", "")))
                active_mode = str(active_cfg.get("mode", "auto")).lower()
                if active_mode not in ("auto", "v1", "v2"):
                    active_mode = "auto"
                init_frag = bool(active_cfg.get("frag_tls", False))
            init_strategy = resolve_frag_strategy(active_cfg) or ("record2" if init_frag else "none")

            notes: List[str] = []

            def _apply_live_flags(*, frag: bool, port80: bool, strategy: Optional[str] = None) -> None:
                if cancel_ev.is_set():
                    return
                with self._lock:
                    cur_bc = self._bloodcore
                    cur_srv = self._server
                if bc is not None and cur_bc is bc:
                    bc.set_live_bypass(
                        frag_tls=frag,
                        frag_strategy=strategy if strategy is not None else ("record2" if frag else "none"),
                        prefer_port80_cf=port80,
                    )
                    return
                if srv is None or loop is None or cur_srv is not srv:
                    return
                srv.carousel.frag_tls = frag
                srv.carousel.prefer_port80_cf = port80
                try:
                    loop.call_soon_threadsafe(srv.carousel.clear_all_cooldowns)
                    asyncio.run_coroutine_threadsafe(srv.carousel.flush_stream_idle(), loop)
                except RuntimeError:
                    pass

            if bc_active and bc is not None:
                try:
                    if cancel_ev.is_set():
                        return
                    # 1. Direct Port 443 via BloodCore native probe_deep_stream
                    ok443, sent_b, err443 = bc.probe_deep_stream(dc=2, target_bytes=22000)
                    if ok443 or cancel_ev.is_set():
                        if ok443:
                            log.info("Auto-tune check passed on Port 443 (BloodCore): %dB OK", sent_b)
                        return

                    # 2. CF Port 80 (driverless, safe alongside external/router zapret)
                    log.warning("Port 443 check failed (%s at %dB); trying CF Port 80 (BloodCore)", err443, sent_b)
                    _apply_live_flags(frag=False, port80=True, strategy="none")
                    ok80, sent80, err80 = bc.probe_deep_stream(dc=2, target_bytes=22000)
                    if cancel_ev.is_set():
                        return
                    if ok80:
                        notes.append("включён режим CF Port 80 (без драйверов)")
                        log.info("Auto-tune switched to CF Port 80 (%dB OK)", sent80)
                    else:
                        # 3. TLS frag on Port 443 (no driver needed)
                        log.warning("CF Port 80 failed (%s); trying TLS ClientHello frag on 443 (BloodCore)", err80)
                        _apply_live_flags(frag=True, port80=False, strategy="record2")
                        ok_frag, sent_frag, err_frag = bc.probe_deep_stream(dc=2, target_bytes=22000)
                        if cancel_ev.is_set():
                            return
                        if ok_frag:
                            notes.append("включена TLS-фрагментация (порт 443)")
                            log.info("Auto-tune enabled TLS frag record2 (%dB OK)", sent_frag)
                        elif desync_manager.is_external_winws_running():
                            _apply_live_flags(frag=init_frag, port80=False, strategy=init_strategy)
                            notes.append(
                                "обнаружен внешний zapret, но Cloudflare (443/80) недоступен; "
                                "добавьте домены .co.uk / IP CF в ваш zapret или отключите его"
                            )
                        elif cfg.get("builtin_desync", True):
                            # 4. Built-in zapret2 profiles (stops automatically if all profiles fail)
                            _apply_live_flags(frag=False, port80=False, strategy="none")
                            pref_prof = str(cfg.get("desync_profile", "auto")).lower()
                            profiles = (
                                list(ZAPRET2_PROFILE_ORDER)
                                if pref_prof == "auto"
                                else [pref_prof]
                            )
                            winws2_worked = False
                            last_w_err: Optional[str] = None
                            for prof in profiles:
                                if cancel_ev.is_set():
                                    return
                                ok_w, err_w = desync_manager.start(
                                    worker_domain,
                                    profile=prof,
                                    engine="zapret2",
                                    include_tg_web=include_tg_web,
                                )
                                if not ok_w:
                                    last_w_err = err_w
                                    break
                                re_ok, re_sent, re_err = bc.probe_deep_stream(dc=2, target_bytes=22000)
                                if cancel_ev.is_set():
                                    return
                                if re_ok:
                                    winws2_worked = True
                                    label = ZAPRET2_PROFILE_LABELS.get(prof, prof)
                                    notes.append(f"активирован zapret2 ({label})")
                                    log.info("Auto-tune activated zapret2 profile %s (%dB OK)", prof, re_sent)
                                    break
                                log.warning("zapret2 profile %s did not pass: %s", prof, re_err)
                            if not winws2_worked and not cancel_ev.is_set():
                                desync_manager.stop()
                                _apply_live_flags(frag=init_frag, port80=False, strategy=init_strategy)
                                if last_w_err:
                                    notes.append(f"zapret2 не запущен: {last_w_err}")
                                else:
                                    notes.append("все профили zapret2 не прошли проверку; обход остановлен")
                        else:
                            _apply_live_flags(frag=init_frag, port80=False, strategy=init_strategy)
                except Exception as exc:
                    log.debug("Auto-tune check (BloodCore) skipped: %r", exc)

                if on_notice and notes and not cancel_ev.is_set():
                    on_notice("Автоподбор обхода: " + "; ".join(notes))
                return

            async def _probe_once(*, use_frag: bool = False, prefer_port80: bool = False) -> Tuple[bool, int, Optional[str]]:
                probe_pool = DcCarouselPool(
                    worker_domain=worker_domain,
                    mode=active_mode,
                    pool_size=0,
                    frag_tls=use_frag,
                    prefer_port80_cf=prefer_port80,
                    allow_port80_fallback=False,
                    auto_tls_frag=False,
                )
                try:
                    await probe_pool.initialize()
                    deep_ok, sent_b, deep_err = await probe_pool.probe_deep_stream(dc=2, target_bytes=22000)
                    if not deep_ok:
                        return False, sent_b, deep_err
                    try:
                        _, err203 = await _probe_dc_via_worker(probe_pool, 203)
                    except Exception as exc203:
                        return False, sent_b, f"DC203: {exc203}"
                    if err203 is not None:
                        return False, sent_b, f"DC203: {err203}"
                    return True, sent_b, None
                finally:
                    await probe_pool.close()

            probe_loop = asyncio.new_event_loop()
            asyncio.set_event_loop(probe_loop)
            try:
                if cancel_ev.is_set():
                    return
                # 1. Direct Port 443 (works out-of-the-box with router zapret1/zapret2 or open CF)
                ok443, sent_b, err443 = probe_loop.run_until_complete(
                    _probe_once(use_frag=init_frag, prefer_port80=False)
                )
                if ok443 or cancel_ev.is_set():
                    if ok443:
                        log.info("Auto-tune check passed on Port 443: %dB + DC203 OK", sent_b)
                    return

                # 2. CF Port 80 (driverless, safe alongside external/router zapret)
                log.warning("Port 443 check failed (%s at %dB); trying CF Port 80", err443, sent_b)
                ok80, sent80, err80 = probe_loop.run_until_complete(
                    _probe_once(use_frag=False, prefer_port80=True)
                )
                if cancel_ev.is_set():
                    return
                if ok80:
                    _apply_live_flags(frag=False, port80=True)
                    notes.append("включён режим CF Port 80 (без драйверов)")
                    log.info("Auto-tune switched to CF Port 80 (%dB OK)", sent80)
                else:
                    # 3. TLS TCP-segment frag on Port 443 (no driver needed)
                    log.warning("CF Port 80 failed (%s); trying TLS ClientHello frag on 443", err80)
                    ok_frag, sent_frag, err_frag = probe_loop.run_until_complete(
                        _probe_once(use_frag=True, prefer_port80=False)
                    )
                    if cancel_ev.is_set():
                        return
                    if ok_frag:
                        _apply_live_flags(frag=True, port80=False)
                        notes.append("включена TLS-фрагментация (порт 443)")
                        log.info("Auto-tune enabled TCP-segment TLS frag (%dB OK)", sent_frag)
                    elif desync_manager.is_external_winws_running():
                        notes.append(
                            "обнаружен внешний zapret, но Cloudflare (443/80) недоступен; "
                            "добавьте домены .co.uk / IP CF в ваш zapret или отключите его"
                        )
                    elif cfg.get("builtin_desync", True):
                        # 4. Built-in zapret2 profiles (stops automatically if all profiles fail)
                        pref_prof = str(cfg.get("desync_profile", "auto")).lower()
                        profiles = (
                            list(ZAPRET2_PROFILE_ORDER)
                            if pref_prof == "auto"
                            else [pref_prof]
                        )
                        winws2_worked = False
                        last_w_err: Optional[str] = None
                        for prof in profiles:
                            if cancel_ev.is_set():
                                return
                            ok_w, err_w = desync_manager.start(
                                worker_domain,
                                profile=prof,
                                engine="zapret2",
                                include_tg_web=include_tg_web,
                            )
                            if not ok_w:
                                last_w_err = err_w
                                break
                            re_ok, re_sent, re_err = probe_loop.run_until_complete(
                                _probe_once(use_frag=False, prefer_port80=False)
                            )
                            if cancel_ev.is_set():
                                return
                            if re_ok:
                                winws2_worked = True
                                label = ZAPRET2_PROFILE_LABELS.get(prof, prof)
                                notes.append(f"активирован zapret2 ({label})")
                                _apply_live_flags(frag=False, port80=False)
                                log.info("Auto-tune activated zapret2 profile %s (%dB OK)", prof, re_sent)
                                break
                            log.warning("zapret2 profile %s did not pass: %s", prof, re_err)
                        if not winws2_worked and not cancel_ev.is_set():
                            desync_manager.stop()
                            if last_w_err:
                                notes.append(f"zapret2 не запущен: {last_w_err}")
                            else:
                                notes.append("все профили zapret2 не прошли проверку; обход остановлен")
            except Exception as exc:
                log.debug("Auto-tune check skipped: %r", exc)
            finally:
                probe_loop.close()

            if on_notice and notes and not cancel_ev.is_set():
                on_notice("Автоподбор обхода: " + "; ".join(notes))

        self._autotune_thread = threading.Thread(target=_tune, daemon=True, name="freetg-autotune")
        self._autotune_thread.start()

    def update_watch_config(self, cfg: Dict[str, Any]) -> None:
        self._watch_cfg = dict(cfg)

    def start_zapret_watcher(
        self,
        cfg: Dict[str, Any],
        on_notice: Optional[Callable[[str], None]] = None,
    ) -> None:
        """Monitor external winws/winws2 so built-in zapret2 yields cleanly without WinDivert conflicts."""
        self.stop_zapret_watcher()
        self._watch_cfg = dict(cfg)
        self._watch_stop.clear()

        def _watch() -> None:
            was_external = desync_manager.is_external_winws_running()
            while not self._watch_stop.wait(3.0):
                if not self.is_running():
                    continue
                if desync_manager.yield_if_external_running():
                    was_external = True
                    if on_notice:
                        on_notice(
                            "Обнаружен внешний zapret/zapret2 — встроенный модуль остановлен без сброса драйвера"
                        )
                    continue
                now_external = desync_manager.is_external_winws_running()
                if was_external and not now_external:
                    log.info("External zapret stopped; triggering auto-tune check")
                    if self._watch_cfg.get("auto_tune", True):
                        self.run_auto_tune_async(self._watch_cfg, on_notice=on_notice)
                was_external = now_external

        self._watch_thread = threading.Thread(target=_watch, daemon=True, name="freetg-zapret-watch")
        self._watch_thread.start()

    def stop_zapret_watcher(self) -> None:
        self._watch_stop.set()
        t = self._watch_thread
        if t is not None and t.is_alive() and threading.current_thread() is not t:
            t.join(timeout=1.0)
        self._watch_thread = None

    def get_status_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            bc = self._bloodcore
            srv = self._server
            running = bool(self._thread and self._thread.is_alive() and srv is not None)
            active_eng = self._active_engine
        if bc is not None:
            snap = bc.get_status_snapshot()
            if not snap.get("running") and not snap.get("err") and self._last_error:
                snap["err"] = self._last_error
            return snap
        if not running or srv is None:
            return {"running": False, "err": self._last_error, "engine": active_eng}
        st = srv.carousel.stats
        health = srv.carousel.get_pool_health()
        last_route = health.get("last_route")
        prefer_port80 = bool(getattr(srv.carousel, "prefer_port80_cf", False))
        frag_tls = bool(srv.carousel.frag_tls)
        desync_detail = ""
        if desync_manager.is_external_winws_running():
            desync_label = "TG Direct · zapret" if last_route == "tg_direct" else "внешний zapret"
        elif desync_manager.is_running():
            eng = desync_manager.active_engine or "zapret2"
            prof = desync_manager.active_profile or ""
            desync_label = f"TG Direct · {eng}" if last_route == "tg_direct" else eng
            desync_detail = prof
        elif prefer_port80:
            desync_label = "CF Port 80"
        elif frag_tls:
            desync_label = "TLS-фраг"
        elif last_route == "tg_direct":
            desync_label = "TG Direct WS"
        else:
            desync_label = "CF Port 443"
        return {
            "running": True,
            "mode": srv.carousel.active_mode.upper(),
            "active_conns": srv._connections_active,
            "total_conns": srv._connections_total,
            "reqs_ok": st.requests_ok,
            "reqs_failed": st.requests_failed,
            "tx": _human_bytes(st.bytes_tx),
            "rx": _human_bytes(st.bytes_rx),
            "tx_ru": _human_bytes_ru(st.bytes_tx),
            "rx_ru": _human_bytes_ru(st.bytes_rx),
            "idle": srv.carousel.active_idle_count(),
            "desync": desync_label,
            "desync_detail": desync_detail,
            "domains_healthy": health["domains_healthy"],
            "domains_total": health["domains_total"],
            "has_custom_worker": health["has_custom_worker"],
            "workers_healthy": health["workers_healthy"],
            "workers_total": health["workers_total"],
            "workers_429": health["workers_429"],
            "network_state": health["network_state"],
            "last_rtt_ms": health["last_rtt_ms"],
            "last_dc": health["last_dc"],
            "last_route": last_route,
            "engine": "python",
        }


async def _probe_dc_via_worker(pool: DcCarouselPool, dc: int) -> Tuple[int, Optional[str]]:
    """Send a genuine MTProto req_pq_multi packet through Worker and check resPQ."""
    nonce = os.urandom(16)
    msg_id = int(time.time() * (2**32)) & ~3
    req_body = struct.pack("<QQII", 0, msg_id, 20, 0xBE7E8EF1) + nonce

    sock = await pool.acquire_stream_socket(dc, False)
    try:
        init_bytes, tg_enc, tg_dec = generate_relay_init(PROTO_TAG_SECURE, dc)
        framed = encode_mtproto_reply(req_body, PROTO_TAG_SECURE)
        enc_framed = tg_enc.update(framed)
        if sock.is_cf_direct:
            await sock.send_ws(init_bytes)
            await sock.send_ws(enc_framed)
        else:
            await sock.send_ws(init_bytes + enc_framed)
        chunk = await sock.recv_ws(timeout=6.0)
        if not chunk:
            return dc, "соединение закрыто без ответа"
        plain = tg_dec.update(chunk)
        if b"\x63\x24\x16\x05" in plain:
            return dc, None
        return dc, f"неожиданный ответ ({len(plain)} Б)"
    finally:
        await sock.close()


async def test_worker_connectivity_async(
    worker_domain: str,
    mode: str,
    frag_tls: bool,
    *,
    bypass_mode: str = "auto",
    desync_profile: str = "auto",
    builtin_desync: bool = True,
    tg_web_bypass: bool = False,
    auto_tune: bool = True,
    controller: Optional[ProxyController] = None,
) -> Tuple[str, bool]:
    domain = sanitize_worker_domain(worker_domain)
    bmode = (bypass_mode or "auto").lower()
    dprof = (desync_profile or "auto").lower()
    target_label = domain if domain else "публичный пул CF (20 доменов)"
    prev_desync_state = desync_manager.snapshot_state()
    desync_touched = False

    async def _run_suite(
        use_frag: bool, prefer_port80: bool = False
    ) -> Tuple[bool, list, list, str, bool, int, Optional[str]]:
        pool = DcCarouselPool(
            worker_domain=domain,
            mode=mode,
            pool_size=0,
            frag_tls=use_frag,
            prefer_port80_cf=prefer_port80,
            allow_port80_fallback=False,
            auto_tls_frag=False,
        )
        try:
            await pool.initialize()
            dcs = (4, 203)
            results = await asyncio.gather(
                *(_probe_dc_via_worker(pool, dc) for dc in dcs),
                return_exceptions=True,
            )
            ok_dcs = []
            fail_lines = []
            for idx, res in enumerate(results):
                dc = dcs[idx]
                if isinstance(res, Exception):
                    fail_lines.append(f"DC{dc}: {res}")
                else:
                    dc_id, err = res
                    if err is None:
                        ok_dcs.append(f"DC{dc_id}")
                    else:
                        fail_lines.append(f"DC{dc_id}: {err}")

            deep_ok, deep_sent, deep_err = await pool.probe_deep_stream(dc=2, target_bytes=22000)
            if deep_ok:
                ok_dcs.insert(0, "DC2 (22 КБ ✓)")
            else:
                fail_lines.insert(0, f"DC2 (>16 КБ): {deep_err or 'обрыв'}")

            return (
                deep_ok and not fail_lines,
                ok_dcs,
                fail_lines,
                pool.active_mode.upper(),
                pool.frag_tls,
                deep_sent,
                deep_err,
            )
        finally:
            await pool.close()

    try:
        winws_note = ""
        if bmode == "port80":
            deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = await _run_suite(
                False, prefer_port80=True
            )
            winws_note = ", CF Port 80 (без драйвера)"
        elif bmode == "tls_frag":
            if prev_desync_state is not None:
                desync_manager.stop()
                desync_touched = True
            deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = await _run_suite(
                True, prefer_port80=False
            )
        elif bmode == "direct":
            if prev_desync_state is not None:
                desync_manager.stop()
                desync_touched = True
            deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = await _run_suite(
                False, prefer_port80=False
            )
            if desync_manager.is_external_winws_running():
                winws_note = ", внешний zapret"
        elif bmode in ("windivert", "windivert1"):
            eng = "zapret1" if bmode == "windivert1" else "zapret2"
            if builtin_desync and not desync_manager.is_external_winws_running():
                profiles = (
                    list(ZAPRET2_PROFILE_ORDER)
                    if (eng == "zapret2" and dprof == "auto")
                    else [dprof]
                )
                deep_ok = False
                ok_dcs, fail_lines, mode_label, effective_frag, deep_err = [], [], mode.upper(), False, None
                for prof in profiles:
                    desync_touched = True
                    ok_w, err_w = desync_manager.start(
                        domain, profile=prof, engine=eng, include_tg_web=tg_web_bypass
                    )
                    if not ok_w:
                        return f"✗ {target_label}: {eng} не запущен — {err_w}", False
                    deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = await _run_suite(
                        False, prefer_port80=False
                    )
                    winws_note = f", {eng} ({prof})" if eng == "zapret2" else ", zapret1 (winws.exe)"
                    if deep_ok:
                        break
            else:
                if desync_manager.is_external_winws_running():
                    winws_note = ", внешний zapret (встроенный отключён)"
                deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = await _run_suite(
                    False, prefer_port80=False
                )
        else:
            # Cascade: 443 -> Port 80 -> TLS frag -> zapret2 profiles
            deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = await _run_suite(
                False, prefer_port80=False
            )
            if not deep_ok:
                p80_res = await _run_suite(False, prefer_port80=True)
                if p80_res[0]:
                    deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = p80_res
                    winws_note = ", CF Port 80"
                else:
                    frag_res = await _run_suite(True, prefer_port80=False)
                    if frag_res[0]:
                        deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = frag_res
                    elif desync_manager.is_external_winws_running():
                        winws_note = ", внешний zapret активен (Cloudflare 443/80 не отвечает)"
                    elif builtin_desync and auto_tune:
                        profiles = list(ZAPRET2_PROFILE_ORDER) if dprof == "auto" else [dprof]
                        for prof in profiles:
                            desync_touched = True
                            ok_w, err_w = desync_manager.start(
                                domain, profile=prof, engine="zapret2", include_tg_web=tg_web_bypass
                            )
                            if not ok_w:
                                if err_w:
                                    fail_lines.append(f"zapret2: {err_w}")
                                break
                            z2_res = await _run_suite(False, prefer_port80=False)
                            if z2_res[0]:
                                deep_ok, ok_dcs, fail_lines, mode_label, effective_frag, _, deep_err = z2_res
                                winws_note = f", zapret2 ({prof})"
                                break
            elif desync_manager.is_external_winws_running():
                winws_note = ", внешний zapret"
            elif desync_manager.is_running():
                winws_note = f", {desync_manager.active_engine or 'zapret2'}"

        env_warn = ""
        if (not deep_ok or bmode in ("windivert", "windivert1")) and bmode != "direct":
            warnings = check_winws_environment()
            if warnings:
                env_warn = "\n⚠ " + "; ".join(warnings)

        frag_note = ", TLS-фраг вкл" if effective_frag else ""
        if deep_ok and len(ok_dcs) == 3:
            return (
                f"✓ Все датацентры ({', '.join(ok_dcs)}) работают: {target_label} "
                f"(режим {mode_label}{frag_note}{winws_note}).{env_warn}",
                effective_frag,
            )
        if ok_dcs:
            return (
                f"~ Частичный успех ({target_label}, режим {mode_label}{frag_note}{winws_note}):\n"
                f"✓ Доступны: {', '.join(ok_dcs)}\n"
                f"✗ Проблемы: {'; '.join(fail_lines)}{env_warn}",
                effective_frag,
            )
        return f"✗ {target_label} не проходит проверку:\n" + "\n".join(fail_lines) + env_warn, effective_frag
    except Exception as exc:
        return f"✗ Ошибка проверки {target_label}: {exc}", frag_tls
    finally:
        if desync_touched:
            desync_manager.restore_state(prev_desync_state)


class HumanizedErrorDialog:
    """Plain-language Russian error dialog with collapsible technical details."""

    def __init__(
        self,
        master: tk.Misc,
        err: Any,
        *,
        theme_pref: str = "auto",
        window_title: str = f"{APP_NAME} — Ошибка",
    ) -> None:
        info: HumanizedError = err if isinstance(err, HumanizedError) else humanize_error(err)
        p = get_theme_palette(theme_pref)
        self._p = p
        self._details_open = False

        self.win = tk.Toplevel(master)
        self.win.configure(bg=p["bg"])
        self.win.minsize(360, 220)
        self.win.geometry("460x270")
        _apply_window_branding(self.win, title=window_title, dark=(p["name"] == "dark"))

        outer = tk.Frame(self.win, bg=p["bg"])
        outer.pack(fill="both", expand=True, padx=18, pady=16)

        tk.Label(
            outer, text=info.title, bg=p["bg"], fg=p["status_err"],
            font=("Segoe UI", 11, "bold"), anchor="w", justify="left", wraplength=415,
        ).pack(fill="x", pady=(0, 8))

        tk.Label(
            outer, text=info.reason, bg=p["bg"], fg=p["text"],
            font=("Segoe UI", 9), anchor="w", justify="left", wraplength=415,
        ).pack(fill="x", pady=(0, 8))

        if info.action:
            act_box = tk.Frame(outer, bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
            act_box.pack(fill="x", pady=(0, 10))
            tk.Label(
                act_box, text=f"Что сделать: {info.action}", bg=p["surface"], fg=p["text"],
                font=("Segoe UI", 9), anchor="w", justify="left", wraplength=395,
            ).pack(fill="x", padx=10, pady=8)

        self._tech_frame = tk.Frame(outer, bg=p["input_bg"], highlightbackground=p["border"], highlightthickness=1)
        self._tech_lbl = tk.Label(
            self._tech_frame, text=info.technical, bg=p["input_bg"], fg=p["muted"],
            font=("Consolas", 8), anchor="w", justify="left", wraplength=395,
        )
        self._tech_lbl.pack(fill="x", padx=8, pady=6)

        self._toggle_btn = tk.Button(
            outer, text="▸ Технические детали", command=self._toggle_details,
            bg=p["bg"], fg=p["muted"], activebackground=p["bg"], activeforeground=p["text"],
            relief="flat", bd=0, anchor="w", cursor="hand2", font=("Segoe UI", 8, "bold"),
        )
        if info.technical:
            self._toggle_btn.pack(anchor="w", pady=(0, 8))

        footer = tk.Frame(outer, bg=p["bg"])
        footer.pack(fill="x", side="bottom")
        if info.technical:
            copy_btn = _make_btn(footer, "Копировать детали", lambda: self._copy_tech(info.technical, copy_btn), palette=p, compact=True)
            copy_btn.pack(side="left")
        _make_btn(footer, "Понятно", self.win.destroy, palette=p, primary=True).pack(side="right")

    def _toggle_details(self) -> None:
        self._details_open = not self._details_open
        if self._details_open:
            self._tech_frame.pack(fill="x", pady=(0, 8), before=self._toggle_btn)
            self._toggle_btn.configure(text="▾ Технические детали")
        else:
            self._tech_frame.pack_forget()
            self._toggle_btn.configure(text="▸ Технические детали")

    def _copy_tech(self, text: str, btn: tk.Button) -> None:
        self.win.clipboard_clear()
        self.win.clipboard_append(text)
        self.win.update()
        btn.configure(text="Скопировано ✓")


class ErrorGuideDialog:
    """Built-in troubleshooting guide with redacted log export and WinDivert cleanup."""

    def __init__(
        self,
        master: tk.Misc,
        cfg: Dict[str, Any],
        *,
        on_export_log: Optional[Callable[[], None]] = None,
        on_cleanup_winws: Optional[Callable[[], None]] = None,
    ) -> None:
        self._cfg = cfg
        p = get_theme_palette(str(cfg.get("theme", "auto")))
        _style_ttk(master, p)

        self.win = tk.Toplevel(master)
        self.win.configure(bg=p["bg"])
        self.win.minsize(380, 420)
        self.win.geometry("540x520")
        _apply_window_branding(self.win, title=f"{APP_NAME} — Справочник ошибок", dark=(p["name"] == "dark"))
        self._logo = _load_logo_photo(self.win, target_px=32)

        outer = tk.Frame(self.win, bg=p["bg"])
        outer.pack(fill="both", expand=True, padx=16, pady=(14, 10))

        hdr = tk.Frame(outer, bg=p["bg"])
        hdr.pack(fill="x", pady=(0, 10))
        if self._logo is not None:
            tk.Label(hdr, image=self._logo, bg=p["bg"]).pack(side="left", padx=(0, 10))
        col = tk.Frame(hdr, bg=p["bg"])
        col.pack(side="left", fill="x", expand=True)
        tk.Label(col, text="Справочник ошибок и диагностика", bg=p["bg"], fg=p["text"], font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x")
        tk.Label(col, text="Частые причины сбоев и быстрые решения без технических терминов", bg=p["bg"], fg=p["muted"], font=("Segoe UI", 8), anchor="w").pack(fill="x")

        scroll = _ScrollableFrame(outer, bg=p["bg"])
        scroll.pack(fill="both", expand=True)
        body = scroll.inner

        for idx, (title, cause, fix) in enumerate(ERROR_GUIDE_ENTRIES):
            if idx > 0:
                tk.Frame(body, bg=p["border"], height=1).pack(fill="x", pady=8)
            box = tk.Frame(body, bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
            box.pack(fill="x")
            inn = tk.Frame(box, bg=p["surface"])
            inn.pack(fill="x", padx=12, pady=9)
            tk.Label(inn, text=title, bg=p["surface"], fg=p["text"], font=("Segoe UI", 9, "bold"), anchor="w", justify="left", wraplength=465).pack(fill="x")
            tk.Label(inn, text=f"Причина: {cause}", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), anchor="w", justify="left", wraplength=465).pack(fill="x", pady=(4, 2))
            tk.Label(inn, text=f"Решение: {fix}", bg=p["surface"], fg=p["text"], font=("Segoe UI", 8), anchor="w", justify="left", wraplength=465).pack(fill="x")

        tk.Frame(self.win, bg=p["border"], height=1).pack(fill="x")
        foot = tk.Frame(self.win, bg=p["footer_bg"])
        foot.pack(fill="x")
        f_in = tk.Frame(foot, bg=p["footer_bg"])
        f_in.pack(fill="x", padx=16, pady=10)
        if on_export_log is not None:
            _make_btn(f_in, "Лог без секретов", on_export_log, palette=p, compact=True).pack(side="left", padx=(0, 6))
        if on_cleanup_winws is not None:
            _make_btn(f_in, "Очистить WinDivert", on_cleanup_winws, palette=p, compact=True).pack(side="left")
        _make_btn(f_in, "Закрыть", self.win.destroy, palette=p, primary=True).pack(side="right")


class FirstRunDialog:
    """Clean themed assistant with first-run port selector, Auto 1-click, and Manual MTProto setup."""

    def __init__(
        self,
        master: tk.Misc,
        cfg: Dict[str, Any],
        *,
        controller: Optional[ProxyController] = None,
        on_port_changed: Optional[Callable[[int], Tuple[bool, Optional[str]]]] = None,
        port_notice: str = "",
    ) -> None:
        self._cfg = deepcopy(cfg)
        self._controller = controller
        self._on_port_changed = on_port_changed
        self.accepted = False
        self.dont_show_again = True
        p = get_theme_palette(str(cfg.get("theme", "auto")))
        self._p = p
        _style_ttk(master, p)

        self.win = tk.Toplevel(master)
        self.win.configure(bg=p["bg"])
        self.win.minsize(400, 520)
        self.win.geometry("528x605")
        _apply_window_branding(
            self.win,
            title=f"{APP_NAME} v{__version__} — Подключение Telegram",
            dark=(p["name"] == "dark"),
        )
        self._logo = _load_logo_photo(self.win, target_px=38)

        outer = tk.Frame(self.win, bg=p["bg"])
        outer.pack(fill="both", expand=True, padx=18, pady=(14, 10))

        # Header
        hdr = tk.Frame(outer, bg=p["bg"])
        hdr.pack(fill="x", pady=(0, 10))
        if self._logo is not None:
            tk.Label(hdr, image=self._logo, bg=p["bg"]).pack(side="left", padx=(0, 12))
        title_col = tk.Frame(hdr, bg=p["bg"])
        title_col.pack(side="left", fill="x", expand=True)
        row_t = tk.Frame(title_col, bg=p["bg"])
        row_t.pack(fill="x")
        tk.Label(row_t, text=APP_NAME, bg=p["bg"], fg=p["text"], font=("Segoe UI", 13, "bold")).pack(side="left")
        tk.Label(row_t, text=f" v{__version__} ", bg=p["badge_bg"], fg=p["badge_fg"], font=("Consolas", 8)).pack(side="left", padx=(8, 0), pady=(2, 0))
        self._hdr_status_lbl = tk.Label(
            title_col,
            text="",
            bg=p["bg"], fg=p["status_ok"], font=("Segoe UI", 8), anchor="w", wraplength=400, justify="left",
        )
        self._hdr_status_lbl.pack(fill="x", pady=(2, 0))

        # Optional notice when default port 1080 was busy on first run
        if port_notice:
            notice_box = tk.Frame(outer, bg=p["surface"], highlightbackground=p["status_warn"], highlightthickness=1)
            notice_box.pack(fill="x", pady=(0, 9))
            tk.Label(
                notice_box, text=f"⚠ {port_notice}", bg=p["surface"], fg=p["status_warn"],
                font=("Segoe UI", 8), anchor="w", justify="left", wraplength=465,
            ).pack(fill="x", padx=10, pady=6)

        # Compact Port Picker Card (user request: choose port right on first run)
        port_card = tk.Frame(outer, bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        port_card.pack(fill="x", pady=(0, 10))
        p_in = tk.Frame(port_card, bg=p["surface"])
        p_in.pack(fill="x", padx=12, pady=9)

        p_top = tk.Frame(p_in, bg=p["surface"])
        p_top.pack(fill="x")
        tk.Label(p_top, text="Локальный порт:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 9, "bold")).pack(side="left")

        self._port_var = tk.StringVar(value=str(self._cfg.get("port", 1080)))
        self._port_spin = tk.Spinbox(
            p_top, from_=1, to=65535, textvariable=self._port_var, width=7,
            bg=p["input_bg"], fg=p["text"], buttonbackground=p["btn_bg"],
            insertbackground=p["text"], relief="flat",
            highlightthickness=1, highlightbackground=p["border"], highlightcolor=p["border_strong"],
            font=("Consolas", 9),
        )
        self._port_spin.pack(side="left", ipady=3, padx=(8, 6))
        self._port_var.trace_add("write", lambda *_a: self._check_port_indicator())

        self._apply_port_btn = _make_btn(p_top, "Применить", self._apply_selected_port, palette=p, compact=True)
        self._apply_port_btn.pack(side="left", padx=(0, 6))
        _make_btn(p_top, "Свободный", self._pick_auto_port, palette=p, compact=True).pack(side="left")

        p_bot = tk.Frame(p_in, bg=p["surface"])
        p_bot.pack(fill="x", pady=(6, 0))
        self._port_state_lbl = tk.Label(p_bot, text="", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), anchor="w")
        self._port_state_lbl.pack(side="left")

        presets_wrap = tk.Frame(p_bot, bg=p["surface"])
        presets_wrap.pack(side="right")
        tk.Label(presets_wrap, text="Быстро:", bg=p["surface"], fg=p["dim"], font=("Segoe UI", 8)).pack(side="left", padx=(0, 4))
        for preset in (1080, 1088, 8443):
            b = tk.Button(
                presets_wrap, text=str(preset), command=lambda v=preset: self._set_and_apply_port(v),
                bg=p["btn_bg"], fg=p["muted"], activebackground=p["btn_hover"], activeforeground=p["text"],
                relief="solid", bd=0, highlightthickness=1, highlightbackground=p["border"],
                padx=6, pady=1, cursor="hand2", font=("Consolas", 8),
            )
            b.pack(side="left", padx=(3, 0))

        # Segmented tab bar
        tab_track = tk.Frame(outer, bg=p["seg_track"], highlightbackground=p["border"], highlightthickness=1)
        tab_track.pack(fill="x", pady=(0, 10))
        card = tk.Frame(outer, bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        card.pack(fill="both", expand=True)

        auto_page = tk.Frame(card, bg=p["surface"])
        manual_page = tk.Frame(card, bg=p["surface"])

        self._tab_btns: List[tk.Button] = []

        def _select_tab(idx: int) -> None:
            for i, btn in enumerate(self._tab_btns):
                if i == idx:
                    btn.configure(bg=p["seg_active_bg"], fg=p["seg_active_fg"], font=("Segoe UI", 9, "bold"))
                else:
                    btn.configure(bg=p["seg_track"], fg=p["muted"], font=("Segoe UI", 9))
            if idx == 0:
                manual_page.pack_forget()
                auto_page.pack(fill="both", expand=True, padx=14, pady=14)
            else:
                auto_page.pack_forget()
                manual_page.pack(fill="both", expand=True, padx=14, pady=14)

        for i, lbl in enumerate(("Автоматически", "Вручную (пошагово)")):
            b = tk.Button(
                tab_track, text=lbl, command=lambda idx=i: _select_tab(idx),
                relief="flat", bd=0, padx=14, pady=6, cursor="hand2",
                activebackground=p["seg_active_bg"], activeforeground=p["seg_active_fg"],
            )
            b.pack(side="left", fill="x", expand=True, padx=2, pady=2)
            self._tab_btns.append(b)

        # Auto tab
        tk.Label(
            auto_page,
            text=(
                "Быстрое подключение в 1 клик:\n"
                "1. При необходимости выберите порт выше (если 1080 занят VPN/прокси).\n"
                "2. Нажмите кнопку ниже и подтвердите «Включить» в Telegram Desktop."
            ),
            bg=p["surface"], fg=p["text"], justify="left", anchor="w", wraplength=445, font=("Segoe UI", 9),
        ).pack(fill="x", pady=(0, 12))

        _make_btn(
            auto_page, "Открыть в Telegram", self._open_in_telegram, palette=p, primary=True
        ).pack(fill="x", ipady=3, pady=(0, 12))

        tk.Label(
            auto_page,
            text="Если Telegram не открылся автоматически — скопируйте ссылку в «Избранное»:",
            bg=p["surface"], fg=p["muted"], justify="left", anchor="w", wraplength=445, font=("Segoe UI", 8),
        ).pack(fill="x", pady=(0, 5))

        link_row = tk.Frame(auto_page, bg=p["surface"])
        link_row.pack(fill="x", pady=(0, 10))
        self._url_entry = tk.Entry(
            link_row, bg=p["input_bg"], fg=p["text"], readonlybackground=p["input_bg"],
            relief="flat", highlightthickness=1, highlightbackground=p["border"], font=("Consolas", 9),
        )
        self._url_entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
        self._copy_u_btn = _make_btn(link_row, "Копировать", lambda: self._copy_text(tg_proxy_url(self._cfg), self._copy_u_btn), palette=p)
        self._copy_u_btn.pack(side="right")

        tk.Label(
            auto_page,
            text="После закрытия окна FreeTG остаётся работать в системном трее рядом с часами.",
            bg=p["surface"], fg=p["dim"], anchor="w", wraplength=445, font=("Segoe UI", 8),
        ).pack(fill="x", pady=(6, 0))

        # Manual tab
        tk.Label(
            manual_page,
            text=(
                "Пошаговое добавление в Telegram Desktop:\n"
                "1. Настройки → Продвинутые → Тип соединения\n"
                "2. Использовать собственный прокси → Добавить прокси → MTProto\n"
                "3. Вставьте три поля ниже и нажмите «Сохранить»:"
            ),
            bg=p["surface"], fg=p["text"], justify="left", anchor="w", wraplength=445, font=("Segoe UI", 9),
        ).pack(fill="x", pady=(0, 10))

        self._manual_entries: Dict[str, tk.Entry] = {}
        for key, field_title in (
            ("host", "Сервер:"),
            ("port", "Порт:"),
            ("secret", "Ключ (dd...):"),
        ):
            tk.Label(manual_page, text=field_title, bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8, "bold"), anchor="w").pack(fill="x")
            row = tk.Frame(manual_page, bg=p["surface"])
            row.pack(fill="x", pady=(2, 8))
            ent = tk.Entry(
                row, bg=p["input_bg"], fg=p["text"], readonlybackground=p["input_bg"],
                relief="flat", highlightthickness=1, highlightbackground=p["border"], font=("Consolas", 9),
            )
            ent.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
            self._manual_entries[key] = ent
            cb_btn = _make_btn(row, "Копировать", lambda: None, palette=p)
            cb_btn.configure(command=lambda e=ent, b=cb_btn: self._copy_text(e.get(), b))
            cb_btn.pack(side="right")

        self._sync_connection_fields()
        self._check_port_indicator()
        _select_tab(0)

        # Footer
        tk.Frame(self.win, bg=p["border"], height=1).pack(fill="x")
        foot = tk.Frame(self.win, bg=p["footer_bg"])
        foot.pack(fill="x")
        f_in = tk.Frame(foot, bg=p["footer_bg"])
        f_in.pack(fill="x", padx=18, pady=(8, 6))
        self._dont_show_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            f_in, text="Больше не показывать при запуске", variable=self._dont_show_var,
            bg=p["footer_bg"], fg=p["text"], selectcolor=p["check_bg"],
            activebackground=p["footer_bg"], activeforeground=p["text"], font=("Segoe UI", 9),
        ).pack(side="left")
        _make_btn(f_in, "Готово", self._on_finish, palette=p, primary=True).pack(side="right")
        _build_micro_credit(foot, p, bg=p["footer_bg"]).pack(fill="x", pady=(0, 7))
        self.win.protocol("WM_DELETE_WINDOW", self._on_finish)

    @staticmethod
    def _set_readonly_entry(ent: tk.Entry, value: str) -> None:
        ent.configure(state="normal")
        ent.delete(0, tk.END)
        ent.insert(0, value)
        ent.configure(state="readonly")

    def _sync_connection_fields(self) -> None:
        p = self._p
        link_host = get_link_host(str(self._cfg.get("host", "127.0.0.1")))
        port = int(self._cfg.get("port", 1080))
        try:
            clean_secret = normalize_secret(str(self._cfg.get("secret", ""))).hex()
        except Exception:
            clean_secret = str(self._cfg.get("secret", ""))
        prefixed_secret = f"dd{clean_secret}"
        url = tg_proxy_url(self._cfg)

        self._set_readonly_entry(self._url_entry, url)
        self._set_readonly_entry(self._manual_entries["host"], link_host)
        self._set_readonly_entry(self._manual_entries["port"], str(port))
        self._set_readonly_entry(self._manual_entries["secret"], prefixed_secret)

        worker_txt = self._cfg.get("worker_domain") or "Публичный пул Cloudflare"
        running = True if self._controller is None else self._controller.is_running()
        if running:
            self._hdr_status_lbl.configure(
                text=f"● Прокси запущен на {link_host}:{port} · {worker_txt}",
                fg=p["status_ok"],
            )
        else:
            self._hdr_status_lbl.configure(
                text=f"● Прокси остановлен · выберите свободный порт и нажмите «Применить»",
                fg=p["status_err"],
            )

    def _check_port_indicator(self) -> None:
        p = self._p
        raw = self._port_var.get().strip()
        try:
            val = int(raw)
            if not (1 <= val <= 65535):
                raise ValueError
        except ValueError:
            self._port_state_lbl.configure(text="Введите порт от 1 до 65535", fg=p["status_err"])
            return

        active_port = int(self._cfg.get("port", 1080))
        running = True if self._controller is None else self._controller.is_running()
        if val == active_port and running:
            self._port_state_lbl.configure(text=f"● Порт {val} активен (текущий)", fg=p["status_ok"])
            return

        host = str(self._cfg.get("host", "127.0.0.1")).strip() or "127.0.0.1"
        if is_port_available(host, val):
            self._port_state_lbl.configure(text=f"● Порт {val} свободен", fg=p["status_ok"])
        else:
            owner = get_port_owner_process(val)
            who = f" ({owner[1]})" if owner else ""
            self._port_state_lbl.configure(text=f"⚠ Порт {val} занят{who}", fg=p["status_err"])

    def _pick_auto_port(self) -> None:
        host = str(self._cfg.get("host", "127.0.0.1")).strip() or "127.0.0.1"
        cur = int(self._cfg.get("port", 1080))
        candidates = [p for p in (1088, 1081, 8443, 1443, 10808, 2080) if p != cur]
        free_p = find_free_port(host, preferred=candidates)
        self._set_and_apply_port(free_p)

    def _set_and_apply_port(self, port: int) -> None:
        self._port_var.set(str(port))
        self._apply_selected_port()

    def _apply_selected_port(self) -> bool:
        try:
            new_port = int(self._port_var.get().strip())
            if not (1 <= new_port <= 65535):
                raise ValueError
        except ValueError:
            HumanizedErrorDialog(self.win, "Порт должен быть числом от 1 до 65535.", theme_pref=self._p["name"])
            return False

        cur_port = int(self._cfg.get("port", 1080))
        running = True if self._controller is None else self._controller.is_running()
        if new_port == cur_port and running:
            self._check_port_indicator()
            return True

        if self._on_port_changed is not None:
            self._apply_port_btn.configure(state="disabled", text="...")
            self.win.update_idletasks()
            try:
                ok, err = self._on_port_changed(new_port)
            finally:
                if self.win.winfo_exists():
                    self._apply_port_btn.configure(state="normal", text="Применить")
            if not ok:
                HumanizedErrorDialog(self.win, err or f"Не удалось запустить прокси на порту {new_port}", theme_pref=self._p["name"])
                self._check_port_indicator()
                return False

        self._cfg["port"] = new_port
        self._sync_connection_fields()
        self._check_port_indicator()
        return True

    def _open_in_telegram(self) -> None:
        try:
            typed_port = int(self._port_var.get().strip())
            if typed_port != int(self._cfg.get("port", 1080)):
                if not self._apply_selected_port():
                    return
        except ValueError:
            pass
        _open_tg_link(self._cfg, root=self.win)

    def _copy_text(self, text: str, btn: tk.Button) -> None:
        self.win.clipboard_clear()
        self.win.clipboard_append(text)
        self.win.update()
        btn.configure(text="Скопировано ✓")

    def _on_finish(self) -> None:
        try:
            typed_port = int(self._port_var.get().strip())
            if 1 <= typed_port <= 65535 and typed_port != int(self._cfg.get("port", 1080)):
                self._apply_selected_port()
        except ValueError:
            pass
        self.dont_show_again = bool(self._dont_show_var.get())
        self.accepted = True
        self.win.destroy()


class LanQrDialog:
    """Pair a phone/tablet on the same home Wi-Fi via LAN bind (0.0.0.0) and crisp vector QR code."""

    def __init__(
        self,
        master: tk.Misc,
        cfg: Dict[str, Any],
        *,
        on_toggle_lan: Optional[Callable[[bool], Tuple[bool, Optional[str]]]] = None,
    ) -> None:
        self._cfg = deepcopy(cfg)
        self._on_toggle_lan = on_toggle_lan
        p = get_theme_palette(str(cfg.get("theme", "auto")))
        self._p = p

        self.win = tk.Toplevel(master)
        self.win.configure(bg=p["bg"])
        self.win.minsize(380, 480)
        self.win.geometry("430x535")
        _apply_window_branding(
            self.win,
            title=f"{APP_NAME} — Подключить телефон по Wi-Fi (QR)",
            dark=(p["name"] == "dark"),
        )

        outer = tk.Frame(self.win, bg=p["bg"])
        outer.pack(fill="both", expand=True, padx=18, pady=(14, 10))

        tk.Label(
            outer, text="Подключение телефона по Wi-Fi", bg=p["bg"], fg=p["text"],
            font=("Segoe UI", 12, "bold"), anchor="w",
        ).pack(fill="x")
        tk.Label(
            outer,
            text="Наведите камеру смартфона или сканер QR в Telegram — трафик телефона пойдёт через FreeTG на этом ПК.",
            bg=p["bg"], fg=p["muted"], font=("Segoe UI", 8), anchor="w", justify="left", wraplength=390,
        ).pack(fill="x", pady=(3, 10))

        cur_host = str(self._cfg.get("host", "127.0.0.1")).strip()
        self._lan_var = tk.BooleanVar(value=(cur_host == "0.0.0.0"))
        self._lan_chk = tk.Checkbutton(
            outer,
            text="Разрешить подключения из домашней Wi-Fi сети (0.0.0.0)",
            variable=self._lan_var,
            command=self._handle_toggle_lan,
            bg=p["bg"], fg=p["text"], selectcolor=p["check_bg"],
            activebackground=p["bg"], activeforeground=p["text"],
            font=("Segoe UI", 9, "bold"),
        )
        self._lan_chk.pack(anchor="w", pady=(0, 8))

        self._lan_ip = detect_local_lan_ip()
        self._state_lbl = tk.Label(outer, text="", bg=p["bg"], fg=p["muted"], font=("Segoe UI", 8), anchor="w", justify="left", wraplength=390)
        self._state_lbl.pack(fill="x", pady=(0, 8))

        # QR Card (always crisp black-on-white quiet zone for instant mobile camera scan)
        qr_wrap = tk.Frame(outer, bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        qr_wrap.pack(pady=(2, 10))
        self._qr_canvas = tk.Canvas(qr_wrap, width=228, height=228, bg="#FFFFFF", bd=0, highlightthickness=0)
        self._qr_canvas.pack(padx=10, pady=10)

        link_row = tk.Frame(outer, bg=p["bg"])
        link_row.pack(fill="x", pady=(0, 8))
        self._url_entry = tk.Entry(
            link_row, bg=p["input_bg"], fg=p["text"], readonlybackground=p["input_bg"],
            relief="flat", highlightthickness=1, highlightbackground=p["border"], font=("Consolas", 8),
        )
        self._url_entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
        self._copy_btn = _make_btn(link_row, "Копировать", self._copy_url, palette=p, compact=True)
        self._copy_btn.pack(side="right")

        tk.Label(
            outer,
            text="Подсказка: телефон и ПК должны быть в одной Wi-Fi сети. При запросе Брандмауэра Windows разрешите доступ для «Частных сетей».",
            bg=p["bg"], fg=p["dim"], font=("Segoe UI", 8), anchor="w", justify="left", wraplength=390,
        ).pack(fill="x", pady=(2, 8))

        foot = tk.Frame(outer, bg=p["bg"])
        foot.pack(fill="x", side="bottom")
        _make_btn(foot, "Закрыть", self.win.destroy, palette=p, primary=True).pack(side="right")

        self._render_qr()

    def _current_lan_url(self) -> str:
        target_host = self._lan_ip or get_link_host(str(self._cfg.get("host", "127.0.0.1")))
        return tg_proxy_url(self._cfg, host_override=target_host)

    def _render_qr(self) -> None:
        p = self._p
        url = self._current_lan_url()
        self._url_entry.configure(state="normal")
        self._url_entry.delete(0, tk.END)
        self._url_entry.insert(0, url)
        self._url_entry.configure(state="readonly")

        port = int(self._cfg.get("port", 1080))
        if not self._lan_ip:
            self._state_lbl.configure(
                text="⚠ Не удалось определить локальный Wi-Fi IP — проверьте подключение к роутеру.",
                fg=p["status_warn"],
            )
        elif self._lan_var.get():
            self._state_lbl.configure(
                text=f"● LAN-доступ включён: {self._lan_ip}:{port}",
                fg=p["status_ok"],
            )
        else:
            self._state_lbl.configure(
                text=f"Отметьте галочку выше, чтобы телефон мог подключиться к {self._lan_ip}:{port}",
                fg=p["status_warn"],
            )

        self._qr_canvas.delete("all")
        try:
            mat = encode_qr_matrix(url)
            n = len(mat)
            quiet = 3
            total = n + quiet * 2
            canvas_px = 228
            cell = max(2, canvas_px // total)
            pad = (canvas_px - cell * n) // 2
            for r in range(n):
                row = mat[r]
                y0 = pad + r * cell
                for c in range(n):
                    if row[c]:
                        x0 = pad + c * cell
                        self._qr_canvas.create_rectangle(
                            x0, y0, x0 + cell, y0 + cell, fill="#000000", outline=""
                        )
        except Exception as exc:
            self._qr_canvas.create_text(114, 114, text=f"QR error:\n{exc}", fill="#C53030", font=("Segoe UI", 9))

    def _handle_toggle_lan(self) -> None:
        enabled = bool(self._lan_var.get())
        if self._on_toggle_lan is not None:
            ok, err = self._on_toggle_lan(enabled)
            if not ok:
                self._lan_var.set(not enabled)
                HumanizedErrorDialog(self.win, err or "Не удалось переключить LAN-доступ", theme_pref=self._p["name"])
                return
        self._cfg["host"] = "0.0.0.0" if enabled else "127.0.0.1"
        self._render_qr()

    def _copy_url(self) -> None:
        url = self._current_lan_url()
        self.win.clipboard_clear()
        self.win.clipboard_append(url)
        self.win.update()
        self._copy_btn.configure(text="Скопировано ✓")


class UpdateDialog:
    """Modal notification showing GitHub release details with SHA-256 verified 1-click update."""

    def __init__(
        self,
        master: tk.Misc,
        info: UpdateInfo,
        *,
        theme_pref: str = "auto",
        on_skip: Optional[Callable[[str], None]] = None,
        on_before_restart: Optional[Callable[[], None]] = None,
    ) -> None:
        self._info = info
        self._on_skip = on_skip
        self._on_before_restart = on_before_restart
        self._downloading = False
        p = get_theme_palette(theme_pref)
        self._p = p

        self.win = tk.Toplevel(master)
        self.win.configure(bg=p["bg"])
        self.win.minsize(380, 320)
        self.win.geometry("480x360")
        _apply_window_branding(
            self.win,
            title=f"{APP_NAME} — Доступно обновление {info.tag}",
            dark=(p["name"] == "dark"),
        )
        self._logo = _load_logo_photo(self.win, target_px=36)

        outer = tk.Frame(self.win, bg=p["bg"])
        outer.pack(fill="both", expand=True, padx=18, pady=14)

        hdr = tk.Frame(outer, bg=p["bg"])
        hdr.pack(fill="x", pady=(0, 12))
        if self._logo is not None:
            tk.Label(hdr, image=self._logo, bg=p["bg"]).pack(side="left", padx=(0, 12))
        col = tk.Frame(hdr, bg=p["bg"])
        col.pack(side="left", fill="x", expand=True)
        tk.Label(
            col, text=f"Доступна новая версия {info.tag}",
            bg=p["bg"], fg=p["text"], font=("Segoe UI", 12, "bold"), anchor="w",
        ).pack(fill="x")
        sha_note = " · проверка SHA-256" if info.checksums_url else ""
        tk.Label(
            col, text=f"Установлена v{__version__}{sha_note}",
            bg=p["bg"], fg=p["muted"], font=("Segoe UI", 8), anchor="w",
        ).pack(fill="x", pady=(2, 0))

        card = tk.Frame(outer, bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        card.pack(fill="both", expand=True, pady=(0, 10))
        tk.Label(
            card, text=info.notes_summary, bg=p["surface"], fg=p["text"],
            justify="left", anchor="nw", wraplength=420, font=("Segoe UI", 9),
        ).pack(fill="both", expand=True, padx=12, pady=10)

        self._status_lbl = tk.Label(outer, text="", bg=p["bg"], fg=p["muted"], font=("Segoe UI", 8), anchor="w")

        footer = _WrapFrame(outer, bg=p["bg"])
        footer.pack(fill="x")
        has_exe_asset = bool(info.download_url and info.download_url != info.html_url)
        if has_exe_asset and sys.platform == "win32":
            btn_text = "Обновить в 1 клик" if IS_FROZEN else "Скачать FreeTG.exe"
            self._upd_btn = _make_btn(footer, btn_text, self._handle_one_click_update, palette=p, primary=True)
            footer.add_widget(self._upd_btn)
            footer.add_widget(_make_btn(footer, "Открыть релиз", lambda: webbrowser.open(info.html_url), palette=p))
        else:
            self._upd_btn = _make_btn(footer, "Открыть релиз", lambda: webbrowser.open(info.html_url), palette=p, primary=True)
            footer.add_widget(self._upd_btn)
        footer.add_widget(_make_btn(footer, "Пропустить", self._handle_skip, palette=p, ghost=True))
        footer.add_widget(_make_btn(footer, "Позже", self.win.destroy, palette=p, ghost=True))

    def _handle_one_click_update(self) -> None:
        if self._downloading:
            return
        self._downloading = True
        self._upd_btn.configure(state="disabled", text="Загрузка...")
        self._status_lbl.configure(fg=self._p["muted"], text="Скачивание FreeTG.exe и проверка SHA-256...")
        self._status_lbl.pack(fill="x", pady=(0, 8))

        def _worker() -> None:
            if IS_FROZEN:
                exe_dir = Path(sys.executable).resolve().parent
                can_write = os.access(str(exe_dir), os.W_OK)
                if can_write:
                    try:
                        probe = exe_dir / f".freetg_write_{os.getpid()}.tmp"
                        probe.write_bytes(b"ok")
                        probe.unlink()
                    except OSError:
                        can_write = False
                dest_dir = exe_dir if can_write else (APP_DIR / "updates")
            else:
                dest_dir = APP_DIR / "updates"
            path, expected_sha, err = download_and_verify_update_with_sha(self._info, dest_dir)
            if self.win.winfo_exists():
                self.win.after(0, lambda: self._on_downloaded(path, expected_sha, err))

        threading.Thread(target=_worker, daemon=True, name="freetg-self-upd").start()

    def _on_downloaded(self, new_path: Optional[Path], expected_sha: Optional[str], err: Optional[str]) -> None:
        self._downloading = False
        if not self.win.winfo_exists():
            return
        if err or new_path is None:
            self._upd_btn.configure(state="normal", text="Повторить")
            self._status_lbl.configure(fg=self._p["status_err"], text=humanize_error(err).title)
            HumanizedErrorDialog(self.win, err or "Ошибка обновления", theme_pref=self._p["name"])
            return

        if IS_FROZEN and sys.platform == "win32":
            current_exe = Path(sys.executable).resolve()
            ok, rep_err = schedule_windows_self_replace(
                new_path, current_exe, expected_sha256=expected_sha
            )
            if not ok:
                self._upd_btn.configure(state="normal", text="Повторить")
                HumanizedErrorDialog(self.win, rep_err or "Не удалось заменить файл", theme_pref=self._p["name"])
                return
            self._status_lbl.configure(fg=self._p["status_ok"], text="SHA-256 подтверждён. Перезапуск FreeTG...")
            if self._on_before_restart is not None:
                self.win.after(250, self._on_before_restart)
            else:
                self.win.destroy()
        else:
            final_path = new_path.with_name(f"FreeTG-{self._info.version}.exe")
            try:
                if final_path.exists():
                    final_path.unlink()
                new_path.rename(final_path)
            except OSError:
                final_path = new_path
            self._upd_btn.configure(state="normal", text="Скачать FreeTG.exe")
            self._status_lbl.configure(fg=self._p["status_ok"], text=f"Сохранено и проверено (SHA-256): {final_path.name}")
            try:
                os.startfile(str(final_path.parent))
            except Exception:
                pass

    def _handle_skip(self) -> None:
        if self._on_skip is not None:
            self._on_skip(self._info.tag)
        self.win.destroy()


class SettingsDialog:
    """Clean Graphite Precision / Daylight Swiss Settings & Control dialog."""

    _BYPASS_ITEMS: List[Tuple[str, str]] = [
        ("auto", "Автоподбор (443 → Port 80 → zapret2)"),
        ("port80", "CF Port 80 (без TLS и без драйверов)"),
        ("windivert", "Встроенный zapret2 (winws2 + Lua)"),
        ("tls_frag", "Фрагментация TLS ClientHello (порт 443)"),
        ("direct", "Прямой / Роутер или внешний zapret (443)"),
    ]
    _PROFILE_ITEMS: List[Tuple[str, str]] = [
        ("auto", "Авто (по порядку)"),
        *((k, f"Профиль {i}: {ZAPRET2_PROFILE_LABELS.get(k, k)}") for i, k in enumerate(ZAPRET2_PROFILE_ORDER, 1)),
    ]
    _ENGINE_ITEMS: List[Tuple[str, str]] = [
        ("auto", "Авто (BloodCore / Python)"),
        ("bloodcore", "BloodCore (Native)"),
        ("python", "Python"),
    ]
    _MODE_ITEMS: List[Tuple[str, str]] = [
        ("auto", "Авто (V1 / V2)"),
        ("v1", "V1 — WebSocket стриминг"),
        ("v2", "V2 — Карусельный синк"),
    ]
    _THEME_ITEMS: List[Tuple[str, str]] = [
        ("auto", "Авто"),
        ("dark", "Тёмная"),
        ("light", "Светлая"),
    ]

    def __init__(
        self,
        master: tk.Misc,
        cfg: Dict[str, Any],
        controller: ProxyController,
        on_applied: Callable[[Dict[str, Any], bool], None],
        *,
        on_toggle_server: Optional[Callable[[], None]] = None,
        on_full_exit: Optional[Callable[[], None]] = None,
        on_open_guide: Optional[Callable[[], None]] = None,
        on_open_qr: Optional[Callable[[], None]] = None,
        on_theme_changed: Optional[Callable[[str], None]] = None,
        available_update: Optional[UpdateInfo] = None,
        on_open_update: Optional[Callable[[UpdateInfo], None]] = None,
        on_update_found: Optional[Callable[[UpdateInfo], None]] = None,
    ) -> None:
        self._cfg = deepcopy(cfg)
        self._controller = controller
        self._on_applied = on_applied
        self._on_toggle_server = on_toggle_server
        self._on_full_exit = on_full_exit
        self._on_open_guide = on_open_guide
        self._on_open_qr = on_open_qr
        self._on_theme_changed = on_theme_changed
        self._available_update = available_update
        self._on_open_update = on_open_update
        self._on_update_found = on_update_found
        self._testing = False
        self._checking_updates = False
        self._adv_open = False
        self._test_message = ""
        self._test_color_key = "muted"
        self._worker_has_placeholder = False

        self._bypass_items = list(self._BYPASS_ITEMS)
        if has_bundled_engine("zapret1"):
            self._bypass_items.insert(
                3, ("windivert1", "Встроенный zapret1 (winws.exe — для теста A/B)")
            )

        self._theme_pref = str(self._cfg.get("theme", "auto")).lower()
        if self._theme_pref not in ("auto", "dark", "light"):
            self._theme_pref = "auto"
        self._initial_theme_pref = self._theme_pref

        # Persistent form state across live theme switches
        self.host_var = tk.StringVar(value=str(self._cfg.get("host", "127.0.0.1")))
        self.port_var = tk.StringVar(value=str(self._cfg.get("port", 1080)))
        self.secret_var = tk.StringVar(value=str(self._cfg.get("secret", DEFAULT_CONFIG["secret"])))
        self.domain_var = tk.StringVar(value=str(self._cfg.get("worker_domain", "")))
        self._bypass_val = str(self._cfg.get("bypass_mode", "auto")).lower()
        self._profile_val = str(self._cfg.get("desync_profile", "auto")).lower()
        self._engine_val = str(self._cfg.get("engine", "auto")).lower()
        if self._engine_val not in ("auto", "bloodcore", "python"):
            self._engine_val = "auto"
        self._mode_val = str(self._cfg.get("mode", "auto")).lower()
        self.pool_var = tk.StringVar(value=str(self._cfg.get("pool_size", 3)))
        self.auto_tune_var = tk.BooleanVar(value=bool(self._cfg.get("auto_tune", True)))
        self.autostart_var = tk.BooleanVar(value=bool(self._cfg.get("autostart", False)))
        self.frag_var = tk.BooleanVar(value=bool(self._cfg.get("frag_tls", False)))
        self.builtin_desync_var = tk.BooleanVar(value=bool(self._cfg.get("builtin_desync", True)))
        self.tg_web_var = tk.BooleanVar(value=bool(self._cfg.get("tg_web_bypass", False)))
        self.check_updates_var = tk.BooleanVar(value=bool(self._cfg.get("check_updates", True)))
        self.verbose_var = tk.BooleanVar(value=bool(self._cfg.get("verbose", False)))
        self.log_mb_var = tk.StringVar(value=str(self._cfg.get("log_max_mb", 5)))

        self.win = tk.Toplevel(master)
        self.win.minsize(380, 440)
        self.win.geometry("560x600")
        self.win.protocol("WM_DELETE_WINDOW", self._on_cancel)
        self._logo = _load_logo_photo(self.win, target_px=38)

        self._build_ui()
        self._refresh_status()
        self._schedule_refresh()

    def _capture_combo_values(self) -> None:
        if hasattr(self, "_bypass_combo") and self._bypass_combo.winfo_exists():
            self._bypass_val = self._combo_value(self._bypass_combo)
        if hasattr(self, "_profile_combo") and self._profile_combo.winfo_exists():
            self._profile_val = self._combo_value(self._profile_combo)
        if hasattr(self, "_engine_combo") and self._engine_combo.winfo_exists():
            self._engine_val = self._combo_value(self._engine_combo)
        if hasattr(self, "_mode_combo") and self._mode_combo.winfo_exists():
            self._mode_val = self._combo_value(self._mode_combo)
        if self._worker_has_placeholder:
            self.domain_var.set("")
            self._worker_has_placeholder = False

    def _build_ui(self) -> None:
        p = get_theme_palette(self._theme_pref)
        self._p = p
        _style_ttk(self.win, p)
        self.win.configure(bg=p["bg"])
        _apply_window_branding(
            self.win,
            title=f"{APP_NAME} — Управление и настройки",
            dark=(p["name"] == "dark"),
        )

        for child in list(self.win.winfo_children()):
            child.destroy()

        outer = tk.Frame(self.win, bg=p["bg"])
        outer.pack(fill="both", expand=True, padx=18, pady=(14, 0))

        # 1. Compact Header Bar
        hdr = tk.Frame(outer, bg=p["bg"])
        hdr.pack(fill="x", pady=(0, 12))
        if self._logo is not None:
            tk.Label(hdr, image=self._logo, bg=p["bg"]).pack(side="left", padx=(0, 11))

        hdr_left = tk.Frame(hdr, bg=p["bg"])
        hdr_left.pack(side="left", fill="x", expand=True)

        title_row = tk.Frame(hdr_left, bg=p["bg"])
        title_row.pack(fill="x")
        tk.Label(title_row, text=APP_NAME, bg=p["bg"], fg=p["text"], font=("Segoe UI", 13, "bold")).pack(side="left")
        tk.Label(
            title_row, text=f" v{__version__} ", bg=p["badge_bg"], fg=p["badge_fg"],
            font=("Consolas", 8),
        ).pack(side="left", padx=(7, 0), pady=(2, 0))

        status_row = tk.Frame(hdr_left, bg=p["bg"])
        status_row.pack(fill="x", pady=(2, 0))
        self._status_dot = tk.Label(status_row, text="●", bg=p["bg"], fg=p["status_ok"], font=("Segoe UI", 8))
        self._status_dot.pack(side="left")
        self._status_lbl = tk.Label(
            status_row, text="", bg=p["bg"], fg=p["muted"], font=("Segoe UI", 8), anchor="w",
        )
        self._status_lbl.pack(side="left", padx=(4, 0))

        hdr_btns = tk.Frame(hdr, bg=p["bg"])
        hdr_btns.pack(side="right", anchor="center")
        _make_btn(
            hdr_btns, "Открыть в TG",
            lambda: _open_tg_link(self._current_preview_config(), root=self.win),
            palette=p, compact=True,
        ).pack(side="left", padx=(0, 6))
        self.toggle_srv_btn = _make_btn(hdr_btns, "Остановить", self._handle_toggle_server, palette=p, compact=True)
        self.toggle_srv_btn.pack(side="left")

        # Optional update banner
        self._upd_banner = tk.Frame(outer, bg=p["banner_bg"], highlightbackground=p["banner_border"], highlightthickness=1)
        self._upd_banner_lbl = tk.Label(
            self._upd_banner, text="", bg=p["banner_bg"], fg=p["banner_fg"], font=("Segoe UI", 8, "bold"), anchor="w"
        )
        self._upd_banner_lbl.pack(side="left", fill="x", expand=True, padx=(10, 6), pady=6)
        _make_btn(self._upd_banner, "Обновить", self._open_update_banner, palette=p, primary=True, compact=True).pack(side="right", padx=6, pady=4)

        # 2. Unified 3-Column Live Telemetry Bar
        tele = tk.Frame(outer, bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        tele.pack(fill="x", pady=(0, 12))
        self._tele_cells: Dict[str, Tuple[tk.Label, tk.Label]] = {}
        specs = (
            ("route", "МАРШРУТ", "—", "ожидание"),
            ("traffic", "ТРАФИК", "↓ 0 Б  ↑ 0 Б", "0 сокетов"),
            ("pool", "ПУЛ CF", "20 / 20 узлов", "сеть стабильна"),
        )
        for idx, (key, cap, val, sub) in enumerate(specs):
            if idx > 0:
                tk.Frame(tele, bg=p["border"], width=1).pack(side="left", fill="y", pady=8)
            cell = tk.Frame(tele, bg=p["surface"])
            cell.pack(side="left", fill="both", expand=True, padx=10, pady=9)
            tk.Label(cell, text=cap, bg=p["surface"], fg=p["muted"], font=("Segoe UI", 7, "bold")).pack(anchor="center")
            v_lbl = tk.Label(cell, text=val, bg=p["surface"], fg=p["text"], font=("Consolas", 9, "bold"))
            v_lbl.pack(anchor="center", pady=(3, 1))
            s_lbl = tk.Label(cell, text=sub, bg=p["surface"], fg=p["dim"], font=("Segoe UI", 8))
            s_lbl.pack(anchor="center")
            self._tele_cells[key] = (v_lbl, s_lbl)

        # Scrollable main form body
        self._scroll = _ScrollableFrame(outer, bg=p["bg"])
        self._scroll.pack(fill="both", expand=True)
        body = self._scroll.inner

        if self._available_update is not None:
            self._show_update_banner(self._available_update)

        # 3. Section: MTProto Connection
        self._section_header(body, "ПОДКЛЮЧЕНИЕ MTPROTO", top_pad=2)

        row_ip = tk.Frame(body, bg=p["bg"])
        row_ip.pack(fill="x", pady=(0, 7))
        self._field_lbl(row_ip, "IP и порт").pack(side="left")
        ip_box, _ = self._entry_box(row_ip, self.host_var, mono=True)
        ip_box.pack(side="left", fill="x", expand=True, padx=(0, 6))
        tk.Spinbox(
            row_ip, from_=1, to=65535, textvariable=self.port_var, width=7,
            bg=p["input_bg"], fg=p["text"], buttonbackground=p["btn_bg"],
            insertbackground=p["text"], relief="flat",
            highlightthickness=1, highlightbackground=p["border"], highlightcolor=p["border_strong"],
            font=("Consolas", 9),
        ).pack(side="left", ipady=4, padx=(0, 6))
        self._copy_tg_btn = _make_btn(row_ip, "Копировать tg://", self._copy_tg_link, palette=p, compact=True)
        self._copy_tg_btn.pack(side="right")

        row_sec = tk.Frame(body, bg=p["bg"])
        row_sec.pack(fill="x", pady=(0, 10))
        self._field_lbl(row_sec, "Секрет").pack(side="left")
        sec_box, _ = self._entry_box(row_sec, self.secret_var, mono=True)
        sec_box.pack(side="left", fill="x", expand=True, padx=(0, 6))
        _make_btn(row_sec, "Обновить", lambda: self.secret_var.set(os.urandom(16).hex()), palette=p, compact=True).pack(side="right")

        # 4. Section: Bypass & Routing
        self._section_header(body, "ОБХОД И МАРШРУТ", top_pad=4)

        row_bp = tk.Frame(body, bg=p["bg"])
        row_bp.pack(fill="x", pady=(0, 7))
        self._field_lbl(row_bp, "Способ обхода").pack(side="left")
        self._bypass_combo = self._make_combo(row_bp, self._bypass_items, self._bypass_val)
        self._bypass_combo.pack(side="left", fill="x", expand=True)

        row_pr = tk.Frame(body, bg=p["bg"])
        row_pr.pack(fill="x", pady=(0, 7))
        self._field_lbl(row_pr, "Профиль zapret2").pack(side="left")
        self._profile_combo = self._make_combo(row_pr, self._PROFILE_ITEMS, self._profile_val)
        self._profile_combo.pack(side="left", fill="x", expand=True)

        row_wk = tk.Frame(body, bg=p["bg"])
        row_wk.pack(fill="x", pady=(0, 8))
        wk_box, self._worker_entry = self._entry_box(row_wk, self.domain_var, mono=False)
        wk_box.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self._setup_worker_placeholder()
        self.test_btn = _make_btn(row_wk, "Тест", self._run_connectivity_test, palette=p, compact=True)
        self.test_btn.pack(side="right")

        self._test_result_lbl = tk.Label(
            body, text=self._test_message, bg=p["bg"], fg=p.get(self._test_color_key, p["muted"]),
            font=("Segoe UI", 8), anchor="w", justify="left", wraplength=500,
        )
        if self._test_message:
            self._test_result_lbl.pack(fill="x", pady=(0, 6))

        # Checkboxes row
        chk_row = tk.Frame(body, bg=p["bg"])
        chk_row.pack(fill="x", pady=(0, 8))
        self._check(chk_row, "Автоподбор обхода", self.auto_tune_var).pack(side="left", padx=(0, 16))
        self._check(chk_row, "Запускать с Windows", self.autostart_var).pack(side="left")

        # Utility row: Theme segmented toggle + visible Update Check button
        util_row = tk.Frame(body, bg=p["bg"])
        util_row.pack(fill="x", pady=(0, 8))
        tk.Label(util_row, text="Тема", bg=p["bg"], fg=p["muted"], font=("Segoe UI", 9), width=7, anchor="w").pack(side="left")

        seg_track = tk.Frame(util_row, bg=p["seg_track"], highlightbackground=p["border"], highlightthickness=1)
        seg_track.pack(side="left")
        self._theme_btns: Dict[str, tk.Button] = {}
        for key, lbl in self._THEME_ITEMS:
            is_act = key == self._theme_pref
            tb = tk.Button(
                seg_track,
                text=lbl,
                command=lambda k=key: self._select_theme(k),
                bg=p["seg_active_bg"] if is_act else p["seg_track"],
                fg=p["seg_active_fg"] if is_act else p["muted"],
                activebackground=p["seg_active_bg"],
                activeforeground=p["seg_active_fg"],
                relief="flat",
                bd=0,
                padx=10,
                pady=3,
                cursor="hand2",
                font=("Segoe UI", 8, "bold" if is_act else "normal"),
            )
            tb.pack(side="left", padx=1, pady=1)
            self._theme_btns[key] = tb

        upd_label = f"Обновить {self._available_update.tag}" if self._available_update else "Проверить обновления"
        self.check_upd_btn = _make_btn(
            util_row,
            upd_label,
            self._open_update_banner if self._available_update else self._handle_check_updates,
            palette=p,
            primary=bool(self._available_update),
            compact=True,
        )
        self.check_upd_btn.pack(side="right")

        # Collapsible Advanced section
        self._adv_toggle_btn = tk.Button(
            body,
            text="▾ Дополнительно · Лог без секретов · Справочник ошибок" if self._adv_open else "▸ Дополнительно · Лог без секретов · Справочник ошибок",
            command=self._toggle_advanced,
            bg=p["bg"], fg=p["muted"], activebackground=p["bg"], activeforeground=p["text"],
            relief="flat", bd=0, anchor="w", cursor="hand2", font=("Segoe UI", 8, "bold"),
        )
        self._adv_toggle_btn.pack(anchor="w", pady=(2, 4))

        self._adv_frame = tk.Frame(body, bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        adv_in = tk.Frame(self._adv_frame, bg=p["surface"])
        adv_in.pack(fill="x", padx=12, pady=10)

        e_row = tk.Frame(adv_in, bg=p["surface"])
        e_row.pack(fill="x", pady=(0, 6))
        tk.Label(e_row, text="Движок прокси:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), width=15, anchor="w").pack(side="left")
        self._engine_combo = self._make_combo(e_row, self._ENGINE_ITEMS, self._engine_val)
        self._engine_combo.pack(side="left", fill="x", expand=True)

        m_row = tk.Frame(adv_in, bg=p["surface"])
        m_row.pack(fill="x", pady=(0, 6))
        tk.Label(m_row, text="Режим (Worker):", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), width=15, anchor="w").pack(side="left")
        self._mode_combo = self._make_combo(m_row, self._MODE_ITEMS, self._mode_val)
        self._mode_combo.pack(side="left", fill="x", expand=True)

        pool_row = tk.Frame(adv_in, bg=p["surface"])
        pool_row.pack(fill="x", pady=(0, 6))
        tk.Label(pool_row, text="Пул сокетов на DC:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side="left")
        tk.Spinbox(
            pool_row, from_=0, to=10, textvariable=self.pool_var, width=5,
            bg=p["input_bg"], fg=p["text"], buttonbackground=p["btn_bg"], relief="flat",
            highlightthickness=1, highlightbackground=p["border"], font=("Consolas", 9),
        ).pack(side="right", ipady=2)

        self._check(adv_in, "Фрагментация TLS ClientHello", self.frag_var, bg=p["surface"]).pack(anchor="w", pady=1)
        self._check(adv_in, "Встроенный zapret2 (если 443 и Port 80 закрыты)", self.builtin_desync_var, bg=p["surface"]).pack(anchor="w", pady=1)
        self._check(adv_in, "Ускорять Mini Apps и веб-панели Telegram (в zapret2)", self.tg_web_var, bg=p["surface"]).pack(anchor="w", pady=1)
        self._check(adv_in, "Фоновая проверка обновлений (раз в 6 ч)", self.check_updates_var, bg=p["surface"]).pack(anchor="w", pady=1)

        log_row = _WrapFrame(adv_in, bg=p["surface"])
        log_row.pack(fill="x", pady=(6, 0))
        log_row.add_widget(self._check(log_row, "Подробный лог", self.verbose_var, bg=p["surface"]))
        mb_wrap = tk.Frame(log_row, bg=p["surface"])
        tk.Spinbox(
            mb_wrap, from_=1, to=100, textvariable=self.log_mb_var, width=4,
            bg=p["input_bg"], fg=p["text"], buttonbackground=p["btn_bg"], relief="flat",
            highlightthickness=1, highlightbackground=p["border"], font=("Consolas", 9),
        ).pack(side="left", ipady=2)
        tk.Label(mb_wrap, text=" МБ", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side="left")
        log_row.add_widget(mb_wrap)
        log_row.add_widget(_make_btn(log_row, "Открыть лог", self._open_logs, palette=p, compact=True))
        log_row.add_widget(_make_btn(log_row, "Лог без секретов", self._export_clean_log, palette=p, compact=True))
        log_row.add_widget(_make_btn(log_row, "Очистить WinDivert", self._handle_cleanup_winws, palette=p, compact=True))

        if self._adv_open:
            self._adv_frame.pack(fill="x", pady=(2, 8))

        # 5. Bottom Action Bar + Subtle Micro-Credit
        tk.Frame(self.win, bg=p["border"], height=1).pack(fill="x")
        foot = tk.Frame(self.win, bg=p["footer_bg"])
        foot.pack(fill="x")

        f_in = tk.Frame(foot, bg=p["footer_bg"])
        f_in.pack(fill="x", padx=18, pady=(10, 6))
        _make_btn(f_in, "Телефон (QR)", self._open_lan_qr, palette=p, ghost=True, compact=True).pack(side="left")
        tk.Label(f_in, text="·", bg=p["footer_bg"], fg=p["dim"], font=("Segoe UI", 9)).pack(side="left", padx=2)
        _make_btn(f_in, "Справочник", self._open_error_guide, palette=p, ghost=True, compact=True).pack(side="left")
        tk.Label(f_in, text="·", bg=p["footer_bg"], fg=p["dim"], font=("Segoe UI", 9)).pack(side="left", padx=2)
        _make_btn(f_in, "Выгрузить", self._handle_full_exit, palette=p, danger=True, ghost=True, compact=True).pack(side="left")

        _make_btn(f_in, "Сохранить", self._on_save, palette=p, primary=True).pack(side="right", padx=(6, 0))
        _make_btn(f_in, "Отмена", self._on_cancel, palette=p).pack(side="right")

        _build_micro_credit(foot, p, bg=p["footer_bg"]).pack(fill="x", pady=(0, 8))

    def _section_header(self, parent: tk.Misc, title: str, *, top_pad: int = 4) -> None:
        p = self._p
        wrap = tk.Frame(parent, bg=p["bg"])
        wrap.pack(fill="x", pady=(top_pad, 7))
        tk.Label(wrap, text=title, bg=p["bg"], fg=p["dim"], font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 8))
        tk.Frame(wrap, bg=p["border"], height=1).pack(side="left", fill="x", expand=True)

    def _field_lbl(self, parent: tk.Misc, text: str) -> tk.Label:
        return tk.Label(parent, text=text, bg=self._p["bg"], fg=self._p["muted"], font=("Segoe UI", 9), width=14, anchor="w")

    def _entry_box(self, parent: tk.Misc, var: tk.StringVar, *, mono: bool = False) -> Tuple[tk.Frame, tk.Entry]:
        p = self._p
        box = tk.Frame(parent, bg=p["input_bg"], highlightbackground=p["border"], highlightthickness=1)
        ent = tk.Entry(
            box, textvariable=var, bg=p["input_bg"], fg=p["text"], insertbackground=p["text"],
            relief="flat", bd=0, highlightthickness=0,
            font=("Consolas", 9) if mono else ("Segoe UI", 9),
        )
        ent.pack(fill="both", expand=True, padx=7, pady=5)
        ent.bind("<FocusIn>", lambda _e, b=box: b.configure(highlightbackground=p["border_strong"]), add="+")
        ent.bind("<FocusOut>", lambda _e, b=box: b.configure(highlightbackground=p["border"]), add="+")
        return box, ent

    def _check(self, parent: tk.Misc, text: str, var: tk.BooleanVar, *, bg: Optional[str] = None) -> tk.Checkbutton:
        p = self._p
        cbg = bg or p["bg"]
        return tk.Checkbutton(
            parent, text=text, variable=var, bg=cbg, fg=p["text"],
            selectcolor=p["check_bg"], activebackground=cbg, activeforeground=p["text"],
            font=("Segoe UI", 9),
        )

    def _make_combo(self, parent: tk.Misc, items: List[Tuple[str, str]], cur_val: str) -> ttk.Combobox:
        labels = [lbl for _, lbl in items]
        cb = ttk.Combobox(parent, values=labels, state="readonly", style="FreeTG.TCombobox", font=("Segoe UI", 9))
        idx = next((i for i, (k, _) in enumerate(items) if k == cur_val), 0)
        cb.current(idx)
        cb._data_keys = [k for k, _ in items]  # type: ignore[attr-defined]
        return cb

    @staticmethod
    def _combo_value(cb: ttk.Combobox) -> str:
        idx = cb.current()
        keys = getattr(cb, "_data_keys", [])
        if 0 <= idx < len(keys):
            return keys[idx]
        return keys[0] if keys else "auto"

    def _setup_worker_placeholder(self) -> None:
        val = self.domain_var.get().strip()
        if not val:
            self._worker_has_placeholder = True
            self.domain_var.set(_WORKER_PLACEHOLDER)
            self._worker_entry.configure(fg=self._p["placeholder"])
        else:
            self._worker_has_placeholder = False
            self._worker_entry.configure(fg=self._p["text"])

        def _on_focus_in(_e=None) -> None:
            if self._worker_has_placeholder:
                self._worker_has_placeholder = False
                self.domain_var.set("")
                self._worker_entry.configure(fg=self._p["text"])

        def _on_focus_out(_e=None) -> None:
            if not self.domain_var.get().strip():
                self._worker_has_placeholder = True
                self.domain_var.set(_WORKER_PLACEHOLDER)
                self._worker_entry.configure(fg=self._p["placeholder"])

        self._worker_entry.bind("<FocusIn>", _on_focus_in)
        self._worker_entry.bind("<FocusOut>", _on_focus_out)

    def _get_worker_domain_raw(self) -> str:
        if self._worker_has_placeholder:
            return ""
        raw = self.domain_var.get().strip()
        return "" if raw == _WORKER_PLACEHOLDER else raw

    def _select_theme(self, pref: str) -> None:
        if pref not in ("auto", "dark", "light") or pref == self._theme_pref:
            return
        self._capture_combo_values()
        self._theme_pref = pref
        self._build_ui()
        self._refresh_status()

    def _on_cancel(self) -> None:
        if self._theme_pref != self._initial_theme_pref:
            self._theme_pref = self._initial_theme_pref
            p = get_theme_palette(self._initial_theme_pref)
            _style_ttk(self.win.master, p)
        self.win.destroy()

    def _open_lan_qr(self) -> None:
        if self._on_open_qr is not None:
            self._on_open_qr()
        else:
            LanQrDialog(self.win, self._current_preview_config())

    def _copy_tg_link(self) -> None:
        url = tg_proxy_url(self._current_preview_config())
        self.win.clipboard_clear()
        self.win.clipboard_append(url)
        self.win.update()
        self._copy_tg_btn.configure(text="Скопировано ✓")
        self.win.after(1800, lambda: self.win.winfo_exists() and self._copy_tg_btn.configure(text="Копировать tg://"))

    def _toggle_advanced(self) -> None:
        self._adv_open = not self._adv_open
        if self._adv_open:
            self._adv_frame.pack(fill="x", pady=(2, 8))
            self._adv_toggle_btn.configure(text="▾ Дополнительно · Лог без секретов · Справочник ошибок")
        else:
            self._adv_frame.pack_forget()
            self._adv_toggle_btn.configure(text="▸ Дополнительно · Лог без секретов · Справочник ошибок")

    def _schedule_refresh(self) -> None:
        if self.win.winfo_exists():
            self._refresh_status()
            self.win.after(2000, self._schedule_refresh)

    def _refresh_status(self) -> None:
        if not self.win.winfo_exists():
            return
        p = self._p
        st = self._controller.get_status_snapshot()
        host = get_link_host(str(self._cfg.get("host", "127.0.0.1")))
        port = int(self._cfg.get("port", 1080))

        if st.get("running"):
            self._status_dot.configure(fg=p["status_ok"])
            self._status_lbl.configure(fg=p["muted"], text=f"Работает · {host}:{port}")
            self.toggle_srv_btn.configure(text="Остановить")

            route_v, route_s = self._tele_cells["route"]
            route_v.configure(text=st.get("desync", "CF Port 443"))
            dc = st.get("last_dc")
            rtt = st.get("last_rtt_ms")
            if dc and rtt:
                route_s.configure(text=f"DC{dc} · {rtt} мс", fg=p["dim"])
            elif st.get("desync_detail"):
                route_s.configure(text=st["desync_detail"], fg=p["dim"])
            else:
                route_s.configure(text=f"режим {st.get('mode', 'V1')}", fg=p["dim"])

            traf_v, traf_s = self._tele_cells["traffic"]
            traf_v.configure(text=f"↓ {st.get('rx_ru', '0 Б')}  ↑ {st.get('tx_ru', '0 Б')}")
            conns = int(st.get("active_conns", 0))
            traf_s.configure(text=_plural_sockets(conns), fg=p["dim"])

            pool_v, pool_s = self._tele_cells["pool"]
            ns = st.get("network_state", True)
            if st.get("has_custom_worker"):
                wh = int(st.get("workers_healthy", 0))
                wt = int(st.get("workers_total", 1))
                w429 = int(st.get("workers_429", 0))
                pool_v.configure(text=f"Worker {wh} / {wt}")
                if ns is None:
                    pool_s.configure(text="нет локальной сети", fg=p["status_warn"])
                elif w429 > 0 and wh == 0:
                    pool_s.configure(text="HTTP 429 → пул CF", fg=p["status_warn"])
                elif w429 > 0:
                    pool_s.configure(text=f"{w429} на паузе (429)", fg=p["status_warn"])
                else:
                    pool_s.configure(text="свой Worker", fg=p["dim"])
            else:
                dh = int(st.get("domains_healthy", 20))
                dt = int(st.get("domains_total", 20))
                pool_v.configure(text=f"{dh} / {dt} узлов")
                if ns is None:
                    pool_s.configure(text="нет локальной сети", fg=p["status_warn"])
                elif ns is False:
                    pool_s.configure(text="деградация пула", fg=p["status_err"])
                else:
                    pool_s.configure(text="сеть стабильна", fg=p["dim"])
        else:
            err = st.get("err")
            self._status_dot.configure(fg=p["status_err"])
            short_err = humanize_error(err).title if err else "Остановлен"
            self._status_lbl.configure(fg=p["status_err"], text=short_err)
            self.toggle_srv_btn.configure(text="Запустить")
            self._tele_cells["route"][0].configure(text="Остановлен")
            self._tele_cells["route"][1].configure(text="—", fg=p["dim"])
            self._tele_cells["traffic"][1].configure(text="0 сокетов", fg=p["dim"])
            self._tele_cells["pool"][1].configure(text="на паузе", fg=p["dim"])

    def _handle_toggle_server(self) -> None:
        if self._on_toggle_server is not None:
            self.toggle_srv_btn.configure(state="disabled")
            self._on_toggle_server()
            self.win.after(800, lambda: self.win.winfo_exists() and (self.toggle_srv_btn.configure(state="normal"), self._refresh_status()))
        else:
            if self._controller.is_running():
                self._controller.stop(timeout=4.0, stop_desync=True)
            else:
                self._controller.start(self._cfg)
            self._refresh_status()

    def _open_guide(self) -> None:
        if self._on_open_guide is not None:
            self._on_open_guide()
        else:
            FirstRunDialog(self.win, self._current_preview_config())

    def _open_error_guide(self) -> None:
        ErrorGuideDialog(
            self.win,
            self._current_preview_config(),
            on_export_log=self._export_clean_log,
            on_cleanup_winws=self._handle_cleanup_winws,
        )

    def _handle_cleanup_winws(self) -> None:
        ok, msg = cleanup_stale_winws()
        if ok:
            messagebox.showinfo(APP_NAME, msg, parent=self.win)
        else:
            HumanizedErrorDialog(self.win, msg, theme_pref=self._theme_pref)

    def _export_clean_log(self) -> None:
        if not LOG_FILE.exists():
            messagebox.showinfo(APP_NAME, "Файл логов ещё не создан.", parent=self.win)
            return
        redacted = export_redacted_log(LOG_FILE, self._current_preview_config())
        out_path = filedialog.asksaveasfilename(
            parent=self.win,
            title="Сохранить лог без секретов",
            defaultextension=".log",
            initialfile=f"freetg-{__version__}-redacted.log",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt")],
        )
        if not out_path:
            return
        try:
            Path(out_path).write_text(redacted, encoding="utf-8")
            messagebox.showinfo(
                APP_NAME,
                f"Лог без секретов сохранён:\n{out_path}\n\nКлюч MTProto, личный Worker и имя пользователя Windows скрыты.",
                parent=self.win,
            )
        except OSError as exc:
            HumanizedErrorDialog(self.win, exc, theme_pref=self._theme_pref)

    def _handle_full_exit(self) -> None:
        self.win.destroy()
        if self._on_full_exit is not None:
            self._on_full_exit()

    def _show_update_banner(self, info: UpdateInfo) -> None:
        self._available_update = info
        self._upd_banner_lbl.configure(text=f"Доступно обновление FreeTG {info.tag}")
        if not self._upd_banner.winfo_ismapped():
            self._upd_banner.pack(fill="x", pady=(0, 10), before=self._scroll)
        if hasattr(self, "check_upd_btn") and self.check_upd_btn.winfo_exists():
            p = self._p
            self.check_upd_btn.configure(
                text=f"Обновить {info.tag}",
                command=self._open_update_banner,
                bg=p["primary_bg"],
                fg=p["primary_fg"],
                activebackground=p["primary_hover"],
                activeforeground=p["primary_fg"],
                highlightbackground=p["primary_border"],
                font=("Segoe UI", 9, "bold"),
            )

    def _open_update_banner(self) -> None:
        if self._available_update is None:
            return
        if self._on_open_update is not None:
            self._on_open_update(self._available_update)
        else:
            UpdateDialog(self.win, self._available_update, theme_pref=self._theme_pref)

    def _handle_check_updates(self) -> None:
        if self._checking_updates:
            return
        self._checking_updates = True
        self.check_upd_btn.configure(state="disabled", text="Проверка...")

        def _worker() -> None:
            info, err = check_for_update_sync(__version__)
            if self.win.winfo_exists():
                self.win.after(0, lambda: self._on_manual_update_result(info, err))

        threading.Thread(target=_worker, daemon=True, name="freetg-manual-upd").start()

    def _on_manual_update_result(self, info: Optional[UpdateInfo], err: Optional[str]) -> None:
        self._checking_updates = False
        if not self.win.winfo_exists():
            return
        self.check_upd_btn.configure(state="normal", text="Проверить обновления")
        if err:
            HumanizedErrorDialog(self.win, f"Не удалось проверить обновления: {err}", theme_pref=self._theme_pref)
            return
        if info is None:
            messagebox.showinfo(APP_NAME, f"Установлена актуальная версия FreeTG (v{__version__}).", parent=self.win)
            return
        self._show_update_banner(info)
        if self._on_update_found is not None:
            self._on_update_found(info)
        if self._on_open_update is not None:
            self._on_open_update(info)
        else:
            UpdateDialog(self.win, info, theme_pref=self._theme_pref)

    def _open_logs(self) -> None:
        if LOG_FILE.exists():
            try:
                os.startfile(str(LOG_FILE))
                return
            except Exception as exc:
                HumanizedErrorDialog(self.win, exc, theme_pref=self._theme_pref)
        else:
            messagebox.showinfo(APP_NAME, "Файл логов ещё не создан.", parent=self.win)

    def _current_preview_config(self) -> Dict[str, Any]:
        c = dict(self._cfg)
        c["host"] = self.host_var.get().strip() or "127.0.0.1"
        try:
            c["port"] = int(self.port_var.get())
        except ValueError:
            c["port"] = int(self._cfg.get("port", 1080))
        c["secret"] = self.secret_var.get().strip() or DEFAULT_CONFIG["secret"]
        c["worker_domain"] = sanitize_worker_domain(self._get_worker_domain_raw())
        c["theme"] = self._theme_pref
        return c

    def _run_connectivity_test(self) -> None:
        if self._testing:
            return
        raw_domain = self._get_worker_domain_raw()
        domain = sanitize_worker_domain(raw_domain)
        if raw_domain and not domain:
            messagebox.showwarning(
                APP_NAME,
                "Укажите корректный домен Cloudflare Worker (или оставьте поле пустым для публичного пула).",
                parent=self.win,
            )
            return
        self._testing = True
        self.test_btn.configure(state="disabled", text="...")
        self._test_message = "Проверка >22 КБ через Cloudflare..."
        self._test_color_key = "muted"
        self._test_result_lbl.configure(fg=self._p["muted"], text=self._test_message)
        self._test_result_lbl.pack(fill="x", pady=(0, 6))

        bmode = self._combo_value(self._bypass_combo)
        dprof = self._combo_value(self._profile_combo)
        mode = self._combo_value(self._mode_combo)
        frag = bool(self.frag_var.get())
        b_desync = bool(self.builtin_desync_var.get())
        tg_web = bool(self.tg_web_var.get())
        a_tune = bool(self.auto_tune_var.get())

        def _worker() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                msg, eff_frag = loop.run_until_complete(
                    test_worker_connectivity_async(
                        domain,
                        mode,
                        frag,
                        bypass_mode=bmode,
                        desync_profile=dprof,
                        builtin_desync=b_desync,
                        tg_web_bypass=tg_web,
                        auto_tune=a_tune,
                        controller=self._controller,
                    )
                )
            except Exception as exc:
                msg, eff_frag = f"✗ Ошибка: {humanize_error(exc).title}", frag
            finally:
                loop.close()
            if self.win.winfo_exists():
                self.win.after(0, lambda: self._on_test_finished(msg, eff_frag))

        threading.Thread(target=_worker, daemon=True, name="freetg-test").start()

    def _on_test_finished(self, message: str, effective_frag: bool) -> None:
        self._testing = False
        if not self.win.winfo_exists():
            return
        self.test_btn.configure(state="normal", text="Тест")
        if effective_frag and not self.frag_var.get():
            self.frag_var.set(True)
        self._test_message = message
        self._test_color_key = "status_ok" if message.startswith("✓") else ("status_warn" if message.startswith("~") else "status_err")
        self._test_result_lbl.configure(fg=self._p[self._test_color_key], text=message)
        self._test_result_lbl.pack(fill="x", pady=(0, 6))

    def _on_save(self) -> None:
        host = self.host_var.get().strip()
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            HumanizedErrorDialog(self.win, "Некорректный IPv4-адрес локального прокси (например, 127.0.0.1 или 0.0.0.0).", theme_pref=self._theme_pref)
            return

        try:
            port = int(self.port_var.get())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            HumanizedErrorDialog(self.win, "Порт должен быть числом от 1 до 65535.", theme_pref=self._theme_pref)
            return

        try:
            secret = normalize_secret(self.secret_var.get()).hex()
        except ValueError as exc:
            HumanizedErrorDialog(self.win, exc, theme_pref=self._theme_pref)
            return

        raw_domain = self._get_worker_domain_raw()
        worker_domain = sanitize_worker_domain(raw_domain)
        if raw_domain and not worker_domain:
            messagebox.showwarning(
                APP_NAME,
                "Укажите корректный домен Cloudflare Worker или очистите поле для публичного пула.",
                parent=self.win,
            )
            return

        bypass_mode = self._combo_value(self._bypass_combo)
        if bypass_mode in ("windivert", "windivert1") and desync_manager.is_external_winws_running():
            if not messagebox.askyesno(
                APP_NAME,
                "В системе уже запущен внешний zapret/winws.\n"
                "Встроенный модуль автоматически уступит ему (иначе два WinDivert сломают друг друга).\n\n"
                "Сохранить настройку всё равно?",
                parent=self.win,
            ):
                return

        try:
            pool_size = max(0, min(10, int(self.pool_var.get())))
        except ValueError:
            pool_size = int(self._cfg.get("pool_size", 3))
        try:
            log_max_mb = max(0.5, min(100.0, round(float(self.log_mb_var.get()), 2)))
        except ValueError:
            log_max_mb = float(self._cfg.get("log_max_mb", 5))

        new_cfg: Dict[str, Any] = {
            "host": host,
            "port": port,
            "secret": secret,
            "worker_domain": worker_domain,
            "engine": self._combo_value(self._engine_combo),
            "mode": self._combo_value(self._mode_combo),
            "bypass_mode": bypass_mode,
            "desync_profile": self._combo_value(self._profile_combo),
            "pool_size": pool_size,
            "frag_tls": bool(self.frag_var.get()),
            "builtin_desync": bool(self.builtin_desync_var.get()),
            "tg_web_bypass": bool(self.tg_web_var.get()),
            "mini_apps_pac": bool(self._cfg.get("mini_apps_pac", True)),
            "auto_tune": bool(self.auto_tune_var.get()),
            "verbose": bool(self.verbose_var.get()),
            "log_max_mb": log_max_mb,
            "autostart": bool(self.autostart_var.get()),
            "check_updates": bool(self.check_updates_var.get()),
            "skipped_update_tag": str(self._cfg.get("skipped_update_tag", "")),
            "theme": self._theme_pref,
        }
        if "frag_strategy" in self._cfg and bypass_mode == str(self._cfg.get("bypass_mode", "auto")).lower():
            new_cfg["frag_strategy"] = self._cfg["frag_strategy"]

        autostart_err: Optional[str] = None
        if bool(new_cfg["autostart"]) != bool(self._cfg.get("autostart", False)) or new_cfg["autostart"]:
            ok, err = set_autostart_enabled(bool(new_cfg["autostart"]))
            if not ok:
                autostart_err = f"Не удалось обновить автозапуск: {err}"

        restart_needed = any(new_cfg.get(k) != self._cfg.get(k) for k in _PROXY_RESTART_KEYS)
        save_config(new_cfg)
        if self._on_theme_changed is not None and self._theme_pref != self._initial_theme_pref:
            self._on_theme_changed(self._theme_pref)
        set_verbose_logging(bool(new_cfg["verbose"]))
        master = self.win.master
        self._on_applied(new_cfg, restart_needed)
        self.win.destroy()
        if autostart_err and master is not None:
            HumanizedErrorDialog(master, autostart_err, theme_pref=self._theme_pref)


class FreeTGTrayApplication:
    """Lightweight tkinter + native Win32 Tray manager wrapping ProxyController."""

    def __init__(self, cfg: Dict[str, Any], *, autostart_boot: bool = False) -> None:
        enable_high_dpi()
        self.cfg = cfg
        self._autostart_boot = autostart_boot
        self.controller = ProxyController()
        self._ui_queue: queue.SimpleQueue[Callable[[], None]] = queue.SimpleQueue()
        self._exiting = False
        self._notified_update_tag: str = ""

        p = get_theme_palette(str(cfg.get("theme", "auto")))
        self.root = tk.Tk()
        self.root.withdraw()
        self.root.configure(bg=p["bg"])
        _style_ttk(self.root, p)

        self._settings_dlg: Optional[SettingsDialog] = None
        self._first_run_dlg: Optional[FirstRunDialog] = None
        self._lan_qr_dlg: Optional[LanQrDialog] = None
        self._update_dlg: Optional[UpdateDialog] = None
        self._available_update: Optional[UpdateInfo] = None

        ico_path = resource_path("icon.ico")
        self.tray = Win32TrayIcon(
            ico_path if ico_path.exists() else None,
            self._tooltip_text(),
            on_activate=lambda: self._post(self._open_settings),
            menu_builder=self._build_tray_menu,
            on_system_shutdown=self._handle_os_shutdown,
            on_system_resume=self._handle_os_resume,
        )

    def _handle_os_shutdown(self) -> None:
        """Synchronous fast cleanup on Windows WM_QUERYENDSESSION / WM_ENDSESSION."""
        log.info("OS shutdown detected (WM_QUERYENDSESSION); unloading winws2/WinDivert")
        try:
            desync_manager.stop()
        except Exception:
            pass
        try:
            self.controller.stop(timeout=1.0, stop_desync=True)
        except Exception:
            pass

    def _handle_os_resume(self) -> None:
        """Flush stale sockets & transient cooldowns immediately after OS wake-up."""
        try:
            self.controller.handle_system_resume()
        except Exception:
            pass
        self._post(self._sync_tray_indicator)

    def _post(self, fn: Callable[[], None]) -> None:
        self._ui_queue.put(fn)

    def _pump_ui_queue(self) -> None:
        if self._exiting:
            return
        # Re-schedule BEFORE running callbacks so a modal dialog never stalls the UI pump
        self.root.after(100, self._pump_ui_queue)
        while not self._exiting:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception:
                log.exception("UI callback failed")

    def _show_error(self, err: Any, *, allow_dialog: bool = True) -> None:
        info = err if isinstance(err, HumanizedError) else humanize_error(err)
        if not allow_dialog:
            self.tray.show_notification(APP_NAME, f"{info.title}. {info.action}")
            return
        parent = (
            self._settings_dlg.win
            if (self._settings_dlg is not None and self._settings_dlg.win.winfo_exists())
            else self.root
        )
        HumanizedErrorDialog(parent, info, theme_pref=str(self.cfg.get("theme", "auto")))

    def _tooltip_text(self) -> str:
        host = get_link_host(str(self.cfg.get("host", "127.0.0.1")))
        port = int(self.cfg.get("port", 1080))
        domain = self.cfg.get("worker_domain", "") or "публичный пул CF"
        state = "работает" if self.controller.is_running() else "остановлен"
        return f"{APP_NAME} v{__version__} — {state}\n{host}:{port} ({domain})"

    def _sync_tray_indicator(self) -> None:
        self.tray.set_tooltip(self._tooltip_text())
        st = self.controller.get_status_snapshot()
        if not st.get("running"):
            self.tray.set_status("err")
            return
        ns = st.get("network_state", True)
        w429 = int(st.get("workers_429", 0))
        if ns is None or ns is False or (st.get("has_custom_worker") and w429 > 0):
            self.tray.set_status("warn")
        elif self._available_update is not None:
            self.tray.set_status("update")
        else:
            self.tray.set_status("ok")

    def _schedule_tray_status_sync(self) -> None:
        if self._exiting:
            return
        self._sync_tray_indicator()
        self.root.after(5000, self._schedule_tray_status_sync)

    def _update_tooltip(self) -> None:
        self._sync_tray_indicator()

    def _build_tray_menu(self):
        host = get_link_host(str(self.cfg.get("host", "127.0.0.1")))
        port = int(self.cfg.get("port", 1080))
        running = self.controller.is_running()
        items = [
            (f"Открыть в Telegram ({host}:{port})", lambda: self._post(lambda: _open_tg_link(self.cfg, self.tray, self.root)), True),
            ("Скопировать ссылку", lambda: self._post(self._on_copy_link), False),
            ("Подключить телефон (Wi-Fi / QR)...", lambda: self._post(self._open_lan_qr), False),
        ]
        if self._available_update is not None:
            upd = self._available_update
            items.append((f"Обновление {upd.tag}...", lambda u=upd: self._post(lambda: self._open_update_dialog(u)), False))
        items.extend([
            (None, None, False),
            ("Остановить сервер" if running else "Запустить сервер", lambda: self._post(self._on_toggle_server_clicked), False),
            ("Перезапустить прокси", lambda: self._post(self._on_restart_clicked), False),
            ("Настройки...", lambda: self._post(self._open_settings), False),
            ("Инструкция подключения", lambda: self._post(lambda: self._open_first_run(force=True)), False),
            ("Справочник ошибок", lambda: self._post(self._open_error_guide), False),
            ("Проверить обновления", lambda: self._post(lambda: self._start_update_check(manual=True)), False),
            ("Открыть логи", lambda: self._post(self._on_open_logs), False),
            (None, None, False),
            ("Выход (выгрузить полностью)", lambda: self._post(self._on_exit), False),
        ])
        return items

    def _on_copy_link(self) -> None:
        url = tg_proxy_url(self.cfg)
        self.root.clipboard_clear()
        self.root.clipboard_append(url)
        self.root.update()
        self.tray.show_notification(APP_NAME, f"Ссылка скопирована:\n{url}")

    def _on_open_logs(self) -> None:
        if LOG_FILE.exists():
            try:
                os.startfile(str(LOG_FILE))
                return
            except Exception as exc:
                self._show_error(exc)
        else:
            show_native_info("Файл логов ещё не создан.", APP_NAME)

    def _open_error_guide(self) -> None:
        parent = (
            self._settings_dlg.win
            if (self._settings_dlg is not None and self._settings_dlg.win.winfo_exists())
            else self.root
        )
        ErrorGuideDialog(parent, self.cfg)

    def _toggle_lan_access(self, enabled: bool) -> Tuple[bool, Optional[str]]:
        new_host = "0.0.0.0" if enabled else "127.0.0.1"
        if str(self.cfg.get("host", "127.0.0.1")).strip() == new_host and self.controller.is_running():
            return True, None
        prev_host = self.cfg.get("host", "127.0.0.1")
        self.cfg["host"] = new_host
        ok, err = self.controller.restart(self.cfg)
        if not ok:
            self.cfg["host"] = prev_host
            self.controller.start(self.cfg)
            self._sync_tray_indicator()
            return False, err
        save_config(self.cfg)
        self.controller.update_watch_config(self.cfg)
        if self._settings_dlg is not None and self._settings_dlg.win.winfo_exists():
            self._settings_dlg._cfg["host"] = new_host
            self._settings_dlg.host_var.set(new_host)
        self._sync_tray_indicator()
        return True, None

    def _open_lan_qr(self) -> None:
        if self._lan_qr_dlg is not None and self._lan_qr_dlg.win.winfo_exists():
            self._lan_qr_dlg.win.deiconify()
            self._lan_qr_dlg.win.lift()
            self._lan_qr_dlg.win.focus_force()
            return
        parent = (
            self._settings_dlg.win
            if (self._settings_dlg is not None and self._settings_dlg.win.winfo_exists())
            else self.root
        )
        self._lan_qr_dlg = LanQrDialog(parent, self.cfg, on_toggle_lan=self._toggle_lan_access)
        self._lan_qr_dlg.win.lift()

    def _apply_first_run_port(self, new_port: int) -> Tuple[bool, Optional[str]]:
        prev_port = int(self.cfg.get("port", 1080))
        self.cfg["port"] = int(new_port)
        ok, err = self.controller.restart(self.cfg)
        if not ok:
            self.cfg["port"] = prev_port
            self.controller.start(self.cfg)
            self._sync_tray_indicator()
            return False, err
        save_config(self.cfg)
        self.controller.update_watch_config(self.cfg)
        if self._settings_dlg is not None and self._settings_dlg.win.winfo_exists():
            self._settings_dlg._cfg["port"] = int(new_port)
            self._settings_dlg.port_var.set(str(new_port))
        self._sync_tray_indicator()
        self.controller.run_auto_tune_async(
            self.cfg,
            on_notice=lambda msg: self._post(lambda: self._on_autotune_notice(msg)),
        )
        self.controller.start_zapret_watcher(
            self.cfg,
            on_notice=lambda msg: self._post(lambda: self._on_autotune_notice(msg)),
        )
        return True, None

    def _on_toggle_server_clicked(self) -> None:
        if self.controller.is_running():
            threading.Thread(target=self._stop_server_background, daemon=True, name="proxy-stop").start()
        else:
            threading.Thread(target=self._start_server_background, daemon=True, name="proxy-start").start()

    def _stop_server_background(self) -> None:
        log.info("Stopping server by user request")
        self.controller.stop(timeout=4.0, stop_desync=True)
        self._post(lambda: self._on_restart_finished(False, "Сервер полностью остановлен"))

    def _start_server_background(self) -> None:
        ok, err = self.controller.start(
            self.cfg,
            on_error=lambda msg: self._post(lambda: self._show_error(msg)),
        )
        self._post(lambda: self._on_restart_finished(ok, err or ""))

    def _on_restart_clicked(self) -> None:
        threading.Thread(target=self._restart_background, daemon=True, name="proxy-restart").start()

    def _restart_background(self) -> None:
        ok, err = self.controller.restart(
            self.cfg,
            on_error=lambda msg: self._post(lambda: self._show_error(msg)),
        )
        self._post(lambda: self._on_restart_finished(ok, err or ""))

    def _on_restart_finished(self, ok: bool, err: str) -> None:
        self._sync_tray_indicator()
        if ok:
            self.controller.run_auto_tune_async(
                self.cfg,
                on_notice=lambda msg: self._post(lambda: self._on_autotune_notice(msg)),
            )
            self.controller.start_zapret_watcher(
                self.cfg,
                on_notice=lambda msg: self._post(lambda: self._on_autotune_notice(msg)),
            )
            host = get_link_host(str(self.cfg.get("host", "127.0.0.1")))
            port = int(self.cfg.get("port", 1080))
            self.tray.show_notification(APP_NAME, f"Прокси запущен на {host}:{port}")
        elif err == "Сервер полностью остановлен":
            self.tray.show_notification(APP_NAME, "Сервер и встроенный zapret2 остановлены.")

    def _on_autotune_notice(self, msg: str) -> None:
        self._sync_tray_indicator()
        self.tray.show_notification(APP_NAME, msg)

    def _on_theme_changed(self, theme_pref: str) -> None:
        self.cfg["theme"] = theme_pref
        p = get_theme_palette(theme_pref)
        self.root.configure(bg=p["bg"])
        _style_ttk(self.root, p)

    def _open_settings(self) -> None:
        if self._settings_dlg is not None and self._settings_dlg.win.winfo_exists():
            self._settings_dlg.win.deiconify()
            self._settings_dlg.win.lift()
            self._settings_dlg.win.focus_force()
            return
        self.cfg["autostart"] = load_config().get("autostart", self.cfg.get("autostart", False))
        self._settings_dlg = SettingsDialog(
            self.root,
            self.cfg,
            self.controller,
            self._on_settings_applied,
            on_toggle_server=self._on_toggle_server_clicked,
            on_full_exit=self._on_exit,
            on_open_guide=lambda: self._open_first_run(force=True),
            on_open_qr=self._open_lan_qr,
            on_theme_changed=self._on_theme_changed,
            available_update=self._available_update,
            on_open_update=self._open_update_dialog,
            on_update_found=self._set_available_update,
        )
        self._settings_dlg.win.lift()

    def _set_available_update(self, info: UpdateInfo) -> None:
        self._available_update = info
        self._sync_tray_indicator()

    def _skip_update_version(self, tag: str) -> None:
        self.cfg["skipped_update_tag"] = tag
        save_config(self.cfg)
        self._available_update = None
        self._sync_tray_indicator()

    def _open_update_dialog(self, info: UpdateInfo) -> None:
        if self._update_dlg is not None and self._update_dlg.win.winfo_exists():
            self._update_dlg.win.deiconify()
            self._update_dlg.win.lift()
            self._update_dlg.win.focus_force()
            return
        parent = (
            self._settings_dlg.win
            if (self._settings_dlg is not None and self._settings_dlg.win.winfo_exists())
            else self.root
        )
        self._update_dlg = UpdateDialog(
            parent,
            info,
            theme_pref=str(self.cfg.get("theme", "auto")),
            on_skip=self._skip_update_version,
            on_before_restart=self._on_exit,
        )
        self._update_dlg.win.lift()

    def _schedule_periodic_update_check(self) -> None:
        if self._exiting:
            return
        if self.cfg.get("check_updates", True):
            self._start_update_check(manual=False)
        self.root.after(AUTO_UPDATE_INTERVAL_MS, self._schedule_periodic_update_check)

    def _start_update_check(self, *, manual: bool = False) -> None:
        def _worker() -> None:
            info, err = check_for_update_sync(__version__)
            self._post(lambda: self._on_update_checked(info, err, manual=manual))

        threading.Thread(target=_worker, daemon=True, name="freetg-update-check").start()

    def _on_update_checked(
        self, info: Optional[UpdateInfo], err: Optional[str], *, manual: bool
    ) -> None:
        if err:
            if manual:
                self._show_error(f"Не удалось проверить обновления: {err}")
            return
        if info is None:
            if manual:
                show_native_info(f"Установлена актуальная версия FreeTG (v{__version__}).", APP_NAME)
            return
        if not manual and info.tag == self.cfg.get("skipped_update_tag", ""):
            return
        self._available_update = info
        self._sync_tray_indicator()
        if self._settings_dlg is not None and self._settings_dlg.win.winfo_exists():
            self._settings_dlg._show_update_banner(info)
        if manual:
            self._open_update_dialog(info)
        elif self._notified_update_tag != info.tag:
            self._notified_update_tag = info.tag
            self.tray.show_notification(
                APP_NAME,
                f"Доступно обновление FreeTG {info.tag} (установлена v{__version__}). Откройте «Обновление» в трее.",
            )

    def _on_settings_applied(self, new_cfg: Dict[str, Any], restart_needed: bool) -> None:
        self.cfg = new_cfg
        self.controller.update_watch_config(self.cfg)
        self._sync_tray_indicator()
        if restart_needed:
            self._on_restart_clicked()
        else:
            self.tray.show_notification(APP_NAME, "Настройки сохранены.")

    def _open_first_run(self, *, force: bool = False, port_notice: str = "") -> None:
        ensure_dirs()
        if not force and FIRST_RUN_MARKER.exists():
            return
        if self._first_run_dlg is not None and self._first_run_dlg.win.winfo_exists():
            self._first_run_dlg.win.deiconify()
            self._first_run_dlg.win.lift()
            self._first_run_dlg.win.focus_force()
            return
        dlg = FirstRunDialog(
            self.root,
            self.cfg,
            controller=self.controller,
            on_port_changed=self._apply_first_run_port,
            port_notice=port_notice,
        )
        self._first_run_dlg = dlg
        self.root.wait_window(dlg.win)
        if dlg.accepted and dlg.dont_show_again:
            try:
                FIRST_RUN_MARKER.touch()
            except OSError:
                pass

    def _on_exit(self) -> None:
        if self._exiting:
            return
        self._exiting = True
        log.info("Exiting FreeTG tray application")
        self.tray.stop()
        for dlg in (self._settings_dlg, self._first_run_dlg, self._lan_qr_dlg, self._update_dlg):
            if dlg is not None:
                try:
                    if dlg.win.winfo_exists():
                        dlg.win.destroy()
                except Exception:
                    pass
        threading.Thread(target=lambda: (time.sleep(2.0), os._exit(0)), daemon=True, name="force-exit").start()
        self.controller.stop(timeout=2.5, stop_desync=True)
        desync_manager.stop()
        release_single_instance_mutex()
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass

    def _start_with_autostart_retries(self) -> None:
        """Soft background startup for --autostart so Windows boot doesn't flash error popups."""
        def _worker() -> None:
            ok = False
            err: Optional[str] = None
            for attempt in range(3):
                ok, err = self.controller.start(self.cfg)
                if ok:
                    break
                time.sleep(2.0)
            self._post(lambda: self._on_boot_start_done(ok, err))

        threading.Thread(target=_worker, daemon=True, name="freetg-boot-start").start()

    def _on_boot_start_done(self, ok: bool, err: Optional[str]) -> None:
        self._sync_tray_indicator()
        if ok:
            self.controller.run_auto_tune_async(
                self.cfg,
                on_notice=lambda msg: self._post(lambda: self._on_autotune_notice(msg)),
            )
            self.controller.start_zapret_watcher(
                self.cfg,
                on_notice=lambda msg: self._post(lambda: self._on_autotune_notice(msg)),
            )
        elif err:
            self._show_error(err, allow_dialog=False)

    def run(self) -> int:
        self.tray.start()
        is_first_run = not FIRST_RUN_MARKER.exists()
        port_notice = ""

        # On first run, pre-check default port and seamlessly auto-select a free port if occupied
        if is_first_run:
            host = str(self.cfg.get("host", "127.0.0.1")).strip() or "127.0.0.1"
            desired_port = int(self.cfg.get("port", 1080))
            if not is_port_available(host, desired_port):
                owner = get_port_owner_process(desired_port)
                who = f" ({owner[1]})" if owner else ""
                free_port = find_free_port(host, preferred=(1088, 1081, 8443, 1443, 10808, 2080))
                self.cfg["port"] = free_port
                save_config(self.cfg)
                port_notice = (
                    f"Порт {desired_port} занят другой программой{who} — автоматически выбран свободный порт {free_port}. "
                    "Вы можете сменить его ниже."
                )
                log.info("First run: port %d busy%s, auto-selected free port %d", desired_port, who, free_port)

        if self._autostart_boot and not is_first_run:
            self._start_with_autostart_retries()
        else:
            ok, err = self.controller.start(
                self.cfg,
                on_error=None if is_first_run else (lambda msg: self._post(lambda: self._show_error(msg))),
            )
            self._sync_tray_indicator()

            if ok:
                self.controller.run_auto_tune_async(
                    self.cfg,
                    on_notice=lambda msg: self._post(lambda: self._on_autotune_notice(msg)),
                )
                self.controller.start_zapret_watcher(
                    self.cfg,
                    on_notice=lambda msg: self._post(lambda: self._on_autotune_notice(msg)),
                )
                if is_first_run:
                    self.root.after(200, lambda: self._open_first_run(force=True, port_notice=port_notice))
                else:
                    host = get_link_host(str(self.cfg.get("host", "127.0.0.1")))
                    port = int(self.cfg.get("port", 1080))
                    self.tray.show_notification(APP_NAME, f"Прокси запущен: {host}:{port}")
            elif is_first_run:
                fail_note = port_notice or "Не удалось занять выбранный порт — укажите свободный порт ниже и нажмите «Применить»."
                self.root.after(200, lambda: self._open_first_run(force=True, port_notice=fail_note))
            elif err:
                self.root.after(200, self._open_settings)

        if self.cfg.get("check_updates", True):
            self.root.after(AUTO_UPDATE_INITIAL_DELAY_MS, self._schedule_periodic_update_check)

        self.root.after(5000, self._schedule_tray_status_sync)
        self.root.after(100, self._pump_ui_queue)
        self.root.mainloop()
        self.tray.stop()
        self.controller.stop(timeout=3.0)
        desync_manager.stop()
        return 0


def run_tray_main(*, autostart_boot: bool = False) -> int:
    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("FreeTG.Proxy.App")
        except Exception:
            pass

    if not acquire_single_instance_mutex():
        if not autostart_boot:
            show_native_info("Приложение FreeTG уже запущено, проверьте системный трей.", APP_NAME)
        return 0

    try:
        cleanup_stale_update_artifacts()
        cfg = load_config()
        setup_logging(
            bool(cfg.get("verbose", False)),
            log_max_mb=float(cfg.get("log_max_mb", 5)),
        )
        save_config(cfg)
        log.info(
            "Starting %s v%s (AES=%s, UI=tkinter, autostart=%s)",
            APP_NAME, __version__, AES_BACKEND_NAME, autostart_boot,
        )
        tray_app = FreeTGTrayApplication(cfg, autostart_boot=autostart_boot)
        return tray_app.run()
    finally:
        release_single_instance_mutex()
