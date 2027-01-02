"""Subprocess JSONL bridge for the native BloodCore MTProto engine (--control-stdio)."""

from __future__ import annotations

from collections import deque
import json
import logging
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

from .app_config import (
    APP_DIR,
    DEFAULT_CONFIG,
    parse_worker_domains,
    resolve_bloodcore_binary,
    resolve_frag_strategy,
    sanitize_worker_domain,
)
from .crypto import normalize_secret
from .desync import desync_manager
from .errors import redact_log_text
from .server import DEFAULT_SECRET, _human_bytes

log = logging.getLogger("freetg.bloodcore")

_VALID_MODES = frozenset({"auto", "v1", "v2"})
_TLS_FRAG_BYPASS_MODES = frozenset({"tls_frag", "tls_record_split", "tls_multi_cut"})
_VALID_BYPASS_MODES = frozenset(
    {"auto", "port80", "windivert", "windivert1", "tls_frag", "tls_record_split", "tls_multi_cut", "direct"}
)


def _human_bytes_ru(n: int) -> str:
    val = float(max(0, int(n)))
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if abs(val) < 1024.0:
            return f"{val:.1f} {unit}" if unit != "Б" else f"{int(val)} Б"
        val /= 1024.0
    return f"{val:.1f} ТБ"


def _map_network_state(raw: Any) -> Optional[bool]:
    """Map BloodCore string network_state ('ok'|'offline'|'degraded') to UI three-state."""
    if raw is None or isinstance(raw, bool):
        return raw
    low = str(raw).strip().lower()
    if low == "ok":
        return True
    if low == "offline":
        return None
    if low == "degraded":
        return False
    return True


def build_bloodcore_args(
    cfg: Dict[str, Any],
    *,
    stats_interval: float = 1.0,
    config_dir: Optional[Path] = None,
) -> List[str]:
    """Build CLI flags for launching freetg-bloodcore in JSONL --control-stdio mode."""
    host = str(cfg.get("host", DEFAULT_CONFIG["host"])).strip() or "127.0.0.1"
    port = int(cfg.get("port", DEFAULT_CONFIG["port"]))
    # Validate secret early, but pass it via FREETG_SECRET env var (never argv)
    normalize_secret(str(cfg.get("secret", DEFAULT_SECRET)))

    mode = str(cfg.get("mode", "auto")).strip().lower()
    if mode not in _VALID_MODES:
        mode = "auto"

    bypass_mode = str(cfg.get("bypass_mode", "auto")).strip().lower()
    if bypass_mode not in _VALID_BYPASS_MODES:
        bypass_mode = "auto"

    pool_size = max(0, min(10, int(cfg.get("pool_size", 3))))
    interval_sec = max(1, int(round(float(stats_interval or 1.0))))
    worker_domain = sanitize_worker_domain(str(cfg.get("worker_domain", "")))
    frag_strategy = resolve_frag_strategy(cfg)
    frag_tls = bool(cfg.get("frag_tls", False)) or bypass_mode in _TLS_FRAG_BYPASS_MODES or bool(frag_strategy)
    mini_apps_pac = bool(cfg.get("mini_apps_pac", True))
    cfg_dir = Path(config_dir) if config_dir is not None else APP_DIR

    args: List[str] = [
        "--host",
        host,
        "--port",
        str(port),
        "--mode",
        mode,
        "--bypass-mode",
        bypass_mode,
        "--pool-size",
        str(pool_size),
        "--stats-interval",
        str(interval_sec),
        "--control-stdio",
    ]
    if worker_domain:
        args.extend(["--worker-domain", worker_domain])
    if frag_tls:
        args.append("--frag-tls")
    if frag_strategy:
        args.extend(["--frag-strategy", frag_strategy])
    if not mini_apps_pac:
        args.append("--no-pac")
    args.extend(["--config-dir", str(cfg_dir)])
    if bool(cfg.get("verbose", False)):
        args.append("-v")
    return args


class BloodCoreEngine:
    """Manages a freetg-bloodcore subprocess over stdin/stdout JSONL control protocol."""

    def __init__(
        self,
        binary_path: Optional[Path] = None,
        *,
        command_prefix: Optional[Sequence[str]] = None,
    ) -> None:
        self._binary_path: Optional[Path] = Path(binary_path) if binary_path is not None else None
        self._command_prefix: Optional[List[str]] = list(command_prefix) if command_prefix is not None else None

        self._lock = threading.Lock()
        self._stdin_lock = threading.Lock()
        self._probe_lock = threading.Lock()

        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._stdout_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None

        self._ready = False
        self._ready_event = threading.Event()
        self._start_error: Optional[str] = None
        self._last_error: Optional[str] = None

        self._version: str = ""
        self._host: str = "127.0.0.1"
        self._ports: List[int] = []
        self._mode: str = "auto"
        self._has_custom_worker: bool = False

        self._redact_secrets: List[str] = []
        self._redact_domains: List[str] = []
        self._stderr_tail: Deque[str] = deque(maxlen=25)
        self._stats: Dict[str, Any] = {}
        self._last_ack: Optional[Dict[str, Any]] = None

        self._probe_seq: int = 0
        self._pending_probes: Dict[str, Tuple[threading.Event, Dict[str, Any]]] = {}

    @property
    def last_error(self) -> Optional[str]:
        with self._lock:
            return self._last_error

    @property
    def version(self) -> str:
        with self._lock:
            return self._version

    @property
    def last_ack(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._last_ack) if self._last_ack is not None else None

    def is_running(self) -> bool:
        with self._lock:
            return bool(self._proc is not None and self._proc.poll() is None and self._ready)

    def _redact(self, text: str) -> str:
        return redact_log_text(
            text,
            secrets=self._redact_secrets,
            worker_domains=self._redact_domains,
        )

    def _resolve_command(self, cli_args: List[str]) -> Tuple[Optional[List[str]], Optional[str]]:
        if self._command_prefix is not None:
            return list(self._command_prefix) + cli_args, None
        bin_path = self._binary_path or resolve_bloodcore_binary()
        if bin_path is None or not bin_path.is_file():
            return None, "Бинарный файл freetg-bloodcore не найден."
        self._binary_path = bin_path
        return [str(bin_path), *cli_args], None

    def start(
        self,
        cfg: Dict[str, Any],
        *,
        stats_interval: float = 1.0,
        wait_ready: float = 10.0,
    ) -> Tuple[bool, Optional[str]]:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return True, None
            self._ready = False
            self._start_error = None
            self._last_error = None
            self._stderr_tail.clear()
            self._stats = {}
            self._last_ack = None
            self._version = ""
            self._ready_event = threading.Event()

        try:
            cli_args = build_bloodcore_args(cfg, stats_interval=stats_interval)
        except Exception as exc:
            err = f"Некорректная конфигурация BloodCore: {exc}"
            with self._lock:
                self._last_error = err
            return False, err

        cmd, err_cmd = self._resolve_command(cli_args)
        if err_cmd or cmd is None:
            with self._lock:
                self._last_error = err_cmd
            return False, err_cmd

        raw_secret = str(cfg.get("secret", DEFAULT_SECRET))
        try:
            norm_secret = normalize_secret(raw_secret).hex()
        except ValueError:
            norm_secret = raw_secret
        worker_domains = parse_worker_domains(str(cfg.get("worker_domain", "")))

        bypass_mode = str(cfg.get("bypass_mode", "auto")).strip().lower()
        init_frag_strategy = resolve_frag_strategy(cfg)
        mode = str(cfg.get("mode", "auto")).strip().lower()
        if mode not in _VALID_MODES:
            mode = "auto"

        with self._lock:
            self._redact_secrets = [s for s in {raw_secret, norm_secret} if s]
            self._redact_domains = list(worker_domains)
            self._mode = mode
            self._has_custom_worker = bool(worker_domains)
            self._host = str(cfg.get("host", "127.0.0.1")).strip() or "127.0.0.1"
            self._ports = [int(cfg.get("port", 1080))]
            self._stats = {
                "active_conns": 0,
                "total_conns": 0,
                "reqs_ok": 0,
                "reqs_failed": 0,
                "idle": 0,
                "bytes_tx": 0,
                "bytes_rx": 0,
                "domains_healthy": 19,
                "domains_total": 19,
                "has_custom_worker": bool(worker_domains),
                "workers_healthy": len(worker_domains),
                "workers_total": len(worker_domains),
                "workers_429": 0,
                "network_state": "ok",
                "last_rtt_ms": 0,
                "last_dc": 0,
                "last_route": "",
                "frag_tls": bool(cfg.get("frag_tls", False)) or bypass_mode in _TLS_FRAG_BYPASS_MODES or bool(init_frag_strategy),
                "frag_strategy": init_frag_strategy or "none",
                "prefer_port80_cf": bypass_mode == "port80",
            }

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if sys.platform == "win32" else 0
        child_env = os.environ.copy()
        child_env["FREETG_SECRET"] = norm_secret
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                creationflags=creationflags,
            )
        except OSError as exc:
            err = self._redact(f"Не удалось запустить BloodCore: {exc}")
            with self._lock:
                self._last_error = err
            return False, err

        ready_ev = self._ready_event
        t_out = threading.Thread(
            target=self._stdout_reader_loop,
            args=(proc, ready_ev),
            daemon=True,
            name="bloodcore-stdout",
        )
        t_err = threading.Thread(
            target=self._stderr_reader_loop,
            args=(proc,),
            daemon=True,
            name="bloodcore-stderr",
        )
        with self._lock:
            self._proc = proc
            self._stdout_thread = t_out
            self._stderr_thread = t_err

        t_out.start()
        t_err.start()

        timeout = max(0.1, float(wait_ready))
        if not ready_ev.wait(timeout=timeout):
            err = f"BloodCore не ответил готовностью за {timeout:.1f} с"
            with self._lock:
                if self._stderr_tail:
                    err = f"{err}: {self._stderr_tail[-1]}"
                self._last_error = err
            self.stop(timeout=2.0)
            return False, err

        with self._lock:
            if self._ready and self._proc is proc and proc.poll() is None:
                return True, None
            err = self._start_error or self._last_error or "BloodCore завершился до инициализации"
            self._last_error = err

        self.stop(timeout=1.0)
        return False, err

    def _stderr_reader_loop(self, proc: subprocess.Popen[bytes]) -> None:
        stream = proc.stderr
        if stream is None:
            return
        try:
            while True:
                raw = stream.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    continue
                clean = self._redact(line)
                with self._lock:
                    self._stderr_tail.append(clean)
                upper = clean.upper()
                if "ERROR" in upper or "FATAL" in upper or "PANIC" in upper:
                    log.error("[bloodcore] %s", clean)
                elif "WARN" in upper:
                    log.warning("[bloodcore] %s", clean)
                elif "DEBUG" in upper:
                    log.debug("[bloodcore] %s", clean)
                else:
                    log.info("[bloodcore] %s", clean)
        except Exception:
            log.debug("bloodcore stderr reader closed", exc_info=True)

    def _stdout_reader_loop(self, proc: subprocess.Popen[bytes], ready_ev: threading.Event) -> None:
        stream = proc.stdout
        if stream is None:
            ready_ev.set()
            return
        try:
            while True:
                raw = stream.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    log.debug("[bloodcore stdout] %s", self._redact(line))
                    continue
                if not isinstance(msg, dict):
                    continue
                self._handle_event(msg, ready_ev)
        except Exception:
            log.debug("bloodcore stdout reader closed", exc_info=True)
        finally:
            stderr_t = self._stderr_thread
            if stderr_t is not None and stderr_t.is_alive() and threading.current_thread() is not stderr_t:
                stderr_t.join(timeout=0.3)
            rc = proc.poll()
            with self._lock:
                if not self._ready:
                    detail = self._stderr_tail[-1] if self._stderr_tail else f"код выхода {rc}"
                    if not self._start_error:
                        self._start_error = self._redact(f"BloodCore завершился при запуске: {detail}")
                        self._last_error = self._start_error
                elif self._proc is proc:
                    self._ready = False
                    if rc not in (None, 0):
                        detail = self._stderr_tail[-1] if self._stderr_tail else f"код выхода {rc}"
                        self._last_error = self._redact(f"BloodCore остановился неожиданно: {detail}")
                        log.warning("%s", self._last_error)
            ready_ev.set()
            self._fail_pending_probes("BloodCore process exited")

    def _handle_event(self, msg: Dict[str, Any], ready_ev: threading.Event) -> None:
        ev = str(msg.get("event", "")).strip().lower()
        if ev == "ready":
            with self._lock:
                self._ready = True
                self._version = str(msg.get("version", ""))
                if msg.get("host"):
                    self._host = str(msg["host"])
                if isinstance(msg.get("ports"), list):
                    self._ports = [int(p) for p in msg["ports"]]
            log.info(
                "BloodCore ready (version=%s, host=%s, ports=%s)",
                self._version or "unknown",
                self._host,
                self._ports,
            )
            ready_ev.set()
        elif ev == "stats":
            with self._lock:
                self._stats.update(msg)
        elif ev == "probe_result":
            probe_id = str(msg.get("id", ""))
            ok = bool(msg.get("ok", False))
            try:
                bytes_sent = int(msg.get("bytes_sent", 0))
            except (TypeError, ValueError):
                bytes_sent = 0
            raw_detail = str(msg.get("detail", "") or "")
            detail = self._redact(raw_detail) if raw_detail else None
            with self._probe_lock:
                entry = self._pending_probes.get(probe_id)
                if entry is not None:
                    ev_obj, slot = entry
                    slot["ok"] = ok
                    slot["bytes_sent"] = bytes_sent
                    slot["detail"] = detail
                    ev_obj.set()
        elif ev == "ack":
            cmd_name = str(msg.get("cmd", ""))
            ok = bool(msg.get("ok", True))
            detail = self._redact(str(msg.get("detail", "") or ""))
            with self._lock:
                self._last_ack = {"cmd": cmd_name, "ok": ok, "detail": detail}
            if ok:
                log.debug("BloodCore ack cmd=%s ok=True", cmd_name)
            else:
                log.warning("BloodCore ack cmd=%s ok=False detail=%s", cmd_name, detail)
        elif ev == "error":
            detail = self._redact(str(msg.get("detail") or msg.get("message") or "unknown error"))
            with self._lock:
                self._last_error = detail
                if not self._ready:
                    self._start_error = detail
            log.error("BloodCore error event: %s", detail)
            if not self._ready:
                ready_ev.set()

    def _fail_pending_probes(self, reason: str) -> None:
        with self._probe_lock:
            for ev_obj, slot in self._pending_probes.values():
                if not ev_obj.is_set():
                    slot["ok"] = False
                    slot["bytes_sent"] = 0
                    slot["detail"] = reason
                    ev_obj.set()

    def _send_cmd(self, payload: Dict[str, Any]) -> bool:
        with self._lock:
            proc = self._proc
        if proc is None or proc.poll() is not None or proc.stdin is None:
            return False
        wire = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        with self._stdin_lock:
            try:
                proc.stdin.write(wire)
                proc.stdin.flush()
                return True
            except (BrokenPipeError, OSError, ValueError):
                return False

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            proc = self._proc
            t_out = self._stdout_thread
            t_err = self._stderr_thread
            self._ready = False

        if proc is None:
            self._fail_pending_probes("BloodCore stopped")
            return

        if proc.poll() is None:
            self._send_cmd({"cmd": "shutdown"})
            try:
                proc.wait(timeout=max(0.2, float(timeout)))
            except subprocess.TimeoutExpired:
                log.warning("BloodCore did not exit cleanly within %.1fs; terminating", timeout)
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    log.warning("BloodCore did not respond to terminate; killing")
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
                except OSError:
                    pass

        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

        cur = threading.current_thread()
        for t in (t_out, t_err):
            if t is not None and t.is_alive() and t is not cur:
                t.join(timeout=1.0)

        with self._lock:
            if self._proc is proc:
                self._proc = None
                self._stdout_thread = None
                self._stderr_thread = None

        self._fail_pending_probes("BloodCore stopped")

    def handle_system_resume(self) -> bool:
        return self._send_cmd({"cmd": "resume"})

    def request_stats(self) -> bool:
        return self._send_cmd({"cmd": "stats"})

    def set_live_bypass(
        self,
        *,
        frag_tls: bool,
        frag_strategy: str = "none",
        prefer_port80_cf: bool = False,
    ) -> bool:
        ok = self._send_cmd(
            {
                "cmd": "set_bypass",
                "frag_tls": bool(frag_tls),
                "frag_strategy": str(frag_strategy or "none"),
                "prefer_port80_cf": bool(prefer_port80_cf),
            }
        )
        if ok:
            with self._lock:
                self._stats["frag_tls"] = bool(frag_tls)
                self._stats["frag_strategy"] = str(frag_strategy or "none")
                self._stats["prefer_port80_cf"] = bool(prefer_port80_cf)
        return ok

    def probe_deep_stream(
        self,
        dc: int = 2,
        target_bytes: int = 22000,
        timeout: float = 15.0,
    ) -> Tuple[bool, int, Optional[str]]:
        if not self.is_running():
            return False, 0, "BloodCore engine is not running"

        ev = threading.Event()
        slot: Dict[str, Any] = {"ok": False, "bytes_sent": 0, "detail": None}
        with self._probe_lock:
            self._probe_seq += 1
            probe_id = f"p{self._probe_seq}"
            self._pending_probes[probe_id] = (ev, slot)

        sent = self._send_cmd(
            {
                "cmd": "probe_deep",
                "id": probe_id,
                "dc": int(dc),
                "target_bytes": int(target_bytes),
            }
        )
        if not sent:
            with self._probe_lock:
                self._pending_probes.pop(probe_id, None)
            return False, 0, "Failed to send probe_deep command to BloodCore"

        try:
            finished = ev.wait(timeout=max(0.1, float(timeout)))
            if not finished:
                return False, 0, f"probe_deep timeout ({timeout:.1f}s)"
            return bool(slot["ok"]), int(slot["bytes_sent"]), slot["detail"]
        finally:
            with self._probe_lock:
                self._pending_probes.pop(probe_id, None)

    def get_status_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            running = bool(self._proc is not None and self._proc.poll() is None and self._ready)
            if not running:
                return {"running": False, "err": self._last_error, "engine": "bloodcore"}
            st = dict(self._stats)
            cfg_mode = self._mode
            has_custom = self._has_custom_worker

        bytes_tx = int(st.get("bytes_tx", 0) or 0)
        bytes_rx = int(st.get("bytes_rx", 0) or 0)
        raw_route = str(st.get("last_route") or "").strip()
        last_route = None if (not raw_route or raw_route.lower() == "none") else raw_route
        prefer_port80 = bool(st.get("prefer_port80_cf", False))
        frag_tls = bool(st.get("frag_tls", False))
        frag_strategy = str(st.get("frag_strategy", "none") or "none")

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
            if frag_strategy and frag_strategy != "none":
                desync_detail = frag_strategy
        elif last_route == "tg_direct":
            desync_label = "TG Direct WS"
        else:
            desync_label = "CF Port 443"

        raw_rtt = st.get("last_rtt_ms")
        last_rtt_ms = int(raw_rtt) if raw_rtt is not None and int(raw_rtt) > 0 else None
        raw_dc = st.get("last_dc")
        last_dc = int(raw_dc) if raw_dc is not None and int(raw_dc) > 0 else None
        mode_label = str(st.get("mode") or ("V1" if cfg_mode in ("auto", "v1") else cfg_mode)).upper()

        return {
            "running": True,
            "mode": mode_label,
            "active_conns": int(st.get("active_conns", 0) or 0),
            "total_conns": int(st.get("total_conns", 0) or 0),
            "reqs_ok": int(st.get("reqs_ok", 0) or 0),
            "reqs_failed": int(st.get("reqs_failed", 0) or 0),
            "tx": _human_bytes(bytes_tx),
            "rx": _human_bytes(bytes_rx),
            "tx_ru": _human_bytes_ru(bytes_tx),
            "rx_ru": _human_bytes_ru(bytes_rx),
            "idle": int(st.get("idle", 0) or 0),
            "desync": desync_label,
            "desync_detail": desync_detail,
            "domains_healthy": int(st.get("domains_healthy", 19) or 0),
            "domains_total": int(st.get("domains_total", 19) or 0),
            "has_custom_worker": bool(st.get("has_custom_worker", has_custom)),
            "workers_healthy": int(st.get("workers_healthy", 0) or 0),
            "workers_total": int(st.get("workers_total", 0) or 0),
            "workers_429": int(st.get("workers_429", 0) or 0),
            "network_state": _map_network_state(st.get("network_state", "ok")),
            "last_rtt_ms": last_rtt_ms,
            "last_dc": last_dc,
            "last_route": last_route,
            "engine": "bloodcore",
        }
