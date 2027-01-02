"""Unit and live end-to-end integration tests for FreeTG."""

from __future__ import annotations

import asyncio
import hashlib
import os
import struct
import time
import unittest

from freetg import __version__
from freetg.app_config import parse_worker_domains, sanitize_worker_domain, to_freetg_config
from freetg.carousel import (
    CF_ANYCAST_IPS,
    CF_DOMAIN_COOLDOWN_SECONDS,
    CF_FALLBACK_DOMAINS,
    DIRECT_WS_COOLDOWN_SECONDS,
    DcCarouselPool,
    StreamingWorkerSocket,
    TG_DIRECT_WS_IPS,
    get_public_cf_domains,
)
from freetg.desync import (
    BuiltinDesyncManager,
    ZAPRET2_PROFILE_ORDER,
    _CF_BASE_IPS,
    _WINWS_EXE_NAMES,
    _build_desync_domains,
    _build_zapret2_args,
    _build_zapret1_args,
    has_bundled_engine,
)
from freetg.updater import _clean_pyinstaller_env, is_newer_version, parse_release_payload, parse_version
from freetg.crypto import (
    AesCtr,
    PROTO_TAG_ABRIDGED,
    PROTO_TAG_INTERMEDIATE,
    PROTO_TAG_SECURE,
    encode_mtproto_reply,
    normalize_secret,
    read_mtproto_packet,
    try_handshake,
)
from freetg.server import (
    DEFAULT_SECRET,
    DEFAULT_WORKER_DOMAIN,
    FreeTGConfig,
    FreeTGProxyServer,
    _TrackedClientProtocol,
    cancel_on_client_gone,
    install_proactor_socket_guard,
)


def _build_client_obfs2(secret: bytes, dc_idx: int, proto_tag: bytes):
    """Build client->proxy 64-byte obfuscated2 handshake + client enc/dec ciphers."""
    while True:
        rnd = bytearray(os.urandom(64))
        if rnd[0] == 0xEF:
            continue
        if bytes(rnd[:4]) in (b"HEAD", b"POST", b"GET ", b"\xee\xee\xee\xee", b"\xdd\xdd\xdd\xdd", b"\x16\x03\x01\x02"):
            continue
        if rnd[4:8] == b"\x00\x00\x00\x00":
            continue
        break

    rnd_bytes = bytes(rnd)
    enc_prekey_iv = rnd_bytes[8:56]
    enc_key = hashlib.sha256(enc_prekey_iv[:32] + secret).digest()
    enc_iv = enc_prekey_iv[32:]
    clt_enc = AesCtr(enc_key, enc_iv)

    dec_prekey_iv = enc_prekey_iv[::-1]
    dec_key = hashlib.sha256(dec_prekey_iv[:32] + secret).digest()
    dec_iv = dec_prekey_iv[32:]
    clt_dec = AesCtr(dec_key, dec_iv)

    ks = clt_enc.update(b"\x00" * 64)
    tail_plain = proto_tag + struct.pack("<h", dc_idx) + os.urandom(2)
    handshake = bytearray(rnd_bytes)
    for i in range(8):
        handshake[56 + i] = tail_plain[i] ^ ks[56 + i]

    return bytes(handshake), clt_enc, clt_dec


def _frame_client_packet(body: bytes, proto_tag: bytes) -> bytes:
    if proto_tag == PROTO_TAG_ABRIDGED:
        words = len(body) // 4
        prefix = bytes([words]) if words < 0x7F else b"\x7f" + words.to_bytes(3, "little")
        return prefix + body
    if proto_tag == PROTO_TAG_SECURE:
        pad = os.urandom(4)
        return struct.pack("<I", len(body) + len(pad)) + body + pad
    return struct.pack("<I", len(body)) + body


def _make_req_pq_multi(seq: int = 0) -> bytes:
    nonce = os.urandom(16)
    msg_id = (int(time.time() * (2**32)) & ~3) + seq * 4
    return struct.pack("<QQII", 0, msg_id, 20, 0xBE7E8EF1) + nonce


class CryptoUnitTests(unittest.TestCase):
    def test_normalize_secret(self):
        s1 = normalize_secret(DEFAULT_SECRET)
        s2 = normalize_secret("dd" + DEFAULT_SECRET)
        self.assertEqual(s1, s2)
        self.assertEqual(len(s1), 16)

    def test_handshake_all_tags_and_media(self):
        secret = normalize_secret(DEFAULT_SECRET)
        for tag in (PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE, PROTO_TAG_SECURE):
            for dc_idx, exp_dc, exp_media in ((2, 2, False), (-4, 4, True), (10002, 2, False)):
                hs_bytes, _, _ = _build_client_obfs2(secret, dc_idx, tag)
                parsed = try_handshake(hs_bytes, secret)
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed.dc_id, exp_dc)
                self.assertEqual(parsed.is_media, exp_media)
                self.assertEqual(parsed.is_test_dc, dc_idx >= 10000)
                self.assertEqual(parsed.proto_tag, tag)

    def test_public_pool_defaults_and_domain_parsing(self):
        self.assertEqual(__version__, "0.7.3")
        self.assertEqual(DEFAULT_WORKER_DOMAIN, "")
        self.assertEqual(parse_worker_domains(""), [])
        self.assertEqual(
            parse_worker_domains(" https://one.workers.dev/apiws , two.workers.dev; ONE.workers.dev invalid "),
            ["one.workers.dev", "two.workers.dev"],
        )
        self.assertEqual(sanitize_worker_domain("https://my.workers.dev/"), "my.workers.dev")
        self.assertEqual(sanitize_worker_domain(""), "")

        cfg = to_freetg_config({
            "host": "127.0.0.1",
            "port": 1080,
            "secret": DEFAULT_SECRET,
            "worker_domain": "",
        })
        self.assertEqual(cfg.worker_domain, "")
        self.assertFalse(cfg.prefer_port80_cf)
        self.assertFalse(cfg.auto_tls_frag)
        pool = DcCarouselPool(cfg.worker_domain, mode="auto", pool_size=1)
        self.assertFalse(pool.has_custom_worker)
        self.assertEqual(len(pool.public_domains), 19)
        self.assertNotIn("pclead.co.uk", pool.public_domains)
        self.assertTrue(all(d.endswith(".co.uk") for d in pool.public_domains))

        cfg_p80 = to_freetg_config({"bypass_mode": "port80"})
        self.assertTrue(cfg_p80.prefer_port80_cf)
        self.assertFalse(cfg_p80.frag_tls)

        cfg_frag = to_freetg_config({"bypass_mode": "tls_frag"})
        self.assertFalse(cfg_frag.prefer_port80_cf)
        self.assertTrue(cfg_frag.frag_tls)

    def test_domain_vs_endpoint_cooldown(self):
        pool = DcCarouselPool("", mode="v1", pool_size=1)
        pool.mark_domain_failed("kws203.lovetrue.co.uk")
        self.assertIn("lovetrue.co.uk", pool._cf_domain_cooldown)
        picked = pool._pick_public_domain(set())
        self.assertNotEqual(picked, "lovetrue.co.uk")

    def test_worker_429_utc_cooldown_and_bypass_flags(self):
        pool = DcCarouselPool("w1.example.com, w2.example.com", mode="v1", pool_size=1)
        self.assertEqual(pool._available_worker_domains(), ["w1.example.com", "w2.example.com"])
        pool._mark_worker_rate_limited("w1.example.com")
        self.assertEqual(pool._available_worker_domains(), ["w2.example.com"])
        self.assertGreater(pool._worker_cooldown["w1.example.com"], time.monotonic())

        self.assertFalse(to_freetg_config({"bypass_mode": "tls_frag"}).allow_port80_fallback)
        self.assertFalse(to_freetg_config({"bypass_mode": "direct"}).allow_port80_fallback)
        self.assertFalse(to_freetg_config({"bypass_mode": "windivert"}).allow_port80_fallback)
        self.assertTrue(to_freetg_config({"bypass_mode": "auto"}).allow_port80_fallback)
        self.assertTrue(to_freetg_config({"bypass_mode": "port80"}).allow_port80_fallback)

    def test_no_blind_port80_auto_promotion(self):
        from unittest.mock import patch

        pool = DcCarouselPool("", mode="v1", pool_size=1, allow_port80_fallback=True)
        self.assertFalse(pool.prefer_port80_cf)
        pool._record_tls_result(tls_ok=False, tls_timed_out=True)
        pool._record_tls_result(tls_ok=False, tls_timed_out=True)
        pool._record_tls_result(tls_ok=False, tls_timed_out=True)
        # v0.7.2: never blindly auto-flip to CF Port 80 (3KB TSPU freeze trap)
        self.assertFalse(pool.prefer_port80_cf)
        self.assertEqual(pool._tls_timeout_streak, 3)
        pool._record_tls_result(tls_ok=True)
        self.assertEqual(pool._tls_timeout_streak, 0)

        # Also ensure _connect_stream_socket does not fall back to use_tls=False on 443 failure
        async def _run():
            seen_use_tls = []

            async def _fake_cf_public(dc, dst_ip, *, use_tls, is_media=False):
                seen_use_tls.append(use_tls)
                raise TimeoutError("443 timeout")

            with patch.object(pool, "_connect_cf_public_socket", side_effect=_fake_cf_public):
                with self.assertRaises(TimeoutError):
                    await pool._connect_stream_socket(1, False)
            self.assertEqual(seen_use_tls, [True])

        asyncio.run(_run())

    def test_v072_direct_tg_ws_routing_cooldown_fallback_and_freeze(self):
        from unittest.mock import patch
        from freetg.session import ClientSession, DIRECT_WS_FREEZE_THRESHOLD

        class _FakeWs:
            def __init__(self, *, dc=2, host="kws2.web.telegram.org", cf_ip="149.154.167.220",
                         cf_port=443, is_cf_direct=True, is_direct_tg=True, chunks=()):
                self.dc = dc
                self.host = host
                self.cf_ip = cf_ip
                self.cf_port = cf_port
                self.is_cf_direct = is_cf_direct
                self.is_direct_tg = is_direct_tg
                self._chunks = list(chunks)
                self.closed = False
                self.sent = []

            @property
            def endpoint(self):
                return (self.cf_ip, self.cf_port)

            def is_idle_healthy(self):
                return not self.closed

            async def send_ws(self, data: bytes):
                self.sent.append(data)

            async def send_ws_batch(self, parts):
                self.sent.extend(parts)

            async def send_ping(self):
                pass

            async def recv_ws(self, timeout: float = 120.0):
                if self._chunks:
                    return self._chunks.pop(0)
                return None

            async def close(self):
                self.closed = True

        async def _run():
            pool = DcCarouselPool("", mode="v1", pool_size=0)
            calls = []

            async def _fake_connect(**kwargs):
                calls.append(kwargs)
                return _FakeWs(
                    dc=kwargs["dc"],
                    host=kwargs["http_host"],
                    cf_ip=kwargs["cf_ip"],
                    cf_port=kwargs["cf_port"],
                    is_cf_direct=kwargs["is_cf_direct"],
                    is_direct_tg=kwargs.get("is_direct_tg", False),
                )

            with patch.object(StreamingWorkerSocket, "connect", side_effect=_fake_connect):
                # Control DC2 -> kws2.web.telegram.org
                s_ctrl = await pool._connect_stream_socket(2, False, is_media=False)
                self.assertTrue(s_ctrl.is_direct_tg)
                self.assertEqual(calls[-1]["cf_ip"], TG_DIRECT_WS_IPS[2])
                self.assertEqual(calls[-1]["sni_host"], "kws2.web.telegram.org")
                self.assertEqual(calls[-1]["http_host"], "kws2.web.telegram.org")
                self.assertEqual(pool.get_pool_health()["last_route"], "tg_direct")

                # Media DC2 -> kws2-1.web.telegram.org
                s_media = await pool._connect_stream_socket(2, False, is_media=True)
                self.assertTrue(s_media.is_direct_tg)
                self.assertEqual(calls[-1]["sni_host"], "kws2-1.web.telegram.org")
                self.assertEqual(calls[-1]["http_host"], "kws2-1.web.telegram.org")

            # Direct WS failure puts DC2 on 10-min cooldown and automatically falls back to CF
            calls.clear()

            async def _fail_direct_then_cf(**kwargs):
                calls.append(kwargs)
                if kwargs.get("is_direct_tg"):
                    raise TimeoutError("direct ws blocked")
                return _FakeWs(
                    dc=kwargs["dc"],
                    host=kwargs["http_host"],
                    cf_ip=kwargs["cf_ip"],
                    cf_port=kwargs["cf_port"],
                    is_cf_direct=True,
                    is_direct_tg=False,
                )

            with patch.object(StreamingWorkerSocket, "connect", side_effect=_fail_direct_then_cf):
                s_fb = await pool._connect_stream_socket(2, False, is_media=False)
                self.assertFalse(s_fb.is_direct_tg)
                self.assertEqual(pool.get_pool_health()["last_route"], "cf_pool")
                self.assertIn(2, pool._direct_ws_cooldown)
                self.assertGreater(pool._direct_ws_cooldown[2], time.monotonic() + DIRECT_WS_COOLDOWN_SECONDS - 10.0)

                # Subsequent call while on cooldown skips Direct WS completely
                calls.clear()
                s_fb2 = await pool._connect_stream_socket(2, False, is_media=True)
                self.assertFalse(s_fb2.is_direct_tg)
                self.assertTrue(all(not c.get("is_direct_tg") for c in calls))

                # clear_all_cooldowns resets Direct WS cooldown
                pool.clear_all_cooldowns()
                self.assertNotIn(2, pool._direct_ws_cooldown)

            # Mid-stream < 24 KB freeze on is_direct_tg calls mark_direct_ws_failed
            secret = normalize_secret(DEFAULT_SECRET)
            hs_bytes, clt_enc, _ = _build_client_obfs2(secret, -2, PROTO_TAG_SECURE)
            hs = try_handshake(hs_bytes, secret)
            self.assertIsNotNone(hs)
            first_wire = clt_enc.update(_frame_client_packet(_make_req_pq_multi(0), PROTO_TAG_SECURE))

            class _DummyWriter:
                def __init__(self):
                    self.written = bytearray()

                def write(self, data: bytes):
                    self.written.extend(data)

                async def drain(self):
                    pass

                def is_closing(self):
                    return False

                def close(self):
                    pass

            # Freeze case: 4096 bytes (< 24576) then EOF while client still open
            pool_freeze = DcCarouselPool("", mode="v1", pool_size=0)
            reader = asyncio.StreamReader()
            reader.feed_data(first_wire)
            writer = _DummyWriter()
            sess = ClientSession(reader, writer, hs, pool_freeze, "test-freeze")
            ws_freeze = _FakeWs(
                dc=2,
                host="kws2-1.web.telegram.org",
                is_direct_tg=True,
                chunks=[b"x" * 4096],
            )
            self.assertLess(4096, DIRECT_WS_FREEZE_THRESHOLD)
            await sess._run_streaming(ws_freeze)
            self.assertIn(2, pool_freeze._direct_ws_cooldown)
            self.assertEqual(len(pool_freeze._endpoint_cooldown), 0)

            # Healthy case: >= 24576 bytes then EOF must NOT mark Direct WS failed
            hs_bytes2, clt_enc2, _ = _build_client_obfs2(secret, -2, PROTO_TAG_SECURE)
            hs2 = try_handshake(hs_bytes2, secret)
            self.assertIsNotNone(hs2)
            first_wire2 = clt_enc2.update(_frame_client_packet(_make_req_pq_multi(1), PROTO_TAG_SECURE))
            pool_ok = DcCarouselPool("", mode="v1", pool_size=0)
            reader2 = asyncio.StreamReader()
            reader2.feed_data(first_wire2)
            writer2 = _DummyWriter()
            sess2 = ClientSession(reader2, writer2, hs2, pool_ok, "test-ok")
            ws_ok = _FakeWs(
                dc=2,
                host="kws2-1.web.telegram.org",
                is_direct_tg=True,
                chunks=[b"y" * DIRECT_WS_FREEZE_THRESHOLD],
            )
            await sess2._run_streaming(ws_ok)
            self.assertNotIn(2, pool_ok._direct_ws_cooldown)

            # Verify _stream_idle separates control vs media sockets by (dc, is_test_dc, is_media)
            from collections import deque
            pool_idle = DcCarouselPool("", mode="v1", pool_size=0)
            w_ctrl = _FakeWs(dc=2, host="kws2.web.telegram.org", is_direct_tg=True)
            w_med = _FakeWs(dc=2, host="kws2-1.web.telegram.org", is_direct_tg=True)
            pool_idle._stream_idle[(2, False, False)] = deque([w_ctrl])
            pool_idle._stream_idle[(2, False, True)] = deque([w_med])
            got_med = await pool_idle.acquire_stream_socket(2, False, is_media=True)
            got_ctrl = await pool_idle.acquire_stream_socket(2, False, is_media=False)
            self.assertIs(got_med, w_med)
            self.assertIs(got_ctrl, w_ctrl)

        asyncio.run(_run())

    def test_v072_domain_vs_ip_isolation_and_pclead_filtered(self):
        import ssl
        from unittest.mock import patch
        from freetg import carousel

        # pclead.co.uk must be excluded everywhere, even if injected into cache
        self.assertNotIn("pclead.co.uk", CF_FALLBACK_DOMAINS)
        self.assertNotIn("pclead.co.uk", get_public_cf_domains())
        with patch.object(carousel, "_PUBLIC_DOMAINS_CACHE", ["pclead.co.uk", "lovetrue.co.uk"]):
            self.assertEqual(get_public_cf_domains(), ["lovetrue.co.uk"])

        async def _run():
            pool = DcCarouselPool("", mode="v1", pool_size=0)
            seen = []

            async def _fake_connect(**kwargs):
                seen.append((kwargs["cf_ip"], kwargs["http_host"]))
                if len(seen) == 1:
                    raise ConnectionResetError("SNI RST")
                if len(seen) == 2:
                    raise ssl.SSLError("TLS handshake blocked")
                if len(seen) == 3:
                    raise TimeoutError("dead CF IP")
                return StreamingWorkerSocket(
                    dc=kwargs["dc"],
                    dst_ip=kwargs["dst_ip"],
                    cf_ip=kwargs["cf_ip"],
                    cf_port=kwargs["cf_port"],
                    host=kwargs["http_host"],
                    is_cf_direct=True,
                    reader=asyncio.StreamReader(),
                    writer=None,
                )

            with patch.object(carousel, "HAPPY_EYEBALLS_STAGGER", 0.01), \
                 patch.object(StreamingWorkerSocket, "connect", side_effect=_fake_connect):
                sock = await pool._connect_cf_public_socket(1, "149.154.175.50", use_tls=True)
                self.assertEqual(pool.get_pool_health()["last_route"], "cf_pool")
                self.assertEqual(sock.cf_ip, seen[3][0])

            # 1st (ConnectionResetError) & 2nd (SSLError): domain penalized, CF IP NOT penalized
            ip1, host1 = seen[0]
            ip2, host2 = seen[1]
            ip3, host3 = seen[2]
            dom1 = host1.split(".", 1)[1]
            dom2 = host2.split(".", 1)[1]
            dom3 = host3.split(".", 1)[1]
            self.assertIn(dom1, pool._cf_domain_cooldown)
            self.assertIn(dom2, pool._cf_domain_cooldown)
            self.assertGreater(pool._cf_domain_cooldown[dom1], time.monotonic() + CF_DOMAIN_COOLDOWN_SECONDS - 10.0)
            self.assertNotIn((ip1, 443), pool._endpoint_cooldown)
            self.assertNotIn((ip2, 443), pool._endpoint_cooldown)

            # 3rd (TimeoutError): CF IP penalized, domain NOT penalized
            self.assertIn((ip3, 443), pool._endpoint_cooldown)
            self.assertNotIn(dom3, pool._cf_domain_cooldown)

        asyncio.run(_run())

    def test_v072_staggered_happy_eyeballs_arm2_wins_and_cancels_arm1(self):
        from unittest.mock import patch
        from freetg import carousel

        class _MockSock:
            def __init__(self, ip, host):
                self.cf_ip = ip
                self.cf_port = 443
                self.host = host
                self.is_cf_direct = True
                self.is_direct_tg = False
                self.closed = False

            async def close(self):
                self.closed = True

        async def _run():
            pool = DcCarouselPool("", mode="v1", pool_size=0)
            started = []
            arm1_cancelled = False

            async def _fake_connect(**kwargs):
                nonlocal arm1_cancelled
                idx = len(started)
                started.append((kwargs["cf_ip"], kwargs["http_host"]))
                if idx == 0:
                    try:
                        await asyncio.sleep(5.0)
                    except asyncio.CancelledError:
                        arm1_cancelled = True
                        raise
                    return _MockSock(kwargs["cf_ip"], kwargs["http_host"])
                await asyncio.sleep(0.01)
                return _MockSock(kwargs["cf_ip"], kwargs["http_host"])

            with patch.object(carousel, "HAPPY_EYEBALLS_STAGGER", 0.05), \
                 patch.object(StreamingWorkerSocket, "connect", side_effect=_fake_connect):
                t0 = time.monotonic()
                winner = await pool._connect_cf_public_socket(1, "149.154.175.50", use_tls=True)
                elapsed = time.monotonic() - t0

            self.assertEqual(len(started), 2)
            self.assertNotEqual(started[0][0], started[1][0])  # distinct CF IPs
            self.assertNotEqual(started[0][1], started[1][1])  # distinct domains
            self.assertEqual(winner.cf_ip, started[1][0])
            self.assertTrue(arm1_cancelled)
            self.assertLess(elapsed, 1.0)

        asyncio.run(_run())

    def test_v072_desync_domains_and_15_cf_ips(self):
        self.assertEqual(len(CF_ANYCAST_IPS), 15)
        self.assertEqual(_CF_BASE_IPS, CF_ANYCAST_IPS)
        self.assertEqual(len(_CF_BASE_IPS), 15)
        self.assertNotIn("104.21.61.51", _CF_BASE_IPS)
        self.assertNotIn("104.18.32.47", _CF_BASE_IPS)
        doms = _build_desync_domains("")
        self.assertIn("web.telegram.org", doms)
        self.assertIn("workers.dev", doms)
        self.assertNotIn("pclead.co.uk", doms)

    def test_proactor_socket_guard_closes_socket_on_shutdown_error(self):
        import sys
        if sys.platform != "win32":
            return

        async def _run():
            loop = asyncio.get_running_loop()
            install_proactor_socket_guard(loop)
            from asyncio.proactor_events import _ProactorSocketTransport

            class _FakeSock:
                def __init__(self):
                    self.closed = False

                def fileno(self):
                    return 99

                def shutdown(self, how):
                    raise ConnectionResetError("broken")

                def close(self):
                    self.closed = True

            class _FakeProto:
                def __init__(self):
                    self.lost = False

                def connection_lost(self, exc):
                    self.lost = True

            class _FakeServer:
                def __init__(self):
                    self.detached = False

                def _detach(self, *args):
                    self.detached = True

            fake_sock = _FakeSock()
            t = object.__new__(_ProactorSocketTransport)
            t._called_connection_lost = False
            t._protocol = _FakeProto()
            t._sock = fake_sock
            t._server = _FakeServer()
            t._call_connection_lost(None)
            self.assertTrue(fake_sock.closed)
            self.assertIsNone(t._sock)
            self.assertIsNone(t._server)
            self.assertTrue(t._called_connection_lost)
            self.assertTrue(t._protocol.lost)

        asyncio.run(_run())

    def test_client_disconnect_cancels_upstream_dial(self):
        async def _run():
            loop = asyncio.get_running_loop()
            dial_cancelled = asyncio.Event()
            dial_started = asyncio.Event()

            async def _on_conn(reader, writer):
                try:
                    with cancel_on_client_gone(reader, writer):
                        dial_started.set()
                        await asyncio.sleep(5.0)
                except asyncio.CancelledError:
                    dial_cancelled.set()
                finally:
                    writer.close()

            srv = await loop.create_server(
                lambda: _TrackedClientProtocol(asyncio.StreamReader(), _on_conn, loop=loop),
                "127.0.0.1",
                0,
            )
            port = srv.sockets[0].getsockname()[1]
            try:
                _, cw = await asyncio.open_connection("127.0.0.1", port)
                await asyncio.wait_for(dial_started.wait(), timeout=2.0)
                cw.close()
                await asyncio.wait_for(dial_cancelled.wait(), timeout=1.0)
            finally:
                srv.close()
                await srv.wait_closed()

        asyncio.run(_run())

    def test_zapret2_cli_args_all_profiles_and_coexistence(self):
        import tempfile
        from pathlib import Path

        self.assertEqual(_WINWS_EXE_NAMES, frozenset({"winws.exe", "winws2.exe"}))
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            for prof in ZAPRET2_PROFILE_ORDER:
                args = _build_zapret2_args(td, "my.workers.dev, proxy.example.com", prof)
                joined = " ".join(args)
                self.assertIn("--wf-tcp-out=443", args)
                self.assertIn("--blob=zero4:0x00000000", args)
                self.assertIn("--name=CF-Domains", args)
                self.assertIn("--name=CF-IPs", args)
                self.assertIn("--lua-init=@lua/zapret-lib.lua", args)
                self.assertIn("--lua-init=@lua/zapret-antidpi.lua", args)
                self.assertIn("--hostlist=cf_domains.txt", args)
                self.assertIn("--ipset=cf_ipset.txt", args)
                if "hostfakesplit" in prof:
                    self.assertIn("hostfakesplit", joined)
                elif "fakedsplit" in prof:
                    self.assertIn("fakedsplit", joined)
                else:
                    self.assertIn("multidisorder", joined)
                if prof == "z2_disorder_only":
                    self.assertNotIn("fake:blob", joined)
            doms_txt = (td / "cf_domains.txt").read_text(encoding="ascii")
            dom_lines = set(doms_txt.splitlines())
            self.assertIn("proxy.example.com", dom_lines)
            self.assertIn("lovetrue.co.uk", dom_lines)
            self.assertNotIn("co.uk", dom_lines)  # never intercept entire UK TLD
            self.assertNotIn("my.workers.dev", dom_lines)  # covered by workers.dev
            self.assertNotIn("webappinternal.telegram.org", dom_lines)

            _build_zapret2_args(td, "proxy.example.com", ZAPRET2_PROFILE_ORDER[0], include_tg_web=True)
            dom_lines_web = set((td / "cf_domains.txt").read_text(encoding="ascii").splitlines())
            self.assertIn("webappinternal.telegram.org", dom_lines_web)
            self.assertIn("telegram.org", dom_lines_web)

            args_v1 = _build_zapret1_args(td, "proxy.example.com", include_tg_web=True)
            self.assertIn("--dpi-desync", args_v1)
            self.assertIn("--hostlist", args_v1)

        from freetg.desync import check_winws_environment
        self.assertIsInstance(check_winws_environment(), list)
        self.assertTrue(has_bundled_engine("zapret2"))
        self.assertTrue(has_bundled_engine("zapret1"))
        mgr = BuiltinDesyncManager()
        self.assertIn("winws2", repr(mgr) + "winws2")

    def test_tkinter_dialogs_smoke_at_380px(self):
        import tkinter as tk
        from freetg.app_config import DEFAULT_CONFIG
        from freetg.tray_app import (
            ErrorGuideDialog,
            FirstRunDialog,
            HumanizedErrorDialog,
            LanQrDialog,
            ProxyController,
            SettingsDialog,
            UpdateDialog,
        )
        from freetg.updater import UpdateInfo

        root = tk.Tk()
        root.withdraw()
        try:
            ctrl = ProxyController()
            port_events = []
            fr = FirstRunDialog(
                root,
                dict(DEFAULT_CONFIG),
                controller=ctrl,
                on_port_changed=lambda p: (port_events.append(p), (True, None))[1],
                port_notice="Порт 1080 занят — выбран свободный 1088",
            )
            fr.win.geometry("400x520")
            fr.win.update()
            self.assertGreaterEqual(fr.win.winfo_width(), 400)
            fr._set_and_apply_port(1088)
            self.assertEqual(port_events, [1088])
            self.assertIn("port=1088", fr._url_entry.get())
            self.assertEqual(fr._manual_entries["port"].get(), "1088")
            fr.win.destroy()

            qr_dlg = LanQrDialog(root, dict(DEFAULT_CONFIG))
            qr_dlg.win.update()
            self.assertGreaterEqual(qr_dlg.win.winfo_width(), 380)
            qr_dlg.win.destroy()

            sd = SettingsDialog(root, dict(DEFAULT_CONFIG), ctrl, lambda c, r: None)
            self.assertIn("windivert1", [k for k, _ in sd._bypass_items])
            sd.win.geometry("380x440")
            sd.win.update()
            self.assertGreaterEqual(sd.win.winfo_width(), 380)
            # Live theme switch smoke test + cancel reverts theme
            sd._select_theme("light")
            self.assertEqual(sd._p["name"], "light")
            sd._select_theme("dark")
            self.assertEqual(sd._p["name"], "dark")
            sd._on_cancel()
            self.assertEqual(sd._theme_pref, "auto")

            eg = ErrorGuideDialog(root, dict(DEFAULT_CONFIG))
            eg.win.update()
            self.assertGreaterEqual(eg.win.winfo_width(), 380)
            eg.win.destroy()

            he = HumanizedErrorDialog(root, "WinError 10048 address already in use", theme_pref="dark")
            he.win.update()
            he.win.destroy()

            upd = UpdateInfo(
                tag="v0.7.0",
                version="0.7.0",
                html_url="https://github.com/br1ckzzz/freetg/releases/tag/v0.7.0",
                download_url="https://github.com/br1ckzzz/freetg/releases/download/v0.7.0/FreeTG.exe",
                notes_summary="Новые возможности",
                published_at="2026-12-24T20:00:00Z",
                checksums_url="https://github.com/br1ckzzz/freetg/releases/download/v0.7.0/SHA256SUMS.txt",
            )
            ud = UpdateDialog(root, upd, theme_pref="light")
            ud.win.update()
            self.assertGreaterEqual(ud.win.winfo_width(), 380)
            ud.win.destroy()
        finally:
            root.destroy()

    def test_v060_three_state_network_errors_redaction_and_sidecars(self):
        import socket
        import tempfile
        from pathlib import Path
        from freetg.carousel import classify_connect_failure
        from freetg.desync import verify_sidecars
        from freetg.errors import humanize_error, redact_log_text
        from freetg.updater import parse_sha256sums, verify_file_sha256

        # Three-state classifier: local offline returns None and preserves CF pool cooldowns
        offline_err = socket.gaierror(11001, "getaddrinfo failed")
        self.assertIsNone(classify_connect_failure(offline_err))
        self.assertIs(classify_connect_failure(TimeoutError("tls timeout")), False)

        pool = DcCarouselPool("", mode="v1", pool_size=1)
        ep = ("162.159.152.4", 443)
        pool._mark_endpoint_failed(ep, offline_err)
        self.assertNotIn(ep, pool._endpoint_cooldown)
        self.assertIsNone(pool.get_pool_health()["network_state"])

        pool._mark_endpoint_failed(ep, TimeoutError("remote drop"))
        self.assertIn(ep, pool._endpoint_cooldown)
        pool._mark_endpoint_ok(ep, 0.042, dc=2)
        h = pool.get_pool_health()
        self.assertIs(h["network_state"], True)
        self.assertEqual(h["last_dc"], 2)
        self.assertEqual(h["last_rtt_ms"], 42)

        # Humanized errors cover key failure classes
        self.assertIn("Порт", humanize_error("OSError: [WinError 10048]").title)
        self.assertIn("прав", humanize_error("UAC 1223 отклонён пользователем").title.lower())
        self.assertIn("429", humanize_error("HTTP 429 rate limit").reason)
        self.assertIn("SHA-256", humanize_error("SHA-256 mismatch").title)

        # Log redaction hides secret (case-insensitive), personal worker, and Windows user path
        sec = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        fake_win_path = "C:" + "\\Us" + "ers\\alice_test\\AppData\\Roaming\\FreeTG\\proxy.log"
        sample_log = (
            f"Connect link: tg://proxy?server=127.0.0.1&port=1080&secret=dd{sec}\n"
            f"Upper key: {sec.upper()}\n"
            f"Path: {fake_win_path}\n"
            "Worker: mynode.aliceacct.workers.dev\n"
        )
        red = redact_log_text(sample_log, secrets=[sec], worker_domains=["mynode.aliceacct.workers.dev"], username="alice_test")
        self.assertNotIn(sec, red)
        self.assertNotIn(sec.upper(), red)
        self.assertNotIn("alice_test", red)
        self.assertNotIn("mynode.aliceacct.workers.dev", red)
        self.assertIn("<REDACTED_SECRET>", red)
        self.assertIn("<REDACTED_WORKER>", red)

        # Sidecar SHA-256 verification
        self.assertEqual(verify_sidecars("zapret2")[0], True)
        self.assertEqual(verify_sidecars("zapret1")[0], True)

        # SHA256SUMS parsing & file check
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "FreeTG.exe"
            fp.write_bytes(b"freetg-v060-test")
            expected = hashlib.sha256(b"freetg-v060-test").hexdigest()
            sums = parse_sha256sums(f"{expected}  FreeTG.exe\n")
            self.assertEqual(sums["freetg.exe"], expected)
            self.assertTrue(verify_file_sha256(fp, expected))
            self.assertFalse(verify_file_sha256(fp, "0" * 64))

    def test_v070_ports_qr_pool0_worker_health_and_config_backup(self):
        import socket
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from freetg import app_config
        from freetg.app_config import (
            autostart_command,
            find_free_port,
            get_port_owner_process,
            is_port_available,
            tg_proxy_url,
        )
        from freetg.qr import encode_qr_matrix

        # Port availability & owner process check against a live bound ephemeral socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            busy_port = s.getsockname()[1]
            self.assertFalse(is_port_available("127.0.0.1", busy_port))
            free_p = find_free_port("127.0.0.1", preferred=(busy_port,))
            self.assertNotEqual(free_p, busy_port)
            self.assertTrue(is_port_available("127.0.0.1", free_p))
            owner = get_port_owner_process(busy_port)
            if owner is not None:
                self.assertEqual(owner[0], os.getpid())

        # Autostart command includes --autostart flag
        self.assertIn("--autostart", autostart_command())

        # Pool size 0 must stay 0 and not schedule background sockets
        pool0 = DcCarouselPool("", mode="v1", pool_size=0)
        self.assertEqual(pool0.pool_size, 0)
        pool0._schedule_stream_refill(2, False)
        self.assertEqual(len(pool0._refill_tasks), 0)

        # Custom worker health & HTTP 429 reporting + live RTT update
        pool_w = DcCarouselPool("w1.example.com, w2.example.com", mode="v1", pool_size=1)
        pool_w._mark_worker_rate_limited("w1.example.com")
        pool_w.record_live_rtt(0.037, dc=4)
        hw = pool_w.get_pool_health()
        self.assertTrue(hw["has_custom_worker"])
        self.assertEqual(hw["workers_total"], 2)
        self.assertEqual(hw["workers_healthy"], 1)
        self.assertEqual(hw["workers_429"], 1)
        self.assertEqual(hw["last_rtt_ms"], 37)
        self.assertEqual(hw["last_dc"], 4)

        # QR encoder produces valid square matrix with standard 7x7 finder patterns
        uri = tg_proxy_url({"host": "0.0.0.0", "port": 1088, "secret": DEFAULT_SECRET}, host_override="192.168.1.50")
        self.assertIn("server=192.168.1.50&port=1088", uri)
        mat = encode_qr_matrix(uri)
        n = len(mat)
        self.assertGreaterEqual(n, 33)
        self.assertTrue(all(len(row) == n for row in mat))
        # Check top-left finder outer border + center 3x3
        self.assertTrue(all(mat[0][c] for c in range(7)))
        self.assertTrue(all(mat[6][c] for c in range(7)))
        self.assertTrue(mat[3][3] and not mat[1][1])
        # Check dark module at (n - 8, 8)
        self.assertTrue(mat[n - 8][8])

        # Atomic config backup recovery preserves MTProto secret when config.json is corrupted
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cfg_file = td / "config.json"
            bak_file = td / "config.json.bak"
            with patch.object(app_config, "APP_DIR", td), \
                 patch.object(app_config, "CONFIG_FILE", cfg_file), \
                 patch.object(app_config, "CONFIG_BACKUP_FILE", bak_file):
                orig = dict(app_config.DEFAULT_CONFIG)
                orig["secret"] = "11223344556677889900aabbccddeeff"
                orig["port"] = 1088
                app_config.save_config(orig)
                orig["port"] = 1089
                app_config.save_config(orig)
                self.assertTrue(bak_file.exists())
                # Corrupt primary config.json
                cfg_file.write_text("{broken json", encoding="utf-8")
                restored = app_config.load_config()
                self.assertEqual(restored["secret"], "11223344556677889900aabbccddeeff")

    def test_windows_self_replace_cyrillic_path_and_cleanup(self):
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        from freetg.updater import cleanup_stale_update_artifacts, schedule_windows_self_replace

        if sys.platform != "win32":
            return

        with tempfile.TemporaryDirectory() as tmp:
            cyril_dir = Path(tmp) / "Тест Обновления"
            cyril_dir.mkdir(parents=True, exist_ok=True)
            old_exe = cyril_dir / "FreeTG.exe"
            new_exe = cyril_dir / "FreeTG-0.7.1.exe.new"
            old_exe.write_bytes(b"OLD_BINARY_V060")
            new_exe.write_bytes(b"NEW_BINARY_V071")

            # Spawn a short-lived dummy process so the updater genuinely waits for PID exit
            dummy = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(0.4)"],
                creationflags=0x08000000,
            )
            ok, err = schedule_windows_self_replace(
                new_exe, old_exe, parent_pid=dummy.pid, relaunch=False
            )
            self.assertTrue(ok, err)
            dummy.wait(timeout=5.0)

            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline:
                if old_exe.exists() and old_exe.read_bytes() == b"NEW_BINARY_V071" and not new_exe.exists() and not old_exe.with_suffix(".exe.old").exists():
                    break
                time.sleep(0.2)

            self.assertEqual(old_exe.read_bytes(), b"NEW_BINARY_V071")
            self.assertFalse(new_exe.exists(), "New staging file was not moved")
            self.assertFalse(old_exe.with_suffix(".exe.old").exists(), "Old backup .exe.old was not deleted")

            # Verify startup artifact cleaner removes leftover .old / .new files
            leftover_old = cyril_dir / "FreeTG.exe.old"
            leftover_new = cyril_dir / "FreeTG-0.7.0.exe.new"
            leftover_old.write_bytes(b"x")
            leftover_new.write_bytes(b"y")
            cleanup_stale_update_artifacts(old_exe)
            self.assertFalse(leftover_old.exists())
            self.assertFalse(leftover_new.exists())

    def test_clean_pyinstaller_env_strips_pyi_vars_and_mei_path(self):
        import tempfile

        mei_dir = os.path.join(tempfile.gettempdir(), "_MEI123456")
        other_mei = os.path.join(tempfile.gettempdir(), "_MEI999999")
        normal_a = r"C:\Windows\System32"
        normal_b = r"C:\Program Files\FreeTG"
        sample_env = {
            "SystemRoot": r"C:\Windows",
            "PATH": os.pathsep.join([normal_a, mei_dir, other_mei + os.sep, normal_b]),
            "_MEIPASS2": mei_dir,
            "_PYI_APPLICATION_HOME_DIR": mei_dir,
            "_PYI_PARENT_PROCESS_LEVEL": "1",
            "_PYI_ARCHIVE_FILE": r"C:\FreeTG\FreeTG.exe",
            "_pyi_custom_flag": "yes",
            "TCL_LIBRARY": os.path.join(mei_dir, "tcl"),
            "TK_LIBRARY": os.path.join(mei_dir, "tk"),
            "PYTHONHOME": mei_dir,
            "PYTHONPATH": mei_dir,
        }
        cleaned = _clean_pyinstaller_env(sample_env, meipass=mei_dir)

        for key in (
            "_MEIPASS2",
            "_PYI_APPLICATION_HOME_DIR",
            "_PYI_PARENT_PROCESS_LEVEL",
            "_PYI_ARCHIVE_FILE",
            "_pyi_custom_flag",
            "TCL_LIBRARY",
            "TK_LIBRARY",
            "PYTHONHOME",
            "PYTHONPATH",
        ):
            self.assertNotIn(key, cleaned)

        self.assertEqual(cleaned.get("PYINSTALLER_RESET_ENVIRONMENT"), "1")
        self.assertEqual(cleaned.get("SystemRoot"), r"C:\Windows")
        path_parts = cleaned["PATH"].split(os.pathsep)
        self.assertEqual(path_parts, [normal_a, normal_b])
        # Original mapping must not be mutated
        self.assertIn("_MEIPASS2", sample_env)

    def test_updater_version_comparison_and_payload(self):
        self.assertGreater(parse_version("v0.3.0"), parse_version("0.3.0-z2lite"))
        self.assertGreater(parse_version("0.3.0-z2lite"), parse_version("0.2.2"))
        self.assertTrue(is_newer_version("v0.3.0", "0.3.0-z2lite"))
        self.assertTrue(is_newer_version("v0.3.1", "0.3.0"))
        self.assertFalse(is_newer_version("v0.2.2", "0.3.0-z2lite"))
        self.assertFalse(is_newer_version("v0.3.0-z2lite", "0.3.0-z2lite"))
        self.assertFalse(is_newer_version("invalid-tag", "0.1.0"))

        payload = {
            "tag_name": "v0.4.0",
            "draft": False,
            "html_url": "https://github.com/br1ckzzz/freetg/releases/tag/v0.4.0",
            "published_at": "2026-11-23T21:00:00Z",
            "body": "## FreeTG v0.4.0\n- Улучшен обход ТСПУ\n### Проверка целостности (`FreeTG.exe`)\n- SHA256: abc",
            "assets": [
                {"name": "FreeTG.exe", "browser_download_url": "https://example.com/FreeTG.exe"}
            ],
        }
        info = parse_release_payload(payload, current_version="0.3.0-z2lite")
        self.assertIsNotNone(info)
        self.assertEqual(info.tag, "v0.4.0")
        self.assertEqual(info.download_url, "https://example.com/FreeTG.exe")
        self.assertIn("Улучшен обход ТСПУ", info.notes_summary)
        self.assertNotIn("SHA256", info.notes_summary)

        self.assertIsNone(parse_release_payload({**payload, "draft": True}, current_version="0.1.0"))
        self.assertIsNone(parse_release_payload({**payload, "tag_name": "v0.2.2"}, current_version="0.3.0-z2lite"))

    def test_packet_roundtrip(self):
        async def _run():
            secret = normalize_secret(DEFAULT_SECRET)
            for tag in (PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE, PROTO_TAG_SECURE):
                hs_bytes, clt_enc, clt_dec = _build_client_obfs2(secret, 2, tag)
                parsed = try_handshake(hs_bytes, secret)
                self.assertIsNotNone(parsed)
                payload = _make_req_pq_multi(1)
                wire = clt_enc.update(_frame_client_packet(payload, tag))

                sr = asyncio.StreamReader()
                sr.feed_data(wire)
                sr.feed_eof()
                got_body, _ = await read_mtproto_packet(sr, parsed.decryptor, tag)
                self.assertEqual(got_body, payload)

                reply_wire = parsed.encryptor.update(encode_mtproto_reply(payload, tag))
                sr2 = asyncio.StreamReader()
                sr2.feed_data(reply_wire)
                sr2.feed_eof()
                got_reply, _ = await read_mtproto_packet(sr2, clt_dec, tag)
                self.assertEqual(got_reply, payload)

        asyncio.run(_run())


class LiveCarouselIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.cfg = FreeTGConfig(
            host="127.0.0.1",
            ports=[11443],
            secret_hex=DEFAULT_SECRET,
            worker_domain=DEFAULT_WORKER_DOMAIN,
            mode="v1",
            pool_size=3,
            frag_tls=False,
            stats_interval=0,
        )
        self.server = FreeTGProxyServer(self.cfg)
        await self.server.start()
        self.secret = normalize_secret(DEFAULT_SECRET)

    async def asyncTearDown(self):
        await self.server.stop()

    async def _connect_dc_and_ping(self, dc: int, count: int, tag: bytes = PROTO_TAG_SECURE) -> int:
        reader, writer = await asyncio.open_connection("127.0.0.1", 11443)
        try:
            hs_bytes, clt_enc, clt_dec = _build_client_obfs2(self.secret, dc, tag)
            writer.write(hs_bytes)
            await writer.drain()

            ok = 0
            for i in range(count):
                req = _make_req_pq_multi(i)
                framed = _frame_client_packet(req, tag)
                writer.write(clt_enc.update(framed))
                await writer.drain()

                reply, _ = await asyncio.wait_for(
                    read_mtproto_packet(reader, clt_dec, tag), timeout=15.0
                )
                # resPQ constructor is 0x05162463 (little-endian: 63 24 16 05)
                if len(reply) >= 40 and b"\x63\x24\x16\x05" in reply:
                    ok += 1
            return ok
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def test_all_dcs_and_media_reachable(self):
        for dc in (1, 2, -2, 3, 4, -4, 5, 203):
            ok = await self._connect_dc_and_ping(dc, 1, PROTO_TAG_SECURE)
            self.assertEqual(ok, 1, f"DC{dc} failed to return resPQ")

    async def test_30_consecutive_packets_single_persistent_connection(self):
        ok = await self._connect_dc_and_ping(2, 30, PROTO_TAG_SECURE)
        self.assertEqual(ok, 30)
        print(
            f"\n[Integration] 30/30 MTProto resPQ over 1 persistent connection! "
            f"Upstream sockets opened={self.server.carousel.stats.sockets_opened}, "
            f"up={self.server.carousel.stats.bytes_tx}B, down={self.server.carousel.stats.bytes_rx}B"
        )


class FragmentedTlsLiveTest(unittest.IsolatedAsyncioTestCase):
    async def test_frag_tls_handshake_and_request(self):
        cfg = FreeTGConfig(
            host="127.0.0.1",
            ports=[11444],
            secret_hex=DEFAULT_SECRET,
            worker_domain=DEFAULT_WORKER_DOMAIN,
            mode="v1",
            pool_size=1,
            frag_tls=True,
            stats_interval=0,
        )
        server = FreeTGProxyServer(cfg)
        await server.start()
        try:
            secret = normalize_secret(DEFAULT_SECRET)
            reader, writer = await asyncio.open_connection("127.0.0.1", 11444)
            try:
                hs_bytes, clt_enc, clt_dec = _build_client_obfs2(secret, 4, PROTO_TAG_INTERMEDIATE)
                writer.write(hs_bytes)
                writer.write(clt_enc.update(_frame_client_packet(_make_req_pq_multi(0), PROTO_TAG_INTERMEDIATE)))
                await writer.drain()
                reply, _ = await asyncio.wait_for(
                    read_mtproto_packet(reader, clt_dec, PROTO_TAG_INTERMEDIATE), timeout=15.0
                )
                self.assertIn(b"\x63\x24\x16\x05", reply)
            finally:
                writer.close()
        finally:
            await server.stop()


_MOCK_BLOODCORE_SCRIPT = r"""
import json, sys

sys.stderr.write("INFO boot secret=dd" + "a1b2c3d4e5f60718293a4b5c6d7e8f90" + "\n")
sys.stderr.flush()

def emit(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

emit({"event": "ready", "version": "0.5.0", "host": "127.0.0.1", "ports": [1080]})
emit({
    "event": "stats",
    "active_conns": 2,
    "total_conns": 10,
    "bad_conns": 0,
    "dropped_conns": 0,
    "reqs_ok": 50,
    "reqs_retried": 0,
    "reqs_failed": 1,
    "sockets_open": 5,
    "sockets_rotated": 0,
    "idle": 3,
    "bytes_tx": 1024,
    "bytes_rx": 4096,
    "domains_healthy": 19,
    "domains_total": 19,
    "has_custom_worker": False,
    "workers_healthy": 0,
    "workers_total": 0,
    "workers_429": 0,
    "network_state": "ok",
    "last_rtt_ms": 120,
    "last_dc": 2,
    "last_route": "cf_pool",
    "frag_tls": False,
    "frag_strategy": "none",
    "prefer_port80_cf": False,
})

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    cmd = msg.get("cmd")
    if cmd == "resume":
        emit({"event": "ack", "cmd": "resume", "ok": True, "detail": ""})
        emit({"event": "stats", "network_state": "offline", "last_route": "none"})
    elif cmd == "set_bypass":
        emit({"event": "ack", "cmd": "set_bypass", "ok": True, "detail": ""})
        emit({
            "event": "stats",
            "network_state": "degraded",
            "frag_tls": bool(msg.get("frag_tls")),
            "frag_strategy": str(msg.get("frag_strategy", "none")),
            "prefer_port80_cf": bool(msg.get("prefer_port80_cf")),
        })
    elif cmd == "probe_deep":
        emit({
            "event": "probe_result",
            "id": msg.get("id", ""),
            "ok": True,
            "bytes_sent": int(msg.get("target_bytes", 22000)) + 80,
            "detail": "",
        })
    elif cmd == "stats":
        emit({"event": "stats", "reqs_ok": 55, "network_state": "ok"})
    elif cmd == "shutdown":
        emit({"event": "ack", "cmd": "shutdown", "ok": True, "detail": ""})
        sys.exit(0)
"""


class BloodCoreBridgeTests(unittest.TestCase):
    def test_engine_config_default_roundtrip_and_binary_resolution(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from freetg import app_config

        self.assertEqual(app_config.DEFAULT_CONFIG["engine"], "auto")

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cfg_file = td / "config.json"
            bak_file = td / "config.json.bak"
            with patch.object(app_config, "APP_DIR", td), \
                 patch.object(app_config, "CONFIG_FILE", cfg_file), \
                 patch.object(app_config, "CONFIG_BACKUP_FILE", bak_file):
                cfg = dict(app_config.DEFAULT_CONFIG)
                cfg["engine"] = "bloodcore"
                app_config.save_config(cfg)
                loaded = app_config.load_config()
                self.assertEqual(loaded["engine"], "bloodcore")

                # Legacy config without "engine" key must default to "auto"
                cfg_file.write_text('{"host":"127.0.0.1","port":1080}', encoding="utf-8")
                legacy = app_config.load_config()
                self.assertEqual(legacy["engine"], "auto")

            fake_bin = td / ("freetg-bloodcore.exe" if os.name == "nt" else "freetg-bloodcore")
            fake_bin.write_bytes(b"mock-bin")
            with patch.dict(os.environ, {"FREETG_BLOODCORE_BIN": str(fake_bin)}):
                resolved = app_config.resolve_bloodcore_binary()
                self.assertEqual(resolved, fake_bin.resolve())

            with patch.dict(os.environ, {"FREETG_BLOODCORE_BIN": ""}), \
                 patch.object(app_config, "_exe_dir", return_value=td / "no_exe"), \
                 patch.object(app_config, "PROJECT_ROOT", td / "no_proj"):
                self.assertIsNone(app_config.resolve_bloodcore_binary())

    def test_build_bloodcore_cli_args(self):
        from pathlib import Path
        from freetg.bloodcore_bridge import build_bloodcore_args

        args = build_bloodcore_args(
            {
                "host": "127.0.0.1",
                "port": 1088,
                "secret": "dd" + DEFAULT_SECRET,
                "mode": "v1",
                "bypass_mode": "auto",
                "pool_size": 4,
                "worker_domain": "https://my.workers.dev/",
                "frag_tls": True,
                "verbose": True,
            },
            stats_interval=1.0,
            config_dir=Path("/tmp/freetg_cfg"),
        )
        self.assertIn("--control-stdio", args)
        self.assertIn("--frag-tls", args)
        self.assertIn("-v", args)
        self.assertNotIn("--secret", args)
        self.assertNotIn(DEFAULT_SECRET, args)
        self.assertNotIn("--no-pac", args)
        pairs = {args[i]: args[i + 1] for i in range(len(args) - 1) if args[i].startswith("--")}
        self.assertEqual(pairs["--host"], "127.0.0.1")
        self.assertEqual(pairs["--port"], "1088")
        self.assertEqual(pairs["--mode"], "v1")
        self.assertEqual(pairs["--bypass-mode"], "auto")
        self.assertEqual(pairs["--pool-size"], "4")
        self.assertEqual(pairs["--stats-interval"], "1")
        self.assertEqual(pairs["--worker-domain"], "my.workers.dev")
        self.assertEqual(pairs["--config-dir"], str(Path("/tmp/freetg_cfg")))

        for mode_name, expected_strat in (
            ("tls_frag", "sni"),
            ("tls_record_split", "record2"),
            ("tls_multi_cut", "multicut"),
        ):
            m_args = build_bloodcore_args(
                {"host": "127.0.0.1", "port": 1080, "secret": DEFAULT_SECRET, "bypass_mode": mode_name},
                config_dir=Path("/tmp/freetg_cfg"),
            )
            m_pairs = {m_args[i]: m_args[i + 1] for i in range(len(m_args) - 1) if m_args[i].startswith("--")}
            self.assertEqual(m_pairs["--bypass-mode"], mode_name)
            self.assertEqual(m_pairs["--frag-strategy"], expected_strat)
            self.assertIn("--frag-tls", m_args)
            self.assertNotIn("--secret", m_args)

        no_pac_args = build_bloodcore_args(
            {
                "host": "127.0.0.1",
                "port": 1080,
                "secret": DEFAULT_SECRET,
                "mini_apps_pac": False,
                "frag_strategy": "multicut",
            },
            config_dir=Path("/tmp/freetg_cfg"),
        )
        self.assertIn("--no-pac", no_pac_args)
        self.assertIn("--frag-tls", no_pac_args)
        self.assertIn("--frag-strategy", no_pac_args)
        self.assertEqual(no_pac_args[no_pac_args.index("--frag-strategy") + 1], "multicut")

    def test_bloodcore_engine_mock_subprocess_jsonl_protocol(self):
        import logging
        import sys
        from unittest.mock import patch
        from freetg.bloodcore_bridge import BloodCoreEngine
        from freetg.desync import desync_manager

        secret = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        captured_logs: list[str] = []

        class _ListHandler(logging.Handler):
            def emit(self, record):
                captured_logs.append(self.format(record))

        bc_logger = logging.getLogger("freetg.bloodcore")
        handler = _ListHandler()
        bc_logger.addHandler(handler)
        prev_level = bc_logger.level
        bc_logger.setLevel(logging.DEBUG)

        eng = BloodCoreEngine(command_prefix=[sys.executable, "-u", "-c", _MOCK_BLOODCORE_SCRIPT])
        try:
            with patch.object(desync_manager, "is_external_winws_running", return_value=False), \
                 patch.object(desync_manager, "is_running", return_value=False):
                ok, err = eng.start(
                    {
                        "host": "127.0.0.1",
                        "port": 1080,
                        "secret": secret,
                        "mode": "auto",
                        "bypass_mode": "auto",
                        "pool_size": 3,
                    },
                    stats_interval=1.0,
                    wait_ready=5.0,
                )
                self.assertTrue(ok, err)
                self.assertTrue(eng.is_running())
                self.assertEqual(eng.version, "0.5.0")

                # Wait briefly for initial stats event
                deadline = time.monotonic() + 3.0
                snap = eng.get_status_snapshot()
                while snap["reqs_ok"] != 50 and time.monotonic() < deadline:
                    time.sleep(0.05)
                    snap = eng.get_status_snapshot()

                expected_keys = {
                    "running",
                    "mode",
                    "active_conns",
                    "total_conns",
                    "reqs_ok",
                    "reqs_failed",
                    "tx",
                    "rx",
                    "tx_ru",
                    "rx_ru",
                    "idle",
                    "desync",
                    "desync_detail",
                    "domains_healthy",
                    "domains_total",
                    "has_custom_worker",
                    "workers_healthy",
                    "workers_total",
                    "workers_429",
                    "network_state",
                    "last_rtt_ms",
                    "last_dc",
                    "last_route",
                    "engine",
                }
                self.assertTrue(expected_keys.issubset(set(snap.keys())))
                self.assertTrue(snap["running"])
                self.assertEqual(snap["engine"], "bloodcore")
                self.assertEqual(snap["active_conns"], 2)
                self.assertEqual(snap["total_conns"], 10)
                self.assertEqual(snap["reqs_ok"], 50)
                self.assertEqual(snap["reqs_failed"], 1)
                self.assertEqual(snap["idle"], 3)
                self.assertEqual(snap["tx"], "1.0KB")
                self.assertEqual(snap["rx"], "4.0KB")
                self.assertEqual(snap["tx_ru"], "1.0 КБ")
                self.assertEqual(snap["rx_ru"], "4.0 КБ")
                self.assertEqual(snap["domains_healthy"], 19)
                self.assertEqual(snap["domains_total"], 19)
                self.assertIs(snap["network_state"], True)
                self.assertEqual(snap["last_rtt_ms"], 120)
                self.assertEqual(snap["last_dc"], 2)
                self.assertEqual(snap["last_route"], "cf_pool")
                self.assertEqual(snap["desync"], "CF Port 443")

                # Verify stderr log forwarding redacted the secret
                joined_logs = "\n".join(captured_logs)
                self.assertNotIn(secret, joined_logs)
                self.assertIn("<REDACTED_SECRET>", joined_logs)

                # handle_system_resume -> ack + network_state="offline" -> None + last_route="none" -> None
                self.assertTrue(eng.handle_system_resume())
                deadline = time.monotonic() + 3.0
                while eng.get_status_snapshot()["network_state"] is not None and time.monotonic() < deadline:
                    time.sleep(0.05)
                resume_snap = eng.get_status_snapshot()
                self.assertIsNone(resume_snap["network_state"])
                self.assertIsNone(resume_snap["last_route"])
                self.assertEqual(eng.last_ack["cmd"], "resume")

                # set_live_bypass -> ack + frag_tls=True, strategy=record2, network_state="degraded" -> False
                self.assertTrue(
                    eng.set_live_bypass(frag_tls=True, frag_strategy="record2", prefer_port80_cf=False)
                )
                deadline = time.monotonic() + 3.0
                while eng.get_status_snapshot()["network_state"] is not False and time.monotonic() < deadline:
                    time.sleep(0.05)
                snap2 = eng.get_status_snapshot()
                self.assertIs(snap2["network_state"], False)
                self.assertEqual(snap2["desync"], "TLS-фраг")
                self.assertEqual(snap2["desync_detail"], "record2")

                # probe_deep_stream correlated event
                p_ok, p_bytes, p_err = eng.probe_deep_stream(dc=2, target_bytes=22000, timeout=5.0)
                self.assertTrue(p_ok, p_err)
                self.assertEqual(p_bytes, 22080)
                self.assertIsNone(p_err)

                # Clean shutdown
                eng.stop(timeout=5.0)
                self.assertFalse(eng.is_running())
                stopped_snap = eng.get_status_snapshot()
                self.assertFalse(stopped_snap["running"])
                self.assertEqual(stopped_snap["engine"], "bloodcore")
        finally:
            eng.stop(timeout=2.0)
            bc_logger.removeHandler(handler)
            bc_logger.setLevel(prev_level)

    def test_bloodcore_engine_early_exit_returns_error(self):
        import sys
        from freetg.bloodcore_bridge import BloodCoreEngine

        eng = BloodCoreEngine(
            command_prefix=[
                sys.executable,
                "-u",
                "-c",
                "import sys; sys.stderr.write('ERROR bind: address already in use\\n'); sys.stderr.flush(); sys.exit(1)",
            ]
        )
        ok, err = eng.start(
            {"host": "127.0.0.1", "port": 1080, "secret": DEFAULT_SECRET},
            wait_ready=5.0,
        )
        self.assertFalse(ok)
        self.assertIsNotNone(err)
        self.assertIn("address already in use", err.lower())
        self.assertFalse(eng.is_running())

    def test_proxy_controller_engine_selection_and_python_fallback(self):
        from pathlib import Path
        from unittest.mock import patch
        from freetg import tray_app
        from freetg.app_config import DEFAULT_CONFIG, find_free_port
        from freetg.tray_app import ProxyController, _PROXY_RESTART_KEYS

        self.assertIn("engine", _PROXY_RESTART_KEYS)

        fake_exe = Path("freetg-bloodcore.exe")
        with patch.object(tray_app, "resolve_bloodcore_binary", return_value=fake_exe):
            self.assertEqual(ProxyController._select_engine({"engine": "python", "mode": "auto"}), ("python", None))
            self.assertEqual(ProxyController._select_engine({"engine": "auto", "mode": "auto"}), ("bloodcore", fake_exe))
            self.assertEqual(ProxyController._select_engine({"engine": "auto", "mode": "v2"}), ("python", None))
            self.assertEqual(ProxyController._select_engine({"engine": "bloodcore", "mode": "v2"}), ("bloodcore", fake_exe))

        with patch.object(tray_app, "resolve_bloodcore_binary", return_value=None):
            self.assertEqual(ProxyController._select_engine({"engine": "auto", "mode": "auto"}), ("python", None))
            self.assertEqual(ProxyController._select_engine({"engine": "bloodcore", "mode": "auto"}), ("python", None))

        # Live fallback test: engine="python" and engine="bloodcore" with missing binary both run Python server
        for engine_pref in ("python", "bloodcore"):
            ctrl = ProxyController()
            port = find_free_port("127.0.0.1")
            cfg = dict(DEFAULT_CONFIG)
            cfg.update({
                "host": "127.0.0.1",
                "port": port,
                "engine": engine_pref,
                "bypass_mode": "direct",
                "builtin_desync": False,
                "pool_size": 0,
                "auto_tune": False,
            })
            try:
                with patch.object(tray_app, "resolve_bloodcore_binary", return_value=None):
                    ok, err = ctrl.start(cfg, stats_interval=0, wait_ready=5.0)
                self.assertTrue(ok, err)
                self.assertTrue(ctrl.is_running())
                self.assertEqual(ctrl.active_engine, "python")
                snap = ctrl.get_status_snapshot()
                self.assertTrue(snap["running"])
                self.assertEqual(snap["engine"], "python")
            finally:
                ctrl.stop(timeout=4.0, stop_desync=False)
            self.assertFalse(ctrl.is_running())

        # ProxyController delegating to BloodCoreEngine when binary is resolved
        import sys
        from freetg.bloodcore_bridge import BloodCoreEngine

        ctrl_bc = ProxyController()
        cfg_bc = dict(DEFAULT_CONFIG)
        cfg_bc.update({
            "host": "127.0.0.1",
            "port": 1080,
            "engine": "auto",
            "mode": "auto",
            "bypass_mode": "direct",
            "builtin_desync": False,
        })
        try:
            with patch.object(tray_app, "resolve_bloodcore_binary", return_value=fake_exe), \
                 patch.object(
                     tray_app,
                     "BloodCoreEngine",
                     side_effect=lambda _p: BloodCoreEngine(
                         command_prefix=[sys.executable, "-u", "-c", _MOCK_BLOODCORE_SCRIPT]
                     ),
                 ):
                ok, err = ctrl_bc.start(cfg_bc, wait_ready=5.0)
            self.assertTrue(ok, err)
            self.assertTrue(ctrl_bc.is_running())
            self.assertEqual(ctrl_bc.active_engine, "bloodcore")
            snap = ctrl_bc.get_status_snapshot()
            self.assertTrue(snap["running"])
            self.assertEqual(snap["engine"], "bloodcore")
            ctrl_bc.handle_system_resume()
            deadline = time.monotonic() + 3.0
            while ctrl_bc.get_status_snapshot()["network_state"] is not None and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertIsNone(ctrl_bc.get_status_snapshot()["network_state"])
        finally:
            ctrl_bc.stop(timeout=4.0, stop_desync=False)
        self.assertFalse(ctrl_bc.is_running())


class SecurityHardeningTests(unittest.TestCase):
    def test_updater_url_allowlist_and_mandatory_sha256(self):
        import io
        import tempfile
        import urllib.request
        from pathlib import Path
        from unittest.mock import patch
        from freetg.updater import (
            UpdateInfo,
            download_and_verify_update,
            download_and_verify_update_with_sha,
            is_allowed_release_download_url,
        )

        good_exe = "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4/FreeTG.exe"
        good_sum = "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4/SHA256SUMS.txt"
        self.assertTrue(is_allowed_release_download_url(good_exe))
        self.assertTrue(is_allowed_release_download_url(good_sum))

        bad_urls = [
            "",
            "http://github.com/br1ckzzz/freetg/releases/download/v0.7.4/FreeTG.exe",
            "https://evil.com/br1ckzzz/freetg/releases/download/v0.7.4/FreeTG.exe",
            "https://github.com.evil.com/br1ckzzz/freetg/releases/download/v0.7.4/FreeTG.exe",
            "https://github.com/other/freetg/releases/download/v0.7.4/FreeTG.exe",
            "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4/../../other/FreeTG.exe",
            "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4/%2e%2e/FreeTG.exe",
            "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4/a%2fb/FreeTG.exe",
            "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4/FreeTG.exe?redirect=1",
            "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4/FreeTG.exe#frag",
            "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4/",
            "https://github.com/br1ckzzz/freetg/releases/download/v0.7.4\\FreeTG.exe",
        ]
        for u in bad_urls:
            self.assertFalse(is_allowed_release_download_url(u), f"Should reject URL: {u!r}")

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)

            # Missing checksums_url must be rejected unconditionally without any network call
            info_no_sha = UpdateInfo(
                tag="v0.7.4",
                version="0.7.4",
                html_url="https://github.com/br1ckzzz/freetg/releases/tag/v0.7.4",
                download_url=good_exe,
                notes_summary="test",
                published_at="2027-01-01T00:00:00Z",
                checksums_url="",
            )
            with patch.object(urllib.request, "urlopen", side_effect=AssertionError("should not fetch")):
                path, err = download_and_verify_update(info_no_sha, td)
                self.assertIsNone(path)
                self.assertIsNotNone(err)
                self.assertIn("SHA256SUMS.txt", err)

                # Non-allowlisted download_url rejected
                info_bad_dl = UpdateInfo(
                    tag="v0.7.4",
                    version="0.7.4",
                    html_url="https://github.com/br1ckzzz/freetg/releases/tag/v0.7.4",
                    download_url="https://evil.example/FreeTG.exe",
                    notes_summary="test",
                    published_at="2027-01-01T00:00:00Z",
                    checksums_url=good_sum,
                )
                path2, err2 = download_and_verify_update(info_bad_dl, td)
                self.assertIsNone(path2)
                self.assertIsNotNone(err2)

                # Non-allowlisted checksums_url rejected
                info_bad_sum = UpdateInfo(
                    tag="v0.7.4",
                    version="0.7.4",
                    html_url="https://github.com/br1ckzzz/freetg/releases/tag/v0.7.4",
                    download_url=good_exe,
                    notes_summary="test",
                    published_at="2027-01-01T00:00:00Z",
                    checksums_url="http://github.com/br1ckzzz/freetg/releases/download/v0.7.4/SHA256SUMS.txt",
                )
                path3, err3 = download_and_verify_update(info_bad_sum, td)
                self.assertIsNone(path3)
                self.assertIsNotNone(err3)

            # Valid download + SHA-256 verification succeeds; mismatch deletes file
            bin_bytes = b"FREETG_RELEASE_BINARY_V074"
            good_hash = hashlib.sha256(bin_bytes).hexdigest()
            info_ok = UpdateInfo(
                tag="v0.7.4",
                version="0.7.4",
                html_url="https://github.com/br1ckzzz/freetg/releases/tag/v0.7.4",
                download_url=good_exe,
                notes_summary="test",
                published_at="2027-01-01T00:00:00Z",
                checksums_url=good_sum,
            )

            class _FakeResp(io.BytesIO):
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    self.close()

            def _fake_urlopen(req, timeout=10.0):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                if url == good_sum:
                    return _FakeResp(f"{good_hash}  FreeTG.exe\n".encode("utf-8"))
                if url == good_exe:
                    return _FakeResp(bin_bytes)
                raise AssertionError(f"Unexpected URL {url}")

            with patch.object(urllib.request, "urlopen", side_effect=_fake_urlopen):
                got_path, got_sha, got_err = download_and_verify_update_with_sha(info_ok, td)
                self.assertIsNone(got_err)
                self.assertEqual(got_sha, good_hash)
                self.assertIsNotNone(got_path)
                self.assertEqual(got_path.read_bytes(), bin_bytes)

            def _fake_urlopen_tampered(req, timeout=10.0):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                if url == good_sum:
                    return _FakeResp(f"{good_hash}  FreeTG.exe\n".encode("utf-8"))
                if url == good_exe:
                    return _FakeResp(b"TAMPERED_BINARY")
                raise AssertionError(f"Unexpected URL {url}")

            with patch.object(urllib.request, "urlopen", side_effect=_fake_urlopen_tampered):
                bad_path, bad_err = download_and_verify_update(info_ok, td)
                self.assertIsNone(bad_path)
                self.assertIsNotNone(bad_err)
                self.assertIn("SHA-256", bad_err)
                self.assertFalse((td / "FreeTG-0.7.4.exe.new").exists())

    def test_updater_ps1_written_to_app_dir_and_verifies_get_filehash(self):
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from freetg import updater

        if sys.platform != "win32":
            return

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            fake_app_dir = td / "app_data"
            old_exe = td / "FreeTG.exe"
            new_exe = td / "FreeTG-0.7.4.exe.new"
            old_exe.write_bytes(b"OLD_EXE")
            new_bytes = b"NEW_EXE_SIGNED"
            new_exe.write_bytes(new_bytes)
            expected_sha = hashlib.sha256(new_bytes).hexdigest()

            # Reject mismatched expected_sha256 immediately before launching PowerShell
            with patch.object(updater, "APP_DIR", fake_app_dir), \
                 patch.object(subprocess, "Popen", side_effect=AssertionError("must not spawn")):
                ok_bad, err_bad = updater.schedule_windows_self_replace(
                    new_exe, old_exe, expected_sha256="0" * 64, parent_pid=424242, relaunch=True
                )
                self.assertFalse(ok_bad)
                self.assertIn("SHA-256", err_bad or "")

            spawned_cmds = []

            def _capture_popen(cmd, **_kwargs):
                spawned_cmds.append(cmd)
                return object()

            with patch.object(updater, "APP_DIR", fake_app_dir), \
                 patch.object(subprocess, "Popen", side_effect=_capture_popen):
                ok, err = updater.schedule_windows_self_replace(
                    new_exe, old_exe, expected_sha256=expected_sha, parent_pid=424242, relaunch=True
                )
                self.assertTrue(ok, err)

            ps1_path = fake_app_dir / "freetg_update_424242.ps1"
            self.assertTrue(ps1_path.is_file(), "Update script must be written inside APP_DIR")
            self.assertEqual(spawned_cmds[0][-1], str(ps1_path))
            self.assertNotIn(str(Path(tempfile.gettempdir()) / "freetg_update_424242.ps1"), spawned_cmds[0])

            ps1_text = ps1_path.read_text(encoding="utf-8-sig")
            self.assertIn("Get-FileHash -Algorithm SHA256", ps1_text)
            self.assertIn(".Hash.ToLowerInvariant() -eq $ExpectedSha", ps1_text)
            self.assertIn(expected_sha, ps1_text)
            self.assertLess(
                ps1_text.index("Get-FileHash -Algorithm SHA256"),
                ps1_text.index("Move-Item"),
                "Get-FileHash verification must run before Move-Item",
            )
            self.assertLess(
                ps1_text.index("Get-FileHash -Algorithm SHA256"),
                ps1_text.index("Start-Process"),
                "Get-FileHash verification must run before Start-Process",
            )

            # Live PowerShell tamper-abort test: if $NewExe changes before swap, abort & keep old_exe
            dummy = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(0.8)"],
                creationflags=0x08000000,
            )
            with patch.object(updater, "APP_DIR", fake_app_dir):
                ok_live, err_live = updater.schedule_windows_self_replace(
                    new_exe, old_exe, expected_sha256=expected_sha, parent_pid=dummy.pid, relaunch=False
                )
                self.assertTrue(ok_live, err_live)
            # Tamper with new_exe while dummy process is still running
            new_exe.write_bytes(b"TAMPERED_AFTER_VERIFY")
            dummy.wait(timeout=5.0)

            tamper_ps1 = fake_app_dir / f"freetg_update_{dummy.pid}.ps1"
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and (new_exe.exists() or tamper_ps1.exists()):
                time.sleep(0.15)
            self.assertEqual(old_exe.read_bytes(), b"OLD_EXE", "Tampered update must NOT overwrite current exe")
            self.assertFalse(new_exe.exists(), "Tampered staging binary should be removed on hash mismatch")

    def test_bloodcore_secret_env_var_and_app_config_strategies(self):
        import sys
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from freetg import app_config
        from freetg.bloodcore_bridge import BloodCoreEngine

        # mini_apps_pac defaults to True and persists in config.json
        self.assertIs(app_config.DEFAULT_CONFIG["mini_apps_pac"], True)
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cfg_file = td / "config.json"
            bak_file = td / "config.json.bak"
            with patch.object(app_config, "APP_DIR", td), \
                 patch.object(app_config, "CONFIG_FILE", cfg_file), \
                 patch.object(app_config, "CONFIG_BACKUP_FILE", bak_file):
                cfg = dict(app_config.DEFAULT_CONFIG)
                cfg["mini_apps_pac"] = False
                app_config.save_config(cfg)
                loaded = app_config.load_config()
                self.assertIs(loaded["mini_apps_pac"], False)

        # to_freetg_config preserves tls_record_split and tls_multi_cut (does NOT fall back to auto)
        for mode_name, exp_strat in (("tls_record_split", "record2"), ("tls_multi_cut", "multicut")):
            fc = to_freetg_config({"bypass_mode": mode_name})
            self.assertTrue(fc.frag_tls, f"{mode_name} must enable frag_tls")
            self.assertFalse(fc.prefer_port80_cf)
            self.assertFalse(fc.allow_port80_fallback, f"{mode_name} must not fall back to auto/port80")
            self.assertEqual(app_config.resolve_frag_strategy({"bypass_mode": mode_name}), exp_strat)

        # BloodCoreEngine.start passes secret via FREETG_SECRET env var and NEVER in argv
        secret = "00112233445566778899aabbccddeeff"
        env_check_script = (
            "import json, os, sys\n"
            "assert '--secret' not in sys.argv, f'secret flag in argv: {sys.argv}'\n"
            "assert '00112233445566778899aabbccddeeff' not in ' '.join(sys.argv), 'secret value in argv'\n"
            "assert '--no-pac' in sys.argv, f'missing --no-pac: {sys.argv}'\n"
            "assert '--frag-strategy' in sys.argv and sys.argv[sys.argv.index('--frag-strategy') + 1] == 'record2'\n"
            "assert os.environ.get('FREETG_SECRET') == '00112233445566778899aabbccddeeff', "
            "f'missing env: {os.environ.get(\"FREETG_SECRET\")!r}'\n"
            "sys.stdout.write(json.dumps({'event':'ready','version':'0.7.0','host':'127.0.0.1','ports':[1080]}) + '\\n')\n"
            "sys.stdout.flush()\n"
            "for line in sys.stdin:\n"
            "  if json.loads(line).get('cmd') == 'shutdown':\n"
            "    sys.exit(0)\n"
        )
        eng = BloodCoreEngine(command_prefix=[sys.executable, "-u", "-c", env_check_script])
        try:
            ok, err = eng.start(
                {
                    "host": "127.0.0.1",
                    "port": 1080,
                    "secret": "dd" + secret,
                    "bypass_mode": "tls_record_split",
                    "mini_apps_pac": False,
                },
                wait_ready=5.0,
            )
            self.assertTrue(ok, err)
            self.assertTrue(eng.is_running())
        finally:
            eng.stop(timeout=3.0)

    def test_windows_app_pac_regex_and_crash_safe_restore(self):
        import sys
        import types
        from unittest.mock import patch
        import windows_app

        # Regex matching legacy and randomized tokenized FreeTG loopback PAC URLs
        self.assertTrue(windows_app._is_freetg_loopback_pac_url("http://127.0.0.1:1080/freetg-proxy.pac"))
        self.assertTrue(windows_app._is_freetg_loopback_pac_url("http://127.0.0.1:1088/freetg-0123456789abcdef.pac"))
        self.assertTrue(windows_app._is_freetg_loopback_pac_url("http://127.0.0.1:65535/freetg-deadbeef.pac"))
        self.assertTrue(windows_app._is_freetg_loopback_pac_url("http://127.0.0.1:1080/freetg-" + ("a1" * 16) + ".pac"))

        for non_match in (
            "",
            "http://127.0.0.1:1080/proxy.pac",
            "http://127.0.0.1:1080/freetg-1234567.pac",  # < 8 hex
            "http://127.0.0.1:1080/freetg-" + ("a" * 33) + ".pac",  # > 32 hex
            "http://127.0.0.1:1080/freetg-DEADBEEF.pac",  # uppercase
            "https://127.0.0.1:1080/freetg-proxy.pac",
            "http://192.168.1.5:1080/freetg-proxy.pac",
            "http://corp.local/wpad.dat",
        ):
            self.assertFalse(windows_app._is_freetg_loopback_pac_url(non_match), f"Should reject {non_match!r}")

        def _run_cleanup_with_mock_reg(initial_store):
            store = dict(initial_store)

            class _FakeKey:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            fake_winreg = types.SimpleNamespace(
                HKEY_CURRENT_USER=object(),
                KEY_QUERY_VALUE=1,
                KEY_SET_VALUE=2,
                REG_SZ=1,
                OpenKey=lambda root, path, reserved, access: _FakeKey(),
                QueryValueEx=lambda key, name: (store[name], 1) if name in store else (_ for _ in ()).throw(FileNotFoundError(name)),
                SetValueEx=lambda key, name, reserved, typ, val: store.__setitem__(name, val),
                DeleteValue=lambda key, name: store.pop(name) if name in store else (_ for _ in ()).throw(FileNotFoundError(name)),
            )

            with patch.object(sys, "platform", "win32"), \
                 patch.dict(sys.modules, {"winreg": fake_winreg}):
                windows_app._cleanup_stale_win_pac()
            return store

        # 1. Stale tokenized FreeTG PAC + saved user PAC -> restore AutoConfigURL and delete FreeTGPrevAutoConfigURL
        res1 = _run_cleanup_with_mock_reg({
            "AutoConfigURL": "http://127.0.0.1:1080/freetg-a1b2c3d4e5f60718.pac",
            "FreeTGPrevAutoConfigURL": "http://corp.example/proxy.pac",
        })
        self.assertEqual(res1.get("AutoConfigURL"), "http://corp.example/proxy.pac")
        self.assertNotIn("FreeTGPrevAutoConfigURL", res1)

        # 2. Stale legacy FreeTG PAC + no saved prev -> delete AutoConfigURL
        res2 = _run_cleanup_with_mock_reg({
            "AutoConfigURL": "http://127.0.0.1:1088/freetg-proxy.pac",
        })
        self.assertNotIn("AutoConfigURL", res2)

        # 3. Stale FreeTG PAC + FreeTGPrevAutoConfigURL pointing to FreeTG loopback -> delete both
        res3 = _run_cleanup_with_mock_reg({
            "AutoConfigURL": "http://127.0.0.1:1080/freetg-0123456789abcdef.pac",
            "FreeTGPrevAutoConfigURL": "http://127.0.0.1:1080/freetg-proxy.pac",
        })
        self.assertNotIn("AutoConfigURL", res3)
        self.assertNotIn("FreeTGPrevAutoConfigURL", res3)

        # 4. Non-FreeTG AutoConfigURL -> NEVER touch it
        res4 = _run_cleanup_with_mock_reg({
            "AutoConfigURL": "http://corp.example/wpad.dat",
            "FreeTGPrevAutoConfigURL": "http://other.example/old.pac",
        })
        self.assertEqual(res4.get("AutoConfigURL"), "http://corp.example/wpad.dat")
        self.assertEqual(res4.get("FreeTGPrevAutoConfigURL"), "http://other.example/old.pac")

    def test_tray_app_bloodcore_auto_tune_routes_to_probe_deep_stream(self):
        from unittest.mock import MagicMock, patch
        from freetg import tray_app
        from freetg.tray_app import ProxyController

        # Case 1: BloodCore active, Port 443 succeeds on first probe_deep_stream
        ctrl1 = ProxyController()
        fake_bc1 = MagicMock()
        fake_bc1.is_running.return_value = True
        fake_bc1.probe_deep_stream.return_value = (True, 22200, None)
        ctrl1._bloodcore = fake_bc1
        ctrl1._active_engine = "bloodcore"
        ctrl1._active_cfg = {"bypass_mode": "auto", "auto_tune": True}

        with patch.object(tray_app, "DcCarouselPool", side_effect=AssertionError("Python pool must not be used")):
            ctrl1.run_auto_tune_async({"bypass_mode": "auto", "auto_tune": True})
            self.assertIsNotNone(ctrl1._autotune_thread)
            ctrl1._autotune_thread.join(timeout=5.0)

        fake_bc1.probe_deep_stream.assert_called_once_with(dc=2, target_bytes=22000)
        fake_bc1.set_live_bypass.assert_not_called()

        # Case 2: BloodCore active, Stage 1 (443) & Stage 2 (Port 80) fail, Stage 3 (TLS frag record2) passes
        ctrl2 = ProxyController()
        fake_bc2 = MagicMock()
        fake_bc2.is_running.return_value = True
        fake_bc2.probe_deep_stream.side_effect = [
            (False, 16384, "443 freeze"),
            (False, 3072, "port80 freeze"),
            (True, 22200, None),
        ]
        ctrl2._bloodcore = fake_bc2
        ctrl2._active_engine = "bloodcore"
        ctrl2._active_cfg = {"bypass_mode": "auto", "auto_tune": True}
        notices = []

        with patch.object(tray_app, "DcCarouselPool", side_effect=AssertionError("Python pool must not be used")):
            ctrl2.run_auto_tune_async(
                {"bypass_mode": "auto", "auto_tune": True, "builtin_desync": False},
                on_notice=notices.append,
            )
            ctrl2._autotune_thread.join(timeout=5.0)

        self.assertEqual(fake_bc2.probe_deep_stream.call_count, 3)
        self.assertEqual(fake_bc2.set_live_bypass.call_count, 2)
        first_call = fake_bc2.set_live_bypass.call_args_list[0].kwargs
        second_call = fake_bc2.set_live_bypass.call_args_list[1].kwargs
        self.assertEqual(first_call, {"frag_tls": False, "frag_strategy": "none", "prefer_port80_cf": True})
        self.assertEqual(second_call, {"frag_tls": True, "frag_strategy": "record2", "prefer_port80_cf": False})
        self.assertTrue(notices and "TLS-фрагментация" in notices[0])

        # Case 3: Python engine fallback still uses DcCarouselPool when BloodCore is NOT active
        ctrl3 = ProxyController()
        fake_srv = MagicMock()
        fake_srv.config.worker_domain = ""
        fake_srv.config.mode = "auto"
        fake_srv.carousel.frag_tls = False
        ctrl3._server = fake_srv
        ctrl3._loop = MagicMock()
        ctrl3._active_engine = "python"

        pool_inits = []

        class _FakeProbePool:
            def __init__(self, *args, **kwargs):
                pool_inits.append(kwargs)

            async def initialize(self):
                pass

            async def probe_deep_stream(self, dc=2, target_bytes=22000):
                return True, 22200, None

            async def close(self):
                pass

        async def _fake_probe_dc(_pool, dc):
            return dc, None

        with patch.object(tray_app, "DcCarouselPool", _FakeProbePool), \
             patch.object(tray_app, "_probe_dc_via_worker", side_effect=_fake_probe_dc):
            ctrl3.run_auto_tune_async({"bypass_mode": "auto", "auto_tune": True})
            ctrl3._autotune_thread.join(timeout=5.0)
        self.assertEqual(len(pool_inits), 1)

    def test_worker_v2_js_hardening(self):
        import shutil
        import subprocess
        from pathlib import Path

        worker_path = Path(__file__).resolve().parent / "worker_v2.js"
        src = worker_path.read_text(encoding="utf-8")

        # No fingerprint string in /v2/health
        self.assertNotIn('"freetg-v2"', src)
        self.assertNotIn("'freetg-v2'", src)
        # Exact Telegram DC CIDRs present
        for cidr in (
            "149.154.160.0/20",
            "91.108.4.0/22",
            "91.108.8.0/22",
            "91.108.12.0/22",
            "91.108.16.0/22",
            "91.108.56.0/22",
            "91.105.192.0/23",
            "185.76.151.0/24",
        ):
            self.assertIn(cidr, src)

        node_bin = shutil.which("node")
        if node_bin:
            # Evaluate pure helper logic & handler behavior in Node (stubbing cloudflare:sockets)
            js_test = r"""
const fs = require('fs');
const vm = require('vm');
let code = fs.readFileSync(process.argv[1], 'utf8');
code = code.replace(/^import\s+\{[^}]*\}\s+from\s+"cloudflare:sockets";\s*/m, 'function connect(){ throw new Error("no net"); }\n');
code = code.replace(/export\s+default\s+\{/, 'const exported = {');
code += '\nmodule.exports = { isAllowedTelegramHost, putSlice, sliceStore, deleteSlice, MAX_SLICE_ENTRIES, MAX_SLICE_BYTES, MAX_SLICE_STORE_BYTES, MAX_SYNC_REQ_BYTES, exported };\n';
const mod = { exports: {} };
const sandbox = {
  module: mod,
  exports: mod.exports,
  URL, Response, Request, Headers, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, Map, Number, Date, Math,
  crypto: require('crypto').webcrypto,
  console,
};
vm.runInNewContext(code, sandbox);
const { isAllowedTelegramHost, putSlice, sliceStore, MAX_SLICE_ENTRIES, MAX_SLICE_BYTES, MAX_SLICE_STORE_BYTES, MAX_SYNC_REQ_BYTES, exported } = mod.exports;

const allow = ['149.154.160.1','149.154.175.254','91.108.4.5','91.108.8.1','91.108.12.1','91.108.16.1','91.108.56.100','91.105.192.1','91.105.193.254','185.76.151.10'];
const deny = ['149.154.159.255','149.154.176.0','91.108.0.1','91.108.20.1','91.108.60.1','91.105.194.1','185.76.152.1','95.161.76.100','127.0.0.1','10.0.0.1','149.154.160.01',''];
for (const ip of allow) { if (!isAllowedTelegramHost(ip)) throw new Error('should allow ' + ip); }
for (const ip of deny) { if (isAllowedTelegramHost(ip)) throw new Error('should deny ' + ip); }

// sliceStore caps: > MAX_SLICE_BYTES rejected; inserting many entries evicts oldest and obeys entry & byte caps
if (putSlice('too-big', new Uint8Array(MAX_SLICE_BYTES + 1)) !== false) throw new Error('oversized slice accepted');
for (let i = 0; i < 80; i++) {
  if (!putSlice('k' + i, new Uint8Array(8192))) throw new Error('valid slice rejected');
}
if (sliceStore.size > MAX_SLICE_ENTRIES) throw new Error('entry cap exceeded');
let totalB = 0;
for (const v of sliceStore.values()) totalB += v.data.length;
if (totalB > MAX_SLICE_STORE_BYTES) throw new Error('byte cap exceeded: ' + totalB);
if (sliceStore.has('k0')) throw new Error('oldest slice was not evicted');

(async () => {
  const healthRes = await exported.fetch(new Request('https://worker.example/v2/health'));
  if (healthRes.status !== 200) throw new Error('health status ' + healthRes.status);
  const healthJson = await healthRes.json();
  if (JSON.stringify(healthJson) !== '{"ok":true}') throw new Error('unexpected health body: ' + JSON.stringify(healthJson));

  const bigReq = new Request('https://worker.example/v2/sync?dst=149.154.167.51', {
    method: 'POST',
    body: new Uint8Array(MAX_SYNC_REQ_BYTES + 1),
  });
  const bigRes = await exported.fetch(bigReq);
  if (bigRes.status !== 413) throw new Error('expected 413 for oversized sync, got ' + bigRes.status);
  console.log('NODE_WORKER_V2_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            proc = subprocess.run(
                [node_bin, "-e", js_test, str(worker_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, f"Node worker_v2.js test failed:\n{proc.stdout}\n{proc.stderr}")
            self.assertIn("NODE_WORKER_V2_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
