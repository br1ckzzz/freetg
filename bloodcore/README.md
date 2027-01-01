# FreeTG BloodCore (Experimental)

Экспериментальное нативное ядро FreeTG на языке [Blood](https://github.com/anomalyco/blood) (`v0.0.30`), развиваемое параллельно с Python-реализацией в ветке `exp/bloodcore`.

## Цель

Собрать компактный нативный CLI/демон (`freetg-bloodcore.exe`) с паритетом поведения `run_freetg.py` и общим `config.json`:
- без Python runtime и PyInstaller;
- с нулевым GC и явным владением буферами (`std.bytes.Bytes`);
- со структурной конкурентностью (`std.tasks`: `scope`, `race`, `with_timeout`, `CancelToken`);
- с детерминированным in-memory тестированием сети и протокола (`blood test --engine vm`).

## Этапы

- [x] **Этап 1 — Криптоядро и MTProto-фрейминг (`freetg.crypto`):**
  - `AES-256-CTR` (FIPS 197, чистый Blood, без heap-аллокаций, `wipe()` через `volatile_zero`);
  - `normalize_secret`, `try_handshake`, `generate_relay_init` (`obfuscated2`);
  - `MsgSplitter` (разбиение зашифрованного потока по границам MTProto-пакетов для WS-фреймов);
  - `decode_mtproto_packet` / `encode_mtproto_reply` (Abridged / Intermediate / Secure Padded);
  - побайтовый паритет с Python `freetg/crypto.py` + NIST SP 800-38A F.5.5 + property-тесты.
- [x] **Этап 2 — Транспорт (`freetg.transport`):**
  - линейный `TransportStream` (`Plain` Port 80 `ws://` и `Tls` Port 443 `wss://` поверх абстрактного сервиса `tls.Tls`);
  - нативная TCP-сегментная фрагментация `ClientHello` по SNI (`split_client_hello_around_sni`);
  - RFC 6455 WebSocket-кодек и клиент (`WsStream`: `send_binary`, `send_binary_batch`, сборка продолжений, авто-`PING/PONG` с замером RTT, классификация HTTP `429`/не-`101`);
  - детерминированные in-memory VM-тесты на `std.sim.SimNet`, `SimClock` и `tls.Unaudited` (включая проверку расщепления `ClientHello` на 2 TCP-сегмента).
  - *Примечание по AWS-LC:* весь `transport/` завязан только на сервис `tls.Tls`. Для production-сборки `.exe` (когда установлен LLVM и доступен `anoma.ly` для загрузки предсобранного `awslc-5.19.0-1-windows-x64.zip`) достаточно добавить `blood pkg add tls.awslc --caps Fs,Random --allow-ffi` и переключить `provide` в `main.blood` с `tls.Unaudited` на `tls.awslc.Sys, tls.awslc.Live`.
- [x] **Этап 3 — Карусель (`freetg.carousel`):**
  - `DcCarouselPool` с пулом из 15 Cloudflare Anycast IP и 19 встроенных публичных доменов (`pclead.co.uk` в блоклисте) + декодер Flowseal Caesar (`decode_cfproxy_entry`);
  - 3-состояний классификатор отказов (`LocalOffline` сохраняет cooldown-ы / `DomainOrSni` штрафует домен на 180s / `EndpointDead` штрафует IP на 30s);
  - изоляция Direct TG WS (`DC2`/`DC4` -> `149.154.167.220:443`, `kws{dc}[-1].web.telegram.org`, 600s cooldown, порог заморозки `< 24 KiB`);
  - **2-Arm Staggered Happy Eyeballs (`350 ms`)** с ранним запуском Arm 2 при быстром отказе, отменой проигравшего и нулевыми утечками линейных сокетов;
  - мульти-Worker HTTP 429 cooldown до `00:00 UTC` + линейный idle-пул (`Vec.new_linear`, TTL 45s) и отсутствие слепого авто-отката на CF Port 80 при таймауте Port 443;
  - 12 детерминированных VM-тестов (`Tasks.Deterministic` + `SimClock` + `ScriptedDialer`) и CLI-команда `--probe-dc`.
- [x] **Этап 4 — TCP-сервер, `ClientSession`, CLI (`run_freetg.py` parity) и `config.json` (`freetg.config`, `freetg.proxy`):**
  - `freetg.config`: чтение/запись общего `config.json` с атомарным `.bak`-резервированием и автовосстановлением при повреждении, маппинг `bypass_mode` (`auto` / `port80` / `tls_frag` / `direct`), генерация `tg://proxy` ссылок и подбор свободного порта (`is_port_available`, `find_free_port`);
  - `freetg.proxy`: `ClientSession` (полнодуплексный неблокирующий мост TCP ↔ WS, `cancel_on_client_gone` при обрыве клиента во время dial, 64 KiB retry-буфер до первого ответного байта, детектор заморозки Direct TG WS `< 24 KiB` → 600s cooldown, `MsgSplitter` для CF Direct vs атомарный `relay_init + payload` для Worker, 35s WS PING keepalive с RTT);
  - `TcpProxyServer`: многопортовый TCP-листенер (`TCP_NODELAY` автоматически в `std.sys.Net`, ретраи на `EADDRINUSE`), структурный пул воркеров (`scope` + `fork`), стартовый баннер и периодическая статистика;
  - полный CLI-паритет с `run_freetg.py` (`--host`, `--port`, `--auto-port`, `--extra-port`, `--secret`, `--worker-domain`, `--mode`, `--bypass-mode`, `--pool-size`, `--frag-tls`, `--use-config`, `--config-dir`, `--portable`, `--stats-interval`, `--print-link`, `--save-config`, `-v`) + детерминированные VM-тесты на `MemFs` и `SimNet`.

## Команды разработки

```powershell
cd bloodcore

# Проверка типов и владения
blood check

# Статический анализ
blood lint

# Запуск тестов в VM (работает без LLVM/Clang)
blood test --engine vm

# Нативная сборка .exe (требует LLVM 16+: winget install LLVM.LLVM)
blood build freetg.main -o freetg-bloodcore.exe
.\freetg-bloodcore.exe --selftest
```
