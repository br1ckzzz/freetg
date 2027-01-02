# FreeTG BloodCore (`v0.7.0`)

Нативное ядро FreeTG на языке [Blood](https://github.com/anomalyco/blood) (`v0.0.30`), развиваемое параллельно с Python-реализацией в ветке `exp/bloodcore`.

## Цель

Компактный нативный CLI/демон (`freetg-bloodcore` / `freetg-bloodcore.exe`) с поведенческим паритетом `run_freetg.py`, общим `config.json` и гибридной интеграцией в Windows GUI:
- без Python runtime и PyInstaller;
- без GC, с явным владением буферами (`std.bytes.Bytes`) и zero-alloc быстрым путём шифрования/фрейминга;
- со структурной конкурентностью (`std.tasks`: `scope`, `race`, `with_timeout`, `CancelToken`) и событийным `std.sys.Poll`-реактором;
- с детерминированным in-memory тестированием сети, диска и протокола (`blood test --engine vm`).

## Архитектура

| Модуль | Назначение |
|---|---|
| `awslc/` (`freetg_awslc`) | Автономный C11 FFI-пакет поверх статически линкуемого AWS-LC (`v5.19.0-1`, SHA-256 verified): аудируемый TLS 1.2 + TLS 1.3 клиент (`TlsLive: tls.Tls`) через memory BIO со строгой проверкой X.509/SAN и аппаратный `AES-256-CTR` (`EVP_aes_256_ctr`, AES-NI / ARMv8 CE). |
| `crypto/` (`freetg.crypto`) | `AES-256-CTR` (FIPS 197, zero-alloc, `wipe()` через `volatile_zero`, с подключаемым сервисом `Aes256CtrAccel`: чистый Blood в VM-тестах и AWS-LC AES-NI в нативной сборке), `obfuscated2` (`try_handshake`, `generate_relay_init`), `MsgSplitter`, фрейминг Abridged / Intermediate / Secure Padded. |
| `transport/` (`freetg.transport`) | Линейный `TransportStream` (`Plain` Port 80 `ws://` / `Tls` Port 443 `wss://` поверх `tls.Tls`), Anti-DPI v2 стратегии фрагментации `ClientHello`, zero-alloc RFC 6455 `WsStream` с `Poll` FD, `http_get.blood` для HTTPS-обновления доменов. |
| `carousel/` (`freetg.carousel`) | `DcCarouselPool` (15 Cloudflare Anycast IP + 19 встроенных доменов + декодер Flowseal Caesar), 3-раундовый 2-Arm Staggered Happy Eyeballs (`350 ms`), hot-DC пре-прогрев (`5 min` окно), TSPU auto-adaptation, изоляция Direct TG WS (включая постоянный skip при TLS Alert 70), `probe_deep_stream`, live-хуки `set_live_bypass` и `handle_system_resume`. |
| `config/` (`freetg.config`) | Общий `config.json` с атомарным `.bak`-восстановлением, персистентный `carousel_cache.json`, ротируемый лог `proxy.log` с редакцией секретов (`rotating_log.blood`), JSONL IPC-протокол `--control-stdio` (`ipc_protocol.blood`). |
| `proxy/` (`freetg.proxy`) | Двухпротокольный `std.sys.Poll`-сервер (`MTProto + RFC 1928 SOCKS5` с автодетектом на одном порту), полнодуплексная `ClientSession` с dual-FD `Poll`-помпой, 64 KiB retry-буфером, WS `PING` keepalive (`35s`), умный SOCKS5-маршрутизатор для Telegram Mini Apps (`telegram.org` / `t.me` → `149.154.167.220`, DC IP → Carousel, сторонние HTTPS → Anti-DPI `SniSplit`), пре-вормер с TTL-джиттером. |
| `main.blood` (`freetg`) | CLI, `--selftest`, `--probe-ws`, `--probe-dc`, `--probe-deep`, `--control-stdio`, `--log-dir`, обработка `SIGINT`/`SIGTERM`. |

> **TLS и крипто-бэкенд (`v0.6.0`):** продакшен-бинарник (`freetg.main`) использует аудируемый AWS-LC (`freetg_awslc.TlsLive` — TLS 1.2 + TLS 1.3, разблокирующий прямой маршрут `Direct TG WS` без `TLS Alert 70`) и аппаратное ускорение `AES-256-CTR` (AES-NI / ARMv8 CE через `AwsLcAesAccel`). Все 106+ детерминированных VM-тестов (`blood test freetg --engine vm`) продолжают работать полностью в чистом Blood (`tls.Disabled` / `Aes256CtrAccel.Software`), а FFI-шим проверяется нативным набором `blood test freetg_awslc --engine native`.

## Этапы (Stages 1–8)

- [x] **Этап 1 — Криптоядро и MTProto-фрейминг (`freetg.crypto`):** `AES-256-CTR`, `obfuscated2`, `MsgSplitter`, Abridged / Intermediate / Secure Padded, побайтовый паритет с `freetg/crypto.py` и NIST SP 800-38A F.5.5.
- [x] **Этап 2 — Транспорт (`freetg.transport`):** линейный TCP/TLS `TransportStream`, SNI-фрагментация `ClientHello`, RFC 6455 `WsStream`, детерминированные VM-тесты на `SimNet`/`SimClock`.
- [x] **Этап 3 — Карусель (`freetg.carousel`):** `DcCarouselPool`, 3-состояний классификатор отказов (`LocalOffline` / `DomainOrSni` 180s / `EndpointDead` 30s), Direct TG WS изоляция (`< 24 KiB` / 600s), 2-Arm Staggered Happy Eyeballs (`350 ms`), мульти-Worker HTTP 429 cooldown до `00:00 UTC`, линейный idle-пул (`45s` TTL).
- [x] **Этап 4 — TCP-сервер, CLI и `config.json` (`freetg.config`, `freetg.proxy`):** общий `config.json` с `.bak`, `ClientSession`, многопортовый `TcpProxyServer`, паритет флагов `run_freetg.py`.
- [x] **Этап 5 — Надёжность и эксплуатация:** дедлайны dial, лимит TLS-шифров, проверка живости idle-сокетов, RTT-приоритизация и retry с исключением узла, фоновый пре-вормер, зануление ключей сессии (`wipe()`), `std.Redacted<str>` для секрета, корректное завершение по `SIGINT`/`SIGTERM`, подробный режим `-v`.
- [x] **Этап 6 (`v0.3.0`) — Zero-Alloc и событийный `Poll`-реактор:** in-place шифрование/фрейминг и zero-alloc декодирование WS без лишних аллокаций, событийный `std.sys.Poll` accept-цикл и dual-FD `Poll`-помпа сессии, масштабирование до `128` (до `512`) параллельных воркеров (`--workers`).
- [x] **Этап 7 (`v0.4.0`) — Anti-DPI v2, `carousel_cache.json` и `--probe-deep`:** стратегии `none | sni | record2 | multicut`, TSPU freeze auto-adaptation на CF-маршрутах, DNS-расширение Worker-доменов, нативный HTTPS-рефрешер доменов, персистентный кеш `carousel_cache.json`, глубокий тест потока `--probe-deep`.
- [x] **Этап 8 (`v0.5.0`) — Прод-тюнинг, логирование, JSONL IPC, гибридный GUI и CI:**
  - адаптивный hot-DC пре-прогрев (`5 min` окно: `DC2` ctrl + активные DC, проактивная очистка протухших сокетов), постоянный skip Direct TG WS на сессию при TLS Alert 70 (`protocol_version`), 3-раундовый CF Happy Eyeballs (`1800 ms` → `2500 ms`);
  - ротируемый файл логов `proxy.log` / `proxy.log.1` (`--log-dir`, по умолчанию `5 MiB`) с редакцией `secret` / `dd<secret>` и `tg://proxy` URL;
  - JSONL-протокол `--control-stdio` (`ready`, `stats`, `probe_result`, `ack` ← `shutdown`, `resume`, `stats`, `set_bypass`, `probe_deep`);
  - гибридная интеграция в Windows GUI (`freetg/bloodcore_bridge.py`, ключ `engine` в `config.json`);
  - GitHub Actions CI (`.github/workflows/bloodcore.yml`).
- [x] **Этап 5.5 (`v0.6.0`) — Аудируемый AWS-LC TLS 1.2/1.3 и аппаратный AES-NI:**
  - автономный C11 FFI-пакет `bloodcore/awslc/` (`freetg_awslc`: `TlsLive` поверх memory BIO с поддержкой TLS 1.2 и TLS 1.3 + `aes256_ctr_xor_blocks` на `EVP_aes_256_ctr`);
  - подключаемый сервис `freetg.crypto.Aes256CtrAccel` (`Software` в VM-тестах, `AwsLcAesAccel` в нативном `freetg.main`);
  - Windows PE `VERSIONINFO` метаданные (`FreeTG BloodCore 0.6.0`), прямые `Direct TG WS` соединения по TLS 1.2 без `Alert 70`, CI-проверка `freetg_awslc` + `freetg`.
- [x] **Этап 9 (`v0.7.0`) — Двухпротокольный `MTProto + SOCKS5` (Telegram Mini Apps без прав админа) и TTL-джиттер пула:**
  - автодетект RFC 1928 SOCKS5 vs 64-байтовый MTProto `obfs2` (включая `0x05`-префикс) на одном и том же порту (`tg://proxy` + `tg://socks`);
  - умный SOCKS5-маршрутизатор (`proxy/socks5.blood`): `telegram.org` / `*.telegram.org` / `t.me` / `149.154.167.99` → живой `149.154.167.220:443`, Telegram DC IP → `DcCarouselPool` через `try_plain_obfs2_handshake`, сторонние HTTPS-бэкенды Mini Apps → dual-FD `Poll` TCP-релей с Anti-DPI TLS `SniSplit`;
  - поканальный TTL-джиттер idle-пула (`45s / 66s / 81s`) и 180-секундное восстановление Direct TG WS.

## CLI-флаги

Базовые команды:
- `freetg-bloodcore --version | --selftest | --help`
- `freetg-bloodcore --probe-ws <ip> <port> <host> [--frag-tls] [--frag-strategy none|sni|record2|multicut]`
- `freetg-bloodcore --probe-dc <dc> [--media] [--worker <dom>] [--port80] [--frag-tls] [--frag-strategy none|sni|record2|multicut]`
- `freetg-bloodcore --probe-deep [--dc <n>] [--bytes <n>] [--worker <dom>] [--port80] [--frag-tls] [--frag-strategy none|sni|record2|multicut]`

Основные флаги прокси-режима (помимо стандартных `--host`, `--port`, `--auto-port`, `--extra-port`, `--secret`, `--worker-domain`, `--mode`, `--bypass-mode`, `--pool-size`, `--use-config`, `--config-dir`, `--portable`, `--stats-interval`, `--workers`, `--print-link`, `--save-config`, `-v`):

| Флаг | Описание |
|---|---|
| `--frag-strategy none\|sni\|record2\|multicut` | Стратегия Anti-DPI v2 фрагментации TLS `ClientHello` (`sni` — разрез по SNI, `record2` — разбиение на 2 TLS-записи, `multicut` — множественные разрезы вокруг SNI). Соответствует `--bypass-mode tls_frag \| tls_record_split \| tls_multi_cut`. |
| `--probe-deep` | Глубокая проверка пропускной способности маршрута (по умолчанию `--dc 2 --bytes 22000`) для детекции TSPU-заморозки после ~16–24 KiB. |
| `--control-stdio` | Машиночитаемый JSONL-режим управления: события (`ready`, `stats`, `probe_result`, `ack`) в `stdout`, команды (`shutdown`, `resume`, `stats`, `set_bypass`, `probe_deep`) в `stdin`, человекочитаемые логи в `stderr`. |
| `--log-dir <dir>` | Директория для ротируемого файла логов `proxy.log` (ротация в `proxy.log.1` при превышении `log_max_mb`, по умолчанию `5 MiB`, автоматическая редакция секрета). |

## Кеш `carousel_cache.json`

Хранится рядом с `config.json` (в `%APPDATA%\FreeTG` / `$XDG_CONFIG_HOME/FreeTG` / `--config-dir` / `./FreeTG_data`).
- Схема `version: 1`: хранит `updated_wall_secs`, до `64` проверенных публичных Cloudflare-доменов (`domains`) и до `16` самых быстрых узлов `{ ip, port, rtt_ms }` (`fast_endpoints`).
- Срок актуальности записей — `7` суток (`MAX_CACHE_AGE_SECS`).
- Загружается мгновенно (`< 1 ms`, без сетевого I/O) до старта прослушивания портов и сохраняется при завершении работы / фоновом обновлении.

## Гибридная интеграция с Windows GUI

В `config.json` (и в разделе «Расширенные» диалога настроек FreeTG) доступен выбор движка `"engine"`:
- `"auto"` *(по умолчанию)* — запускает нативный `freetg-bloodcore.exe` через `freetg/bloodcore_bridge.py` (`--control-stdio`), если бинарник найден и не требуется Python-специфичный `/v2/slice`; иначе автоматически использует Python `FreeTGProxyServer`.
- `"bloodcore"` — принудительно использует `freetg-bloodcore.exe` (с безопасным откатом на Python и предупреждением в логе, если бинарник отсутствует).
- `"python"` — всегда использует встроенный Python-сервер.

Поиск бинарника (`resolve_bloodcore_binary`):
1. Переменная окружения `FREETG_BLOODCORE_BIN`.
2. Рядом с исполняемым файлом FreeTG (`freetg-bloodcore.exe` / `freetg-bloodcore`).
3. `<repo_root>/bloodcore/freetg-bloodcore.exe` (или `freetg-bloodcore` на POSIX).

## Команды разработки и тестирования

### Windows (PowerShell)

```powershell
$env:PATH = "C:\Program Files\LLVM\bin;$env:LOCALAPPDATA\Programs\Blood\bin;$env:PATH"
cd bloodcore

# Проверка типов, владения и линтер
blood check
blood lint

# Детерминированные тесты в VM (не требуют компиляции LLVM)
blood test freetg --engine vm

# Нативные FFI-тесты AWS-LC (TLS 1.2/1.3 + AES-NI)
blood test freetg_awslc --engine native

# Релизная нативная сборка .exe (требует LLVM/Clang 16+)
blood build freetg.main -o freetg-bloodcore.exe --release
.\freetg-bloodcore.exe --version
.\freetg-bloodcore.exe --selftest
```

### Linux / macOS

```bash
cd bloodcore
blood check
blood lint
blood test freetg --engine vm
blood test freetg_awslc --engine native
blood build freetg.main -o freetg-bloodcore --release
./freetg-bloodcore --version
./freetg-bloodcore --selftest
```

### Проверка Privacy Gate и Python-моста (из корня репозитория)

```powershell
python scripts/privacy_gate.py
python -m unittest test_freetg.CryptoUnitTests test_freetg.BloodCoreBridgeTests -v
```
