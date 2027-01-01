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
- [ ] **Этап 2 — Транспорт (`WS` + `tls.awslc` + SNI-фрагментация `ClientHello`)**
- [ ] **Этап 3 — Карусель (`DcCarouselPool`, Direct WS, CF Anycast 15 IPs, Happy Eyeballs, 3-state failover)**
- [ ] **Этап 4 — TCP-сервер, `ClientSession`, CLI (`run_freetg.py` parity) и `config.json`**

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
