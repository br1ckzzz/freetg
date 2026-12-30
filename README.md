<div align="center">

<img src="./assets/logo.png" width="96" alt="FreeTG Logo" />

# FreeTG `v0.7.3`

**Минималистичный локальный MTProto / WebSocket прокси для Telegram Desktop**

[![Release](https://img.shields.io/badge/release-v0.7.3-1F75CB?style=flat-square)](https://github.com/br1ckzzz/freetg/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-1F9D55?style=flat-square)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square)](https://www.python.org/)
[![Platform: Windows / CLI Linux & macOS](https://img.shields.io/badge/Windows_GUI-Linux_%2F_macOS_CLI-5C6270?style=flat-square)](#быстрый-старт)

[Скачать релиз](https://github.com/br1ckzzz/freetg/releases) · [История изменений](./CHANGELOG.md) · [Telegram-канал](https://t.me/lunemi_dns)

</div>

---

<p align="center">
  <img src="./assets/screenshot-dark.png" width="46%" alt="FreeTG v0.7.0 — Тёмная тема" />
  &nbsp;&nbsp;
  <img src="./assets/screenshot-light.png" width="46%" alt="FreeTG v0.7.0 — Светлая тема" />
</p>

---

## О проекте

**FreeTG** — это open-source локальный прокси-транспорт (лёгкий Windows GUI в системном трее + кроссплатформенный CLI), который принимает стандартное локальное MTProto-подключение (`dd`-секрет) от Telegram Desktop и инкапсулирует уже зашифрованный клиентский поток в WebSocket / HTTP-туннели поверх CDN Cloudflare.

Проект предназначен для исследовательских целей, диагностики сетевых маршрутов и стабилизации подключения Telegram Desktop в сетях со сложной маршрутизацией или обрывами длинных TCP-сессий.

Новости, обновления и обсуждение: **[https://t.me/lunemi_dns](https://t.me/lunemi_dns)**

### Вдохновение и благодарности

Концепция локального MTProto → WebSocket моста, поддержка резервных CDN-доменов Cloudflare и интеграция с Telegram Desktop вдохновлены проектом **[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy)**.

---

## Ключевые возможности

- **Умный первый запуск с выбором порта:** если стандартный порт `1080` уже занят VPN/прокси-клиентом, FreeTG покажет имя процесса, автоматически выберет свободный порт (например, `1088`) и позволит сменить его прямо в окне подключения с живым обновлением ссылки `tg://proxy`.
- **Подключение телефона по домашнему Wi-Fi (LAN + QR-код):** встроенный генератор QR-кодов без внешних зависимостей + переключатель `0.0.0.0` в 1 клик — наведите камеру смартфона, и Telegram на телефоне заработает через ПК.
- **Быстрый транспорт «из коробки» под ТСПУ (`Telegram Direct WS` + `Happy Eyeballs`):** прямой **Telegram Direct WebSocket** для `DC2`/`DC4` и медиа-потоков (с детектором заморозки `< 24 КБ` и авто-откатом), резервный пул из **15 Anycast IP Cloudflare** и публичных доменов с двухруким **Staggered Happy Eyeballs** (`350 мс`), раздельным прогревом медиа-сокетов для быстрых стикеров и видео, **трёхсостоянийной защитой от сбоев (`True / False / None`)** и мгновенным восстановлением после сна Windows (`WM_POWERBROADCAST`).
- **Адаптивный обход и ручной выбор режима («Способ обхода»):**
  1. **Автоподбор:** проверка устойчивого потока `> 22 КБ` (`DC2`) и доступности `DC203`, затем автоматический переход на **CF Port 80** или встроенный **`zapret2` (`winws2.exe` + Lua)**.
  2. **CF Port 80 (`ws://`):** работа через порт `80` без TLS, драйверов и прав администратора (MTProto-трафик внутри уже дважды зашифрован).
  3. **Встроенный `zapret2` (`winws2.exe` + Lua) с проверкой SHA-256 сайдкаров:** 5 профилей `zapret2`, точечный `hostlist` (без захвата посторонних сайтов), опция ускорения **Telegram Mini Apps / BotFather (`webappinternal.telegram.org`)**, автоуступка внешнему `zapret`/`winws`, перехват выключения ОС (`WM_QUERYENDSESSION`) и CLI-очистка `--cleanup`.
  4. **Фрагментация TLS (`порт 443`):** TCP-сегментная фрагментация `ClientHello` вокруг SNI или прямой режим.
- **Строгий нативный интерфейс с темами `Авто / Тёмная / Светлая`:**
  - Чистый дизайн (`tkinter` + нативный Win32-трей с цветной точкой статуса на иконке, standalone `FreeTG.exe` ~14–17 МБ).
  - Режим `Авто` автоматически подстраивается под системную тему Windows (включая заголовок окна DWM).
  - Живая 3-колоночная строка телеметрии (**МАРШРУТ** с живым пингом `WS PING/PONG` · **ТРАФИК** · **ПУЛ CF / Worker**).
- **Понятные ошибки, справочник и безопасный экспорт логов:**
  - Встроенный **«Справочник ошибок»** с разбором частых проблем и пошаговыми решениями.
  - Ошибки объясняются простым русским языком («причина → что сделать») со сворачиваемыми техническими деталями.
  - Кнопка **«Лог без секретов»** автоматически скрывает ключ `dd...`, личный `worker_domain` и имя пользователя Windows перед отправкой в поддержку.
- **Тихий фоновый автоапдейтер с проверкой `SHA256SUMS.txt`:**
  - Ненавязчивая проверка GitHub Releases раз в 6 часов (работает в трее), кнопка **«Проверить обновления»** прямо в главном окне и обновление в 1 клик со сверкой контрольной суммы и поддержкой кириллических путей.
- **Надёжное хранение конфигурации:** атомарная запись `config.json` + автоматический бэкап `config.json.bak` защищают ключ MTProto от потери при внезапном выключении ПК.
- **Высокая производительность криптографии:** системный OpenSSL (`libcrypto-3`) / Windows CNG (`bcrypt`) через `ctypes` или `cryptography`.

---

## Конфиденциальность и аудит данных

**FreeTG не собирает, не хранит удалённо и не передаёт никаких персональных данных или телеметрии:**

1. **Нет телеметрии и аналитики:** в коде отсутствуют трекеры, краш-репортеры и идентификаторы устройства; в CI/CD работает автоматический **Privacy Gate** (`scripts/privacy_gate.py`).
2. **Сквозное шифрование Telegram сохраняется:** FreeTG не расшифровывает переписку, звонки, медиафайлы или ID аккаунтов — работает только с зашифрованным MTProto-потоком.
3. **Проверка целостности сайдкаров:** перед запуском встроенного `zapret2`/`zapret1` проверяются закреплённые SHA-256 хэши всех 10 файлов `assets/winws/`.
4. **Сетевые обращения программы:**
   - Локальный порт (`127.0.0.1:1080`) принимает подключения только с вашего компьютера.
   - При старте выполняется один анонимный `GET`-запрос (`User-Agent: FreeTG/0.7.3`) к публичному списку доменов [`cfproxy-domains.txt`](https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt).
   - Опционально (отключается в разделе «Дополнительно») выполняется анонимный `GET`-запрос к [`releases/latest`](https://api.github.com/repos/br1ckzzz/freetg/releases/latest) для проверки обновлений.
5. **Локальные файлы:** `config.json`, `proxy.log` и опциональная запись автозапуска в `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` хранятся только на вашем ПК.

---

## Быстрый старт

### Windows (готовый `FreeTG.exe`)
1. Скачайте `FreeTG.exe` и `SHA256SUMS.txt` со страницы **[Releases](https://github.com/br1ckzzz/freetg/releases)**.
2. Запустите `FreeTG.exe` — в трее появится значок и откроется окно подключения:
   - **В 1 клик:** нажмите **«Открыть в TG»** и подтвердите включение прокси в Telegram Desktop.
   - **Вручную:** скопируйте `127.0.0.1`, `1080` и ключ `dd...` в `Telegram Desktop → Настройки → Продвинутые → Тип соединения → MTProto`.
3. Портативный режим: создайте папку `FreeTG_data` рядом с `FreeTG.exe` или запустите `FreeTG.exe --portable`.
4. Аварийная очистка драйвера WinDivert без запуска GUI:
   ```powershell
   .\FreeTG.exe --cleanup
   ```

### Linux / macOS / Windows из исходников (CLI)

Ядро FreeTG работает на стандартной библиотеке **Python 3.10+** (без `WinDivert` — через CF Port 443/80 или TLS-фрагментацию):

```bash
git clone https://github.com/br1ckzzz/freetg.git
cd freetg

# Консольный режим (Linux / macOS / Windows):
python3 run_freetg.py --host 127.0.0.1 --port 1080

# Или запуск GUI в системном трее (Windows):
python windows_app.py
```

Параметры CLI (`run_freetg.py`):
- `--port 1080` — основной порт (можно добавить `--extra-port 1088` или `--auto-port`).
- `--bypass-mode auto|port80|tls_frag|direct` — способ обхода (например, `port80` без TLS).
- `--use-config` — загрузить сохранённый `config.json`.
- `--secret <32_hex>` — свой MTProto-секрет.
- `--worker-domain <domain>` — свой Cloudflare Worker (пусто = публичный пул CF).
- `--mode auto|v1|v2` — режим протокола для своего Worker (`worker_v2.js`).
- `--frag-tls` — фрагментация TLS `ClientHello` по SNI.
- `--pool-size 3` — число предварительно прогретых сокетов на активный DC (`0` отключает прогрев).

---

## Опционально: свой Cloudflare Worker (`worker_v2.js`)

1. Создайте бесплатный Worker в панели Cloudflare Dashboard (`Workers & Pages`).
2. Замените код содержимым [`worker_v2.js`](./worker_v2.js) и нажмите **Deploy**.
3. Впишите выданный домен `*.workers.dev` в поле **«Свой Worker»** и нажмите **«Тест»**.

---

## Сборка `.exe`, тесты и Privacy Gate

```powershell
# Privacy Gate + проверка SHA-256 сайдкаров
python scripts/privacy_gate.py

# Юнит-тесты (crypto, пул, 3-state сеть, redaction, UI-диалоги)
python -m unittest test_freetg.CryptoUnitTests -v

# Полная сборка standalone .exe через PyInstaller
pip install pyinstaller cryptography
python -m PyInstaller --noconfirm --clean FreeTG.spec
.\dist\FreeTG.exe --selftest
```

> [!CAUTION]
> **Ложные срабатывания антивирусов**  
> Исполняемые файлы Python, упакованные через PyInstaller, а также пакетный драйвер `WinDivert64.sys`, могут вызывать эвристические ложные срабатывания у антивирусов (Windows Defender и др.). Перед запуском сверяйте хэш по `SHA256SUMS.txt` либо собирайте `.exe` из открытых исходников самостоятельно.

---

## Отказ от ответственности (Disclaimer)

Программное обеспечение распространяется как проект с открытым исходным кодом под лицензией **[MIT](./LICENSE)** на условиях **«КАК ЕСТЬ» («AS IS»)** без каких-либо гарантий.

Автор не предоставляет публичных прокси-серверов, не контролирует сторонние домены или сетевую инфраструктуру и не несёт ответственности за любые последствия использования данного ПО. Пользователь самостоятельно отвечает за соблюдение применимого законодательства своей юрисдикции при настройке и использовании программного обеспечения.
