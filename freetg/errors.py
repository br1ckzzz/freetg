"""Human-readable Russian error explanations, troubleshooting reference, and log redaction."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


@dataclass(frozen=True)
class HumanizedError:
    title: str
    reason: str
    action: str
    technical: str

    def format_plain(self, *, include_technical: bool = False) -> str:
        parts = [f"{self.title}\n{self.reason}"]
        if self.action:
            parts.append(f"Что сделать: {self.action}")
        if include_technical and self.technical:
            parts.append(f"Детали: {self.technical}")
        return "\n\n".join(parts)


ERROR_GUIDE_ENTRIES: Tuple[Tuple[str, str, str], ...] = (
    (
        "Telegram пишет «Подключение...» и не открывается",
        "Локальный прокси не запущен, либо в Telegram Desktop указан старый порт/ключ, "
        "либо мешает системный VPN/прокси.",
        "Убедитесь, что вверху окна горит «● Работает», нажмите «Открыть в TG» и подтвердите "
        "включение прокси. Если включён другой VPN или системный прокси — временно поставьте его на паузу.",
    ),
    (
        "Сообщения доходят, а фото, видео и кружки грузятся долго",
        "Провайдер (ТСПУ) рвёт длинные TLS-соединения на порту 443 к подсетям Cloudflare.",
        "Выберите в поле «Способ обхода» режим «CF Port 80 (без TLS и драйверов)» или "
        "«Встроенный zapret2 (winws2 + Lua)» и нажмите «Сохранить». Внутри MTProto трафик уже дважды зашифрован.",
    ),
    (
        "Порт 1080 уже занят (WinError 10048)",
        "На этом порту уже работает другая программа (другой прокси, VPN-клиент или второй экземпляр).",
        "Поменяйте порт в разделе «Подключение MTProto» (например, на 1088 или 1081), нажмите «Сохранить» "
        "и повторно нажмите «Открыть в TG».",
    ),
    (
        "Конфликт WinDivert / AdGuard / внешнего zapret",
        "Два драйвера перехвата пакетов (zapret, GoodbyeDPI, AdGuard) мешают друг другу, либо служба "
        "WinDivert осталась висеть после аварийного закрытия.",
        "Если у вас уже запущен внешний zapret — выберите режим «Прямой / Роутер или внешний zapret». "
        "Если zapret не запущен, но драйвер завис — выполните «FreeTG.exe --cleanup» или перезагрузите ПК.",
    ),
    (
        "Свой Cloudflare Worker вернул HTTP 429",
        "Исчерпана бесплатная суточная квота вашего Worker (100 000 запросов в сутки).",
        "FreeTG автоматически поставит этот Worker на паузу до 00:00 UTC и переключится на публичный пул "
        "Cloudflare (или очистите поле «Свой Worker», чтобы сразу работать через публичный пул).",
    ),
    (
        "После сна ПК или смены Wi-Fi прокси «завис»",
        "Сетевой интерфейс перезапустился, а старые TCP-сокеты оборвались.",
        "FreeTG v0.6.0 отличает обрыв локальной сети от сбоя узлов Cloudflare и не штрафует пул. "
        "Если Telegram всё ещё ждёт — нажмите «Остановить», затем «Запустить» (или «Перезапустить» в трее).",
    ),
)


def humanize_error(err: Any) -> HumanizedError:
    """Convert raw Python/Windows/network exception text into clear Russian guidance."""
    raw = str(err or "").strip()
    low = raw.lower()

    if any(k in low for k in ("10048", "address already in use", "eaddrinuse", "уже занят")):
        return HumanizedError(
            title="Порт уже занят другой программой",
            reason="Локальный порт прокси уже используется другим приложением на вашем ПК.",
            action="Укажите свободный порт (например, 1088) в настройках, сохраните и нажмите «Открыть в TG».",
            technical=raw,
        )

    if any(k in low for k in ("1223", "uac", "отклонён пользователем", "отклонен пользователем", "10013", "access is denied", "отказано в доступе")):
        return HumanizedError(
            title="Недостаточно прав для запуска",
            reason="Система отклонила запрос прав администратора (UAC) или заблокировала доступ к порту/драйверу.",
            action="Подтвердите запрос UAC при запуске zapret2 либо переключитесь на «CF Port 80» — ему права администратора не нужны.",
            technical=raw,
        )

    if any(k in low for k in ("windivert", "adguard", "goodbyedpi", "winws", "кириллиц", "timestamps")):
        return HumanizedError(
            title="Проблема запуска встроенного zapret2 (WinDivert)",
            reason="Драйверу WinDivert мешает сторонний перехватчик, кириллица в пути или отключённые TCP timestamps.",
            action="Попробуйте режим «CF Port 80» (без драйверов), либо запустите FreeTG из пути без кириллицы (например, C:\\FreeTG) с флагом --portable.",
            technical=raw,
        )

    if any(k in low for k in ("429", "rate limit", "daily limit", "квот")):
        return HumanizedError(
            title="Исчерпан дневной лимит вашего Cloudflare Worker",
            reason="Cloudflare ограничил запросы к вашему Worker (HTTP 429) до 00:00 UTC.",
            action="Очистите поле «Свой Worker», чтобы переключиться на встроенный публичный пул, или добавьте резервный Worker через запятую.",
            technical=raw,
        )

    if any(k in low for k in ("sha256", "sha-256", "контрольн", "checksum", "integrity")):
        return HumanizedError(
            title="Не совпала контрольная сумма (SHA-256)",
            reason="Файл загрузился не полностью, был повреждён или изменён сторонней программой.",
            action="Повторите загрузку или скачайте релиз вручную со страницы GitHub Releases.",
            technical=raw,
        )

    if any(k in low for k in (
        "10051", "10065", "10050", "11001", "11002",
        "network is unreachable", "no route to host", "getaddrinfo failed",
        "temporary failure in name resolution", "name or service not known",
    )):
        return HumanizedError(
            title="Нет подключения к интернету или DNS",
            reason="Windows сообщает, что локальная сеть недоступна или не удаётся разрешить адреса серверов.",
            action="Проверьте Wi-Fi/кабель и настройки DNS. Как только интернет вернётся, FreeTG восстановит связь автоматически.",
            technical=raw,
        )

    if any(k in low for k in ("timed out", "timeout", "таймаут", "handshake", "eof", "connection reset", "10054")):
        return HumanizedError(
            title="Соединение с Cloudflare оборвалось или не ответило",
            reason="Провайдер мог замедлить или сбросить TLS-рукопожатие на порту 443.",
            action="Нажмите «Тест» или переключите «Способ обхода» на «CF Port 80» либо «Встроенный zapret2».",
            technical=raw,
        )

    if any(k in low for k in ("secret", "ключ", "hex")):
        return HumanizedError(
            title="Некорректный ключ доступа (Secret)",
            reason="Ключ MTProto должен состоять из 32 шестнадцатеричных символов (0–9, a–f).",
            action="Нажмите кнопку «Обновить» рядом с полем «Секрет», чтобы сгенерировать правильный ключ.",
            technical=raw,
        )

    return HumanizedError(
        title="Не удалось выполнить операцию",
        reason="Возникла непредвиденная ошибка при работе сетевого модуля.",
        action="Попробуйте повторить действие или сохраните «Лог без секретов» для диагностики.",
        technical=raw or "Нет дополнительных сведений.",
    )


_SECRET_URL_RE = re.compile(r"(secret=)(?:dd)?[0-9a-fA-F]{32,64}")
_WIN_USER_PATH_RE = re.compile(r"([A-Za-z]:\\Users\\)([^\\/\s\"']+)", re.IGNORECASE)
_POSIX_USER_PATH_RE = re.compile(r"(/(?:home|Users)/)([^/\s\"']+)")
_WORKERS_DEV_RE = re.compile(r"\b[a-zA-Z0-9-]+\.[a-zA-Z0-9-]+\.workers\.dev\b", re.IGNORECASE)


def redact_log_text(
    raw_text: str,
    *,
    secrets: Iterable[str] = (),
    worker_domains: Iterable[str] = (),
    username: Optional[str] = None,
) -> str:
    """Redact MTProto secrets, personal worker domains, and OS usernames from logs."""
    out = raw_text or ""
    out = _SECRET_URL_RE.sub(r"\1<REDACTED_SECRET>", out)

    for sec in secrets:
        s = (sec or "").strip()
        if len(s) >= 16:
            clean = s[2:] if s.lower().startswith("dd") and len(s) == 34 else s
            for token in (s, f"dd{clean}", clean):
                if token:
                    out = re.sub(re.escape(token), "<REDACTED_SECRET>", out, flags=re.IGNORECASE)

    for dom in worker_domains:
        d = (dom or "").strip()
        if d:
            out = re.sub(re.escape(d), "<REDACTED_WORKER>", out, flags=re.IGNORECASE)

    out = _WORKERS_DEV_RE.sub("<REDACTED_WORKER>", out)
    out = _WIN_USER_PATH_RE.sub(r"\1<USER>", out)
    out = _POSIX_USER_PATH_RE.sub(r"\1<USER>", out)

    uname = username if username is not None else (os.environ.get("USERNAME") or os.environ.get("USER") or "")
    if uname and len(uname) >= 3:
        out = re.sub(rf"(?i)(?<=[\\/]){re.escape(uname)}(?=[\\/\s\"']|$)", "<USER>", out)

    return out


def export_redacted_log(log_path: Path, cfg: Dict[str, Any], *, max_bytes: int = 512 * 1024) -> str:
    """Read tail of proxy.log and return a redacted copy safe for sharing."""
    if not log_path.exists():
        return ""
    raw_bytes = log_path.read_bytes()
    if len(raw_bytes) > max_bytes:
        raw_bytes = raw_bytes[-max_bytes:]
    text = raw_bytes.decode("utf-8", errors="replace")

    secrets: List[str] = []
    if cfg.get("secret"):
        secrets.append(str(cfg["secret"]))

    domains: List[str] = []
    raw_worker = str(cfg.get("worker_domain") or "")
    for part in raw_worker.replace(",", " ").replace(";", " ").split():
        p = part.strip().removeprefix("https://").removeprefix("http://").split("/", 1)[0]
        if p:
            domains.append(p)

    return redact_log_text(text, secrets=secrets, worker_domains=domains)
