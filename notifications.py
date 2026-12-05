"""Telegram-уведомления и имитация письма по результатам анализа."""

import os
import re
from itertools import islice

CHAT_ID = re.compile(r"-?[1-9][0-9]{0,15}\Z")
EMAIL_LOCAL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}\Z")
EMAIL_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
CVE_PREFIX = re.compile(r"\bcve-(?=[0-9]{4}-[0-9]{4,}\b)", re.IGNORECASE)
GUIDANCE_LIMIT = 8
EMAIL_PREVIEW_LIMIT = 3


def _ask(question):
    try:
        return input(question).strip()
    except (EOFError, KeyboardInterrupt, OSError):
        return ""


def _chat_id_valid(value):
    return bool(CHAT_ID.fullmatch(value)) and abs(int(value)) < 2**52


def _email_valid(value):
    if len(value) > 254 or value.count("@") != 1:
        return False
    local, domain = value.split("@")
    labels = domain.split(".")
    return bool(
        EMAIL_LOCAL.fullmatch(local)
        and not local.startswith(".")
        and not local.endswith(".")
        and ".." not in local
        and len(labels) >= 2
        and all(EMAIL_LABEL.fullmatch(label) for label in labels)
    )


def _telegram(summary, guidance, read_secret, send_telegram, prompt):
    token = os.environ.get("THREAT_TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("THREAT_TELEGRAM_CHAT_ID", "").strip()
    if not token and prompt:
        try:
            token = read_secret("Токен бота Telegram (Enter — пропустить): ")
        except (ValueError, EOFError, KeyboardInterrupt):
            token = ""
        if not token:
            print("Telegram: отправка пропущена.")
            return {"status": "skipped"}
    if not token:
        print("Telegram: задайте THREAT_TELEGRAM_BOT_TOKEN.")
        return {"status": "error", "error": "Отсутствует токен Telegram"}

    if not chat_id and prompt:
        chat_id = _ask("Числовой ID чата Telegram (Enter — пропустить): ")
        if not chat_id:
            print("Telegram: отправка пропущена.")
            return {"status": "skipped"}
    if not _chat_id_valid(chat_id):
        print("Telegram: укажите корректный числовой ID чата.")
        return {"status": "error", "error": "Некорректный ID чата Telegram"}

    try:
        send_telegram(
            summary["findings"], summary["by_rule"], token, chat_id, guidance
        )
    except (ValueError, RuntimeError, OSError):
        # В исключении от HTTP-клиента может оказаться URL с токеном бота.
        print("Telegram: отправка не подтверждена. Проверьте бота и ID чата.")
        return {"status": "error", "error": "Telegram не подтвердил отправку"}
    print("Telegram: API подтвердил отправку сводки.")
    return {"status": "sent"}


def _email(summary, guidance, destination, prompt):
    address = destination.strip() if destination else ""
    if not address and prompt:
        address = _ask("Адрес для демо email (Enter — пропустить): ")
        if not address:
            print("Email: демонстрация пропущена.")
            return {"status": "skipped"}
    if not _email_valid(address):
        print("Email: укажите адрес вида student@example.com.")
        return {"status": "error", "error": "Некорректный адрес email"}

    print(f"Email: имитация отправки на {address}.")
    print("Тема: Сводка мониторинга угроз")
    print(f"Текст: всего срабатываний — {summary['findings']}.")
    for item in islice(guidance, EMAIL_PREVIEW_LIMIT):
        print(f"- {item}")
    return {"status": "simulated"}


def _preview_line(item):
    line = " ".join(item.split())
    line = "".join(char for char in line if char.isprintable())
    return CVE_PREFIX.sub("CVE-", line)[:240]


def notification_result(
    channel,
    summary,
    guidance,
    *,
    read_secret,
    send_telegram,
    destination=None,
    prompt=True,
    allow_telegram=True,
):
    """Возвращает статусы каналов без токенов и адресов получателей."""
    result = {
        "telegram": {"status": "disabled"},
        "email": {"status": "disabled"},
    }
    if channel == "none":
        return result

    ask = channel == "ask"
    if ask:
        options = {"2": "email"}
        channels = "2 — демо email"
        if allow_telegram:
            options["1"] = "telegram"
            channels = "1 — Telegram, " + channels
        menu = f"Уведомления [{channels}, Enter — пропустить]: "
        choice = _ask(menu) if prompt else ""
        channel = options.get(choice)
        if channel is None:
            return {name: {"status": "skipped"} for name in result}

    guidance = tuple(
        _preview_line(item) for item in islice(guidance, GUIDANCE_LIMIT)
    )
    if channel == "telegram" and allow_telegram:
        result["telegram"] = _telegram(
            summary, guidance, read_secret, send_telegram, prompt
        )
        if (
            ask
            and result["telegram"]["status"] != "sent"
            and _ask("Показать демо email? [1 — да, Enter — пропустить]: ")
            == "1"
        ):
            channel = "email"
    if channel == "email":
        result["email"] = _email(summary, guidance, destination, prompt)
    return result
