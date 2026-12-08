"""Клиент LeakCheck.io (публичный API)."""
import os

import httpx

LEAKCHECK_URL = "https://leakcheck.io/api/public"


class LeakCheckError(Exception):
    """Ошибка конфигурации или обращения к LeakCheck."""


def risk_level(count: int) -> str:
    if count == 0:
        return "низкий"
    return "средний" if count < 3 else "высокий"


async def fetch_breaches(email: str) -> list:
    """Возвращает список источников утечек для email.

    Бросает LeakCheckError, если ключ не настроен или сервис недоступен.
    """
    api_key = os.getenv("LEAKCHECK_API_KEY")
    if not api_key:
        raise LeakCheckError("LEAKCHECK_API_KEY не настроен")

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # params= корректно URL-кодирует email (символы + и т.п.)
            response = await client.get(LEAKCHECK_URL, params={"key": api_key, "check": email})
        data = response.json()
    except (httpx.HTTPError, ValueError) as e:
        raise LeakCheckError(f"Сервис LeakCheck недоступен: {e}") from e

    if not data.get("found"):
        return []
    return data.get("sources", []) or []
