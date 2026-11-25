"""Оценка надёжности пароля и проверка через Have I Been Pwned (k-Anonymity)."""
import hashlib
import math
from typing import Optional

import httpx

HIBP_API_URL = "https://api.pwnedpasswords.com/range/"
SPECIAL_CHARS = "!@#$%^&*()_+-=[]{}|;:,.<>?/~`'\"\\"


def strength_details(password: str) -> dict:
    """Подробная оценка пароля: score 0-100, уровень, проблемы и советы."""
    score = 0
    issues = []
    suggestions = []

    if len(password) < 8:
        issues.append("Менее 8 символов")
        suggestions.append("Используйте минимум 12 символов")
    else:
        score += 20
    if len(password) >= 12:
        score += 10

    checks = [
        (str.islower, 26, 15, "Нет строчных букв", "Добавьте строчные буквы (a-z)"),
        (str.isupper, 26, 15, "Нет заглавных букв", "Добавьте заглавные буквы (A-Z)"),
        (str.isdigit, 10, 15, "Нет цифр", "Добавьте цифры (0-9)"),
        (lambda ch: ch in SPECIAL_CHARS, 32, 15, "Нет спецсимволов", "Добавьте спецсимволы (!@#$%...)"),
    ]
    charset_size = 0
    for predicate, size, points, issue, suggestion in checks:
        if any(predicate(ch) for ch in password):
            score += points
            charset_size += size
        else:
            issues.append(issue)
            suggestions.append(suggestion)

    entropy = len(password) * math.log2(charset_size) if charset_size else 0.0
    if entropy >= 80:
        score += 10
    elif entropy >= 60:
        score += 5

    if score >= 80:
        strength = "отличный"
    elif score >= 60:
        strength = "хороший"
    elif score >= 40:
        strength = "средний"
    elif score >= 20:
        strength = "слабый"
    else:
        strength = "очень слабый"

    return {
        "score": min(score, 100),
        "strength": strength,
        "length": len(password),
        "entropy_bits": round(entropy, 1),
        "issues": issues,
        "suggestions": suggestions,
    }


def strength_label(password: str) -> str:
    """Короткая оценка для менеджера личностей: слабый / средний / сильный."""
    score = strength_details(password)["score"]
    if score >= 80:
        return "сильный"
    return "средний" if score >= 50 else "слабый"


async def pwned_count(password: str) -> Optional[int]:
    """Сколько раз пароль встречался в утечках (None — HIBP недоступен).

    По сети уходят только первые 5 символов SHA-1 хэша.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(f"{HIBP_API_URL}{prefix}", headers={"Add-Padding": "true"})
    except httpx.HTTPError:
        return None
    if response.status_code != 200:
        return None

    for line in response.text.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix.strip().upper() == suffix:
            return int(count.strip() or 0)
    return 0


def pwned_risk(count: int) -> str:
    if count > 10000:
        return "критический"
    if count > 1000:
        return "высокий"
    if count > 100:
        return "средний"
    if count > 0:
        return "низкий"
    return "безопасный"
