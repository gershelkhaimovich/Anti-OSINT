import asyncio
from typing import Optional

from fastapi import APIRouter
from pydantic import BaseModel

from core.leakcheck import LeakCheckError, fetch_breaches
from core.passwords import pwned_count, strength_details
from routers.username_check import check_all_sites, validate_username

router = APIRouter(prefix="/privacy", tags=["Privacy Score"])


class PrivacyScoreRequest(BaseModel):
    email: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None


async def _check_email_breaches(email: str) -> dict:
    """Штраф: -20 баллов за каждую утечку (максимум -60)."""
    try:
        breach_count = len(await fetch_breaches(email))
    except LeakCheckError as e:
        return {"email": email, "breach_count": 0, "breach_penalty": 0, "error": str(e)}
    return {"email": email, "breach_count": breach_count, "breach_penalty": min(breach_count * 20, 60)}


async def _check_username_spread(username: str) -> dict:
    """Штраф за «разбросанность» никнейма по сайтам."""
    if not validate_username(username):
        return {"username": username, "found_on_sites": 0, "spread_count": 0, "spread_penalty": 0,
                "error": "Некорректный формат username"}

    results = await check_all_sites(username, with_osint=False)
    found_count = sum(1 for r in results if r["exists"])

    if found_count >= 20:
        spread_penalty = 30
    elif found_count >= 10:
        spread_penalty = 20
    elif found_count >= 5:
        spread_penalty = 10
    else:
        spread_penalty = 0

    return {
        "username": username,
        "found_on_sites": found_count,
        "spread_count": found_count,
        "spread_penalty": spread_penalty,
    }


async def _check_password_security(password: str) -> dict:
    """Штраф за утечку пароля (HIBP) и за малую длину."""
    count = await pwned_count(password) or 0

    if count > 10000:
        hibp_penalty = 30
    elif count > 1000:
        hibp_penalty = 25
    elif count > 100:
        hibp_penalty = 20
    elif count > 0:
        hibp_penalty = 10
    else:
        hibp_penalty = 0

    length = len(password)
    if length < 6:
        length_penalty = 15
    elif length < 8:
        length_penalty = 10
    elif length < 12:
        length_penalty = 5
    else:
        length_penalty = 0

    return {
        "password_length": length,
        "strength": strength_details(password)["strength"],
        "pwned_count": count,
        "hibp_penalty": hibp_penalty,
        "length_penalty": length_penalty,
        "total_password_penalty": hibp_penalty + length_penalty,
    }


RATINGS = [
    (80, "отлично", "🟢"),
    (60, "хорошо", "🟡"),
    (40, "удовлетворительно", "🟠"),
    (20, "плохо", "🔴"),
    (0, "критично", "⚫"),
]
PENALTY_KEYS = {"email": "breach_penalty", "username": "spread_penalty", "password": "total_password_penalty"}


@router.post("/score")
async def calculate_privacy_score(data: PrivacyScoreRequest):
    """Агрегирующий endpoint — рассчитывает «Рейтинг приватности» от 0 до 100."""
    checks = {}
    if data.email:
        checks["email"] = _check_email_breaches(data.email.strip())
    if data.username:
        checks["username"] = _check_username_spread(data.username.strip())
    if data.password:
        checks["password"] = _check_password_security(data.password)

    results = await asyncio.gather(*checks.values())
    details = dict(zip(checks.keys(), results))

    total_penalty = sum(details[key][PENALTY_KEYS[key]] for key in details)
    score = max(100 - total_penalty, 0)
    rating, emoji = next((r, e) for threshold, r, e in RATINGS if score >= threshold)

    recommendations = []
    if details.get("email", {}).get("breach_count", 0) > 0:
        recommendations.append("🔒 Смените пароль на всех сервисах, где использовался этот email")
        recommendations.append("📧 Рассмотрите использование одноразовых email-адресов")
    if details.get("username", {}).get("found_on_sites", 0) >= 10:
        recommendations.append("👤 Используйте разные никнеймы для разных платформ")
        recommendations.append("🛡️ Рассмотрите генератор фейковых личностей для регистрации")
    if details.get("password", {}).get("pwned_count", 0) > 0:
        recommendations.append("🔑 Этот пароль скомпрометирован — немедленно смените его")
    if "password" in details and details["password"]["password_length"] < 12:
        recommendations.append("📝 Используйте пароли длиной минимум 12 символов")
    if not recommendations:
        recommendations.append("✅ Ваш цифровой след в порядке! Продолжайте следить за приватностью.")

    return {
        "score": score,
        "rating": rating,
        "emoji": emoji,
        "total_penalty": total_penalty,
        "details": details,
        "recommendations": recommendations,
    }
