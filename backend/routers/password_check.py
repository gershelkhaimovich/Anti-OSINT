from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from core.passwords import pwned_count, pwned_risk, strength_details

router = APIRouter(prefix="/check", tags=["Password Check"])


class PasswordCheckRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


@router.post("/password")
async def check_password(data: PasswordCheckRequest):
    """
    Проверяет пароль через Have I Been Pwned API с использованием k-Anonymity:
    на сервер HIBP уходят только первые 5 символов SHA-1 хэша, сравнение — локально.
    """
    password = data.password
    strength = strength_details(password)

    count = await pwned_count(password)
    if count is None:
        raise HTTPException(status_code=502, detail="Сервис Have I Been Pwned недоступен, попробуйте позже")

    found = count > 0
    if found:
        recommendation = "Пароль найден в утечках! Немедленно смените его."
    elif strength["score"] >= 80:
        recommendation = "Пароль надёжный и не найден в утечках. Используйте его только для одного сервиса."
    else:
        recommendation = "Пароль не найден в утечках, но его стоит усилить: " + "; ".join(strength["suggestions"][:2]).lower()

    return {
        "password_length": len(password),
        "strength": strength,
        "hibp": {
            "found": found,
            "pwned_count": count,
            "risk_level": pwned_risk(count),
            "k_anonymity_note": "Полный хэш никогда не передавался — только первые 5 символов",
        },
        "recommendation": recommendation,
    }
