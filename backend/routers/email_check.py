import re

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from core.leakcheck import LeakCheckError, fetch_breaches, risk_level

router = APIRouter(prefix="/check", tags=["Email Check"])

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


def validate_email(email: str) -> bool:
    """Проверяет корректность формата email."""
    return EMAIL_RE.match(email) is not None


class EmailCheckRequest(BaseModel):
    email: str


@router.post("/email")
async def check_email(data: EmailCheckRequest):
    """Email передаётся в теле запроса, а не в URL, — чтобы он не попадал в логи хостинга."""
    email = data.email.strip()
    if not validate_email(email):
        raise HTTPException(
            status_code=400,
            detail=f"Некорректный формат email: {email}. Пример: user@example.com",
        )

    try:
        sources = await fetch_breaches(email)
    except LeakCheckError as e:
        raise HTTPException(status_code=503, detail=str(e)) from e

    count = len(sources)
    return {"email": email, "count": count, "risk": risk_level(count), "breaches": sources}
