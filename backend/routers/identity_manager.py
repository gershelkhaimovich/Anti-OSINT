import hashlib
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from core.db import get_db
from core.passwords import strength_label
from routers.fake_data import fake_identity

router = APIRouter(prefix="/identities", tags=["Identity Manager"])

FIELDS = ("label", "name", "email", "phone", "birthdate", "address", "username", "password")
COLUMNS = "id, label, name, email, phone, birthdate, address, username, password, password_strength, created_at"


def _owner_hash(token: Optional[str]) -> str:
    """Личности видит только тот браузер, который их создал.

    Браузер присылает случайный токен в заголовке X-Owner-Token; в БД хранится только его SHA-256.
    """
    if not token or not (32 <= len(token) <= 200):
        raise HTTPException(status_code=400, detail="Не передан идентификатор посетителя (X-Owner-Token)")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


OwnerToken = Header(None, alias="X-Owner-Token")


class IdentityCreate(BaseModel):
    label: str = Field(..., min_length=1, max_length=100)
    name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    birthdate: Optional[str] = None
    address: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None


class IdentityUpdate(BaseModel):
    label: Optional[str] = Field(None, min_length=1, max_length=100)
    name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    birthdate: Optional[str] = None
    address: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None


def _rows_to_dicts(cursor) -> list:
    columns = [col[0] for col in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


@router.get("/generate")
def generate_identity():
    """Генерирует случайную фейковую личность (без сохранения)."""
    identity = fake_identity()
    identity["password_strength"] = strength_label(identity["password"])
    return identity


@router.post("/")
def create_identity(data: IdentityCreate, x_owner_token: Optional[str] = OwnerToken):
    """Сохраняет личность. Незаполненные поля генерируются автоматически."""
    generated = fake_identity()
    values = {field: getattr(data, field) or generated.get(field) for field in FIELDS}
    values["password_strength"] = strength_label(values["password"])
    values["created_at"] = datetime.now().isoformat(timespec="seconds")
    owner = _owner_hash(x_owner_token)

    with get_db() as conn:
        with conn.cursor() as cursor:
            row = {**values, "owner_hash": owner}
            columns = ", ".join(row)
            placeholders = ", ".join(["%s"] * len(row))
            cursor.execute(
                f"INSERT INTO identities ({columns}) VALUES ({placeholders}) RETURNING id",
                list(row.values()),
            )
            identity_id = cursor.fetchone()[0]
        conn.commit()

    return {"id": identity_id, **values, "message": "Личность сохранена"}


@router.get("/")
def list_identities(x_owner_token: Optional[str] = OwnerToken):
    """Список личностей текущего посетителя (новые сверху)."""
    owner = _owner_hash(x_owner_token)
    with get_db() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                f"SELECT {COLUMNS} FROM identities WHERE owner_hash = %s ORDER BY created_at DESC, id DESC",
                (owner,),
            )
            return _rows_to_dicts(cursor)


@router.get("/{identity_id}")
def get_identity(identity_id: int, x_owner_token: Optional[str] = OwnerToken):
    owner = _owner_hash(x_owner_token)
    with get_db() as conn:
        with conn.cursor() as cursor:
            cursor.execute(f"SELECT {COLUMNS} FROM identities WHERE id = %s AND owner_hash = %s", (identity_id, owner))
            rows = _rows_to_dicts(cursor)
    if not rows:
        raise HTTPException(status_code=404, detail="Личность не найдена")
    return rows[0]


@router.put("/{identity_id}")
def update_identity(identity_id: int, data: IdentityUpdate, x_owner_token: Optional[str] = OwnerToken):
    """Обновляет только переданные поля."""
    owner = _owner_hash(x_owner_token)
    updates = {field: getattr(data, field) for field in FIELDS if getattr(data, field) is not None}
    if "password" in updates:
        updates["password_strength"] = strength_label(updates["password"])

    with get_db() as conn:
        with conn.cursor() as cursor:
            if updates:
                # имена колонок берутся только из белого списка FIELDS
                set_clause = ", ".join(f"{column} = %s" for column in updates)
                cursor.execute(
                    f"UPDATE identities SET {set_clause} WHERE id = %s AND owner_hash = %s",
                    [*updates.values(), identity_id, owner],
                )
            else:
                cursor.execute("SELECT 1 FROM identities WHERE id = %s AND owner_hash = %s", (identity_id, owner))
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="Личность не найдена")
        conn.commit()

    return {"message": "Личность обновлена", "id": identity_id}


@router.delete("/{identity_id}")
def delete_identity(identity_id: int, x_owner_token: Optional[str] = OwnerToken):
    owner = _owner_hash(x_owner_token)
    with get_db() as conn:
        with conn.cursor() as cursor:
            cursor.execute("DELETE FROM identities WHERE id = %s AND owner_hash = %s", (identity_id, owner))
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="Личность не найдена")
        conn.commit()
    return {"message": "Личность удалена", "id": identity_id}
