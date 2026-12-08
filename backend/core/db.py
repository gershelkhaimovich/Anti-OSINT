"""Подключение к PostgreSQL (Neon). Инициализация ленивая — приложение
стартует и без DATABASE_URL, просто менеджер личностей вернёт 503."""
import os
from contextlib import contextmanager

from fastapi import HTTPException

_initialized = False

SCHEMA = """
    CREATE TABLE IF NOT EXISTS identities (
        id SERIAL PRIMARY KEY,
        label TEXT NOT NULL,
        name TEXT NOT NULL,
        email TEXT NOT NULL,
        phone TEXT,
        birthdate TEXT,
        address TEXT,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        password_strength TEXT,
        created_at TEXT NOT NULL
    );
    ALTER TABLE identities ADD COLUMN IF NOT EXISTS owner_hash TEXT;
    CREATE INDEX IF NOT EXISTS identities_owner_idx ON identities (owner_hash);
"""


@contextmanager
def get_db():
    """Контекстный менеджер: открывает соединение, создаёт таблицу при первом вызове."""
    global _initialized
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise HTTPException(status_code=503, detail="База данных не настроена (DATABASE_URL)")

    import psycopg2  # импорт здесь, чтобы остальные функции работали без драйвера

    try:
        conn = psycopg2.connect(database_url, connect_timeout=10)
    except psycopg2.Error as e:
        raise HTTPException(status_code=503, detail=f"Не удалось подключиться к БД: {e}") from e

    try:
        if not _initialized:
            with conn.cursor() as cursor:
                cursor.execute(SCHEMA)
            conn.commit()
            _initialized = True
        yield conn
    finally:
        conn.close()
