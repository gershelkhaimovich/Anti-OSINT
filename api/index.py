"""Точка входа Vercel serverless.

Вся логика живёт в backend/ — здесь только подключаем это приложение и
срезаем префикс /api, под которым Vercel проксирует запросы фронтенда.
"""
import os
import sys

BACKEND_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend")
sys.path.insert(0, BACKEND_DIR)

from main import app as backend_app  # noqa: E402


class StripApiPrefix:
    """ASGI-обёртка: /api/check/email/x → /check/email/x."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            path = scope.get("path", "")
            if path == "/api" or path.startswith("/api/"):
                scope = dict(scope)
                scope["path"] = path[len("/api"):] or "/"
                scope["raw_path"] = scope["path"].encode()
        await self.inner(scope, receive, send)


app = StripApiPrefix(backend_app)
