import os

from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

from routers.email_check import router as email_router  # noqa: E402
from routers.exif_cleaner import router as exif_router  # noqa: E402
from routers.fake_data import router as fake_router  # noqa: E402
from routers.identity_manager import router as identity_router  # noqa: E402
from routers.password_check import router as password_router  # noqa: E402
from routers.pdf_report import router as pdf_router  # noqa: E402
from routers.privacy_score import router as privacy_router  # noqa: E402
from routers.username_check import router as username_router  # noqa: E402

app = FastAPI(title="Digital Alibi API", version="1.1.0")

# CORS: по умолчанию разрешены все origins; в продакшне задайте ALLOWED_ORIGINS через запятую
allowed_origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins or ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)

for router in (email_router, fake_router, pdf_router, username_router,
               exif_router, identity_router, password_router, privacy_router):
    app.include_router(router)


@app.get("/")
def root():
    return {"message": "Digital Alibi API работает!"}


@app.get("/health")
def health():
    return {"status": "ok"}
