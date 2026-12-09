import io

import pytest
from PIL import Image

import core.leakcheck as leakcheck
import routers.email_check as email_check
import routers.password_check as password_check
import routers.privacy_score as privacy_score
from core.passwords import strength_details, strength_label
from routers.exif_cleaner import extract_exif
from routers.username_check import extract_personal_info, validate_username


def test_root_and_health(client):
    assert client.get("/").status_code == 200
    assert client.get("/health").json() == {"status": "ok"}


def test_app_starts_without_database(client):
    response = client.get("/identities/", headers={"X-Owner-Token": "t" * 40})
    assert response.status_code == 503
    assert "DATABASE_URL" in response.json()["detail"]


def test_vercel_entrypoint_strips_api_prefix():
    from fastapi.testclient import TestClient
    from importlib import util
    import os

    path = os.path.join(os.path.dirname(__file__), "..", "..", "api", "index.py")
    spec = util.spec_from_file_location("vercel_index", path)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    client = TestClient(module.app)
    assert client.get("/api/health").json() == {"status": "ok"}
    assert client.get("/api/generate/identity").status_code == 200


# --- email ---

def test_email_invalid_format(client):
    assert client.post("/check/email", json={"email": "not-an-email"}).status_code == 400


def test_email_without_api_key(client, monkeypatch):
    monkeypatch.delenv("LEAKCHECK_API_KEY", raising=False)
    response = client.post("/check/email", json={"email": "user@example.com"})
    assert response.status_code == 503


def test_email_breaches(client, monkeypatch):
    async def fake_fetch(email):
        return [{"name": "A"}, {"name": "B"}, {"name": "C"}]

    monkeypatch.setattr(email_check, "fetch_breaches", fake_fetch)
    data = client.post("/check/email", json={"email": "user+tag@example.com"}).json()
    assert data["count"] == 3
    assert data["risk"] == "высокий"


def test_risk_levels():
    assert [leakcheck.risk_level(n) for n in (0, 1, 3)] == ["низкий", "средний", "высокий"]


# --- password ---

def test_password_strength():
    weak = strength_details("abc")
    strong = strength_details("Xk9#mP2$vL7!qR4w")
    assert weak["score"] < 40 and weak["issues"]
    assert strong["strength"] == "отличный" and not strong["issues"]
    assert strength_label("Xk9#mP2$vL7!qR4w") == "сильный"
    assert strength_label("abc") == "слабый"


def test_password_endpoint(client, monkeypatch):
    async def fake_pwned(password):
        return 12345

    monkeypatch.setattr(password_check, "pwned_count", fake_pwned)
    data = client.post("/check/password", json={"password": "qwerty"}).json()
    assert data["hibp"]["found"] is True
    assert data["hibp"]["risk_level"] == "критический"


def test_password_endpoint_hibp_down(client, monkeypatch):
    async def fake_pwned(password):
        return None

    monkeypatch.setattr(password_check, "pwned_count", fake_pwned)
    assert client.post("/check/password", json={"password": "qwerty"}).status_code == 502


# --- username ---

@pytest.mark.parametrize("name,ok", [("john_doe", True), ("a.b-c", True), ("ab", False), ("bad name", False)])
def test_validate_username(name, ok):
    assert validate_username(name) is ok


def test_extract_personal_info():
    html = """<html><head>
      <title>ignored</title>
      <meta property="og:title" content="Иван Петров | GitHub">
      <meta content="Backend dev. Звоните +7 (999) 123-45-67" property="og:description">
      <meta property="og:image" content="https://example.com/a.png">
      </head><body><script>var x = "+1234567890123";</script></body></html>"""
    info = extract_personal_info(html)
    assert info["name"] == "Иван Петров"
    assert info["bio"].startswith("Backend dev")
    assert info["phone"] == "+7 (999) 123-45-67"
    assert info["avatar"] == "https://example.com/a.png"


def test_extract_personal_info_ignores_scripts_and_generic_titles():
    html = '<title>Instagram</title><script>"+79991234567"</script>'
    assert extract_personal_info(html) == {}


# --- privacy score ---

def test_privacy_score(client, monkeypatch):
    async def fake_fetch(email):
        return [{"name": "A"}]

    async def fake_pwned(password):
        return 0

    async def fake_sites(username, with_osint=True):
        return [{"exists": True}] * 12

    monkeypatch.setattr(privacy_score, "fetch_breaches", fake_fetch)
    monkeypatch.setattr(privacy_score, "pwned_count", fake_pwned)
    monkeypatch.setattr(privacy_score, "check_all_sites", fake_sites)

    data = client.post("/privacy/score", json={
        "email": "a@b.com", "username": "john_doe", "password": "Xk9#mP2$vL7!qR4w",
    }).json()
    assert data["details"]["email"]["breach_penalty"] == 20
    assert data["details"]["username"]["spread_penalty"] == 20
    assert data["details"]["password"]["total_password_penalty"] == 0
    assert data["score"] == 60
    assert data["rating"] == "хорошо"


def test_privacy_score_empty(client):
    data = client.post("/privacy/score", json={}).json()
    assert data["score"] == 100


# --- EXIF ---

def _jpeg_with_gps() -> bytes:
    image = Image.new("RGB", (40, 20), "red")
    exif = Image.Exif()
    exif[0x010F] = "TestMake"   # Make
    exif[0x0110] = "TestModel"  # Model
    exif[0x0112] = 6            # Orientation: повернуть на 90°
    gps = exif.get_ifd(0x8825)
    gps[1], gps[2] = "N", (55.0, 45.0, 0.0)
    gps[3], gps[4] = "E", (37.0, 37.0, 0.0)
    buf = io.BytesIO()
    image.save(buf, format="JPEG", exif=exif)
    return buf.getvalue()


def test_exif_analyze_detects_gps(client):
    response = client.post("/exif/analyze", files={"file": ("photo.jpg", _jpeg_with_gps(), "image/jpeg")})
    data = response.json()
    assert response.status_code == 200
    assert data["exif_data"]["GPS"]["latitude"] == 55.75
    assert data["exif_data"]["GPS"]["longitude"] == pytest.approx(37.6166667)
    assert data["risk_level"] == "высокий"


def test_exif_clean_removes_metadata(client):
    response = client.post("/exif/clean", files={"file": ("photo.jpg", _jpeg_with_gps(), "image/jpeg")})
    assert response.status_code == 200
    assert response.headers["content-type"] == "image/jpeg"
    cleaned = Image.open(io.BytesIO(response.content))
    assert extract_exif(cleaned) == {}
    assert cleaned.size == (20, 40)  # ориентация применена к пикселям


def test_exif_rejects_non_image(client):
    response = client.post("/exif/analyze", files={"file": ("a.txt", b"hello", "text/plain")})
    assert response.status_code == 400


# --- PDF ---

def test_comprehensive_report(client):
    payload = {
        "email": "a@b.com",
        "username": "john_doe",
        "password": "qwerty",
        "email_breaches": [{"name": "Breach", "date": "2020-01"}] * 40,
        "username_sites": [{"site": "GitHub", "url": "https://github.com/john_doe", "exists": True,
                            "personal_info": {"name": "John", "bio": "x" * 300}}],
        "privacy_score": {"score": 55, "rating": "удовлетворительно", "total_penalty": 45,
                          "details": {"password": {"pwned_count": 3, "total_password_penalty": 15}},
                          "recommendations": ["🔑 Смените пароль"]},
    }
    response = client.post("/report/comprehensive", json=payload)
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")
    assert b"qwerty" not in response.content


def test_simple_report(client, monkeypatch):
    import routers.pdf_report as pdf_report

    async def fake_fetch(email):
        return []

    monkeypatch.setattr(pdf_report, "fetch_breaches", fake_fetch)
    response = client.post("/report/generate", json={"email": "a@b.com"})
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")


def test_generate_identity(client):
    data = client.get("/generate/identity").json()
    assert {"name", "email", "phone", "birthdate", "address", "username", "password"} <= set(data)


# --- приватность ---

def test_identities_require_owner_token(client):
    assert client.get("/identities/").status_code == 400
    assert client.get("/identities/", headers={"X-Owner-Token": "short"}).status_code == 400


def test_owner_token_is_hashed():
    from routers.identity_manager import _owner_hash
    token = "a" * 40
    assert _owner_hash(token) != token
    assert len(_owner_hash(token)) == 64
    assert _owner_hash(token) == _owner_hash(token)
    assert _owner_hash(token) != _owner_hash("b" * 40)


def test_email_not_accepted_in_url(client):
    """Email не должен попадать в URL (а значит, и в логи хостинга)."""
    assert client.get("/check/email/user@example.com").status_code in (404, 405)


# --- точность поиска по никнейму ---

import asyncio
import httpx
from routers.username_check import UNVERIFIABLE, _site, check_site


def _run_site(site, username, handler):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as session:
            return await check_site(session, username, site)
    return asyncio.run(go())


def test_site_that_says_yes_to_everything_is_unverifiable():
    site = _site("SPA", "https://spa.example/{}", "Not found")
    result = _run_site(site, "realuser", lambda request: httpx.Response(200, text="<title>SPA</title>"))
    assert result["exists"] is False
    assert result["error"] == UNVERIFIABLE


def test_site_that_distinguishes_users_is_trusted():
    site = _site("Good", "https://good.example/{}", "Not found", osint=True)

    def handler(request):
        if request.url.path == "/realuser":
            return httpx.Response(200, text='<meta property="og:title" content="Real User">')
        return httpx.Response(404)

    result = _run_site(site, "realuser", handler)
    assert result["exists"] is True and result["error"] is None
    assert result["personal_info"]["name"] == "Real User"


def test_not_found_indicator_on_200_page():
    site = _site("Ind", "https://ind.example/{}", "Пользователь не найден")
    result = _run_site(site, "ghost", lambda request: httpx.Response(200, text="Пользователь не найден"))
    assert result["exists"] is False and result["error"] is None


def test_bluesky_uses_public_api():
    site = next(s for s in __import__("routers.username_check", fromlist=["SITES"]).SITES if s["name"] == "Bluesky")

    def handler(request):
        assert request.url.host == "public.api.bsky.app"
        if request.url.params["actor"] == "realuser.bsky.social":
            return httpx.Response(200, json={"did": "did:plc:abc", "handle": "realuser.bsky.social"})
        return httpx.Response(400, json={"error": "InvalidRequest", "message": "Profile not found"})

    result = _run_site(site, "realuser", handler)
    assert result["exists"] is True
    assert result["url"] == "https://bsky.app/profile/realuser.bsky.social"
    assert _run_site(site, "ghost", handler)["exists"] is False


def test_telegram_boilerplate_bio_is_dropped():
    html = ('<meta property="og:title" content="Big Boss">'
            '<meta property="og:description" content="You can contact @Big_Boss right away.">')
    info = extract_personal_info(html)
    assert info.get("name") == "Big Boss"
    assert "bio" not in info


def test_telegram_nonexistent_page_is_not_found():
    site = next(s for s in __import__("routers.username_check", fromlist=["SITES"]).SITES if s["name"] == "Telegram")
    page = '<meta property="og:title" content="Telegram: Contact @ghost">'
    assert _run_site(site, "ghost", lambda request: httpx.Response(200, text=page))["exists"] is False
