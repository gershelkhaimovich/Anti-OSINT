"""PDF-отчёты о цифровом следе (ReportLab, кириллица через DejaVu Sans).

Отчёт собирается в памяти и сразу отдаётся клиенту — на диск ничего не пишется,
поэтому работает и в serverless-окружении (Vercel).
"""
import datetime
import io
import os
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

from core.leakcheck import LeakCheckError, fetch_breaches, risk_level
from core.passwords import strength_details
from routers.email_check import validate_email

router = APIRouter(prefix="/report", tags=["PDF Report"])

FONTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fonts")
pdfmetrics.registerFont(TTFont("DejaVu", os.path.join(FONTS_DIR, "DejaVuSans.ttf")))
pdfmetrics.registerFont(TTFont("DejaVu-Bold", os.path.join(FONTS_DIR, "DejaVuSans-Bold.ttf")))

DARK = colors.HexColor("#1a1a2e")
CYAN = colors.HexColor("#00f0ff")
MUTED = colors.HexColor("#8888aa")
GREEN = colors.HexColor("#2ecc71")
YELLOW = colors.HexColor("#f39c12")
RED = colors.HexColor("#e74c3c")
LINK = colors.HexColor("#0077cc")
RISK_COLORS = {"низкий": GREEN, "средний": YELLOW, "высокий": RED}
RATING_COLORS = {
    "отлично": GREEN, "хорошо": colors.HexColor("#00b8c4"), "удовлетворительно": YELLOW,
    "плохо": colors.HexColor("#ff6b6b"), "критично": colors.HexColor("#ff006e"),
}

# DejaVu Sans не содержит эмодзи — вырезаем их, чтобы не было «квадратиков»
_EMOJI_RE = re.compile("[\U0001F000-\U0001FAFF☀-➿️‍]+")


def _clean(text: Any) -> str:
    return _EMOJI_RE.sub("", str(text)).strip()


class ReportWriter:
    """Тонкая обёртка над canvas: заголовки секций, перенос строк и страниц."""

    LEFT = 40
    BOTTOM = 60

    def __init__(self):
        self.buffer = io.BytesIO()
        self.c = canvas.Canvas(self.buffer, pagesize=A4)
        self.c.setTitle("Digital Alibi — отчёт о цифровом следе")
        self.width, self.height = A4
        self.page = 1
        self.y = self.height - 60
        self.generated = datetime.datetime.now().strftime("%d.%m.%Y %H:%M")

    # --- страницы ---
    def _footer(self):
        c = self.c
        c.setFont("DejaVu", 8)
        c.setFillColor(colors.gray)
        c.drawString(self.LEFT, 30, f"Digital Alibi — Отчёт | Страница {self.page}")
        c.drawRightString(self.width - self.LEFT, 30, f"Сгенерировано: {self.generated}")
        c.setLineWidth(0.5)
        c.setStrokeColor(colors.lightgrey)
        c.line(self.LEFT, 40, self.width - self.LEFT, 40)

    def new_page(self):
        self._footer()
        self.c.showPage()
        self.page += 1
        self.y = self.height - 60

    def ensure_space(self, needed: float):
        if self.y - needed < self.BOTTOM:
            self.new_page()

    # --- элементы ---
    def section(self, title: str, subtitle: Optional[str] = None):
        """Начинает секцию с новой страницы с тёмной плашкой-заголовком."""
        if self.y < self.height - 60:
            self.new_page()
        c = self.c
        c.setFillColor(DARK)
        c.rect(0, self.height - 80, self.width, 80, fill=True, stroke=False)
        c.setFillColor(CYAN)
        c.setFont("DejaVu-Bold", 20)
        c.drawString(self.LEFT, self.height - 45, _clean(title))
        if subtitle:
            c.setFillColor(colors.white)
            c.setFont("DejaVu", 12)
            c.drawString(self.LEFT, self.height - 70, _clean(subtitle)[:90])
        self.y = self.height - 120

    def text(self, value: Any, size: int = 11, bold: bool = False, color=colors.black,
             indent: int = 0, gap: int = 6):
        font = "DejaVu-Bold" if bold else "DejaVu"
        max_width = self.width - 2 * self.LEFT - indent
        lines = simpleSplit(_clean(value), font, size, max_width) or [""]
        line_height = size + 5
        for line in lines:
            self.ensure_space(line_height)
            self.c.setFont(font, size)
            self.c.setFillColor(color)
            self.c.drawString(self.LEFT + indent, self.y, line)
            self.y -= line_height
        self.y -= gap

    def bullet(self, value: Any, color=colors.black, size: int = 11):
        self.text(f"• {_clean(value)}", size=size, color=color, indent=20, gap=3)

    def heading(self, value: str):
        self.y -= 6
        self.ensure_space(40)
        self.text(value, size=13, bold=True, gap=8)

    def finish(self) -> io.BytesIO:
        self._footer()
        self.c.save()
        self.buffer.seek(0)
        return self.buffer


def _pdf_response(buffer: io.BytesIO, filename: str) -> StreamingResponse:
    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _breach_lines(pdf: ReportWriter, breaches: list):
    for breach in breaches:
        if isinstance(breach, dict):
            name = breach.get("name", "Неизвестно")
            date = breach.get("date")
            pdf.bullet(f"{name}  (дата: {date})" if date else name)
        else:
            pdf.bullet(breach)


GENERAL_RECOMMENDATIONS = [
    "Используйте менеджер паролей (Bitwarden, KeePass, 1Password)",
    "Включите двухфакторную аутентификацию (2FA) на всех критичных сервисах",
    "Используйте разные никнеймы для разных платформ",
    "Рассмотрите использование одноразовых email-адресов для регистрации",
    "Регулярно проверяйте свои email на утечки данных",
    "Очищайте EXIF-метаданные перед публикацией фотографий",
    "Используйте фейковые данные при регистрации на сомнительных сайтах",
    "Не используйте один пароль на нескольких сайтах",
    "Проверяйте настройки приватности своих аккаунтов в соцсетях",
    "Используйте VPN или Tor для анонимного сёрфинга",
]


# ===================== ПРОСТОЙ ОТЧЁТ ПО EMAIL =====================

class EmailReportRequest(BaseModel):
    email: str


@router.post("/generate")
async def generate_report(data: EmailReportRequest):
    email = data.email.strip()
    if not validate_email(email):
        raise HTTPException(status_code=400, detail="Некорректный формат email")
    try:
        sources = await fetch_breaches(email)
    except LeakCheckError as e:
        raise HTTPException(status_code=503, detail=str(e)) from e

    risk = risk_level(len(sources))
    pdf = ReportWriter()
    pdf.section("Digital Alibi — отчёт о цифровом следе", f"Сгенерировано: {pdf.generated}")
    pdf.text(f"Проверяемый email: {email}", size=13, bold=True)
    pdf.text(f"Уровень риска: {risk.upper()}", size=15, bold=True, color=RISK_COLORS[risk])
    pdf.text(f"Найдено утечек: {len(sources)}", size=12)

    if sources:
        pdf.heading("Затронутые базы данных:")
        _breach_lines(pdf, sources)
    else:
        pdf.text("✓ Email не найден ни в одной известной утечке", size=12, color=GREEN)

    pdf.heading("Рекомендации:")
    for tip in GENERAL_RECOMMENDATIONS[:5]:
        pdf.bullet(tip)

    return _pdf_response(pdf.finish(), f"report_{re.sub(r'[^A-Za-z0-9._-]', '_', email)}.pdf")


# ===================== КОМПЛЕКСНЫЙ ОТЧЁТ =====================

class ComprehensiveReportRequest(BaseModel):
    email: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    privacy_score: Optional[Dict[str, Any]] = None
    email_breaches: Optional[List[Any]] = None
    username_sites: Optional[List[Dict[str, Any]]] = None


def _title_page(pdf: ReportWriter, data: ComprehensiveReportRequest):
    c, width, height = pdf.c, pdf.width, pdf.height
    c.setFillColor(DARK)
    c.rect(0, 0, width, height, fill=True, stroke=False)
    c.setFillColor(CYAN)
    c.setFont("DejaVu-Bold", 32)
    c.drawString(60, height - 180, "DIGITAL ALIBI")
    c.setFillColor(colors.white)
    c.setFont("DejaVu-Bold", 22)
    c.drawString(60, height - 230, "Комплексный отчёт о цифровом следе")
    c.setFont("DejaVu", 14)
    c.setFillColor(MUTED)
    c.drawString(60, height - 270, f"Дата генерации: {pdf.generated}")

    c.setFont("DejaVu", 12)
    c.setFillColor(colors.white)
    y = height - 330
    for label, value in (("Email", data.email), ("Username", data.username)):
        if value:
            c.drawString(60, y, _clean(f"{label}: {value}")[:80])
            y -= 25
    if data.password:
        c.drawString(60, y, "Пароль: •••••••• (анализ выполнен, сам пароль в отчёт не попадает)")

    c.setFont("DejaVu", 10)
    c.setFillColor(colors.HexColor("#00ff88"))
    c.drawString(60, 100, "Anti-OSINT Instrument")
    c.setFillColor(MUTED)
    c.drawString(60, 75, "Данный отчёт создан в образовательных целях.")
    c.showPage()
    pdf.page += 1


def _email_section(pdf: ReportWriter, data: ComprehensiveReportRequest):
    pdf.section("1. Анализ Email", f"Проверяемый email: {data.email}")
    if data.email_breaches is None:
        pdf.text("Данные об утечках не предоставлены", size=12, color=colors.gray)
        return
    count = len(data.email_breaches)
    risk = risk_level(count)
    pdf.text(f"Уровень риска: {risk.upper()}", size=16, bold=True, color=RISK_COLORS[risk])
    pdf.text(f"Найдено утечек: {count}", size=13)
    if count:
        pdf.heading("Затронутые базы данных:")
        _breach_lines(pdf, data.email_breaches)
    else:
        pdf.text("✓ Email не найден ни в одной известной утечке", size=13, color=GREEN)


def _username_section(pdf: ReportWriter, data: ComprehensiveReportRequest):
    pdf.section("2. Анализ Username", f"Проверяемый никнейм: {data.username}")
    if data.username_sites is None:
        pdf.text("Данные о проверке username не предоставлены", size=12, color=colors.gray)
        return
    found = [s for s in data.username_sites if s.get("exists")]
    pdf.text(f"Найдено на {len(found)} из {len(data.username_sites)} проверенных платформ", size=14, bold=True)
    if not found:
        pdf.text("✓ Аккаунты с таким никнеймом не обнаружены", size=13, color=GREEN)
        return

    pdf.heading("Обнаруженные аккаунты:")
    for site in found:
        pdf.text(site.get("site", "Неизвестно"), size=11, bold=True, indent=20, gap=0)
        pdf.text(site.get("url", ""), size=9, color=LINK, indent=20, gap=2)
        info = site.get("personal_info") or {}
        for key, label in (("name", "Имя"), ("phone", "Телефон"), ("bio", "Описание")):
            if info.get(key):
                pdf.text(f"{label}: {info[key]}", size=9, color=colors.HexColor("#444444"), indent=32, gap=0)
        pdf.y -= 6


def _password_section(pdf: ReportWriter, data: ComprehensiveReportRequest):
    pwd_details = (data.privacy_score or {}).get("details", {}).get("password")
    if not data.password and not pwd_details:
        pdf.section("3. Анализ пароля")
        pdf.text("Пароль не был предоставлен для анализа", size=12, color=colors.gray)
        return

    if not data.password:
        pdf.section("3. Анализ пароля")
        pdf.text(f"Длина пароля: {pwd_details.get('password_length', 'N/A')} символов", size=12)
        pdf.text(f"Найден в утечках: {pwd_details.get('pwned_count', 0)} раз", size=12)
        return

    info = strength_details(data.password)
    pdf.section("3. Анализ пароля", f"Длина: {info['length']} символов, оценка: {info['score']}/100")
    pdf.text(f"Надёжность: {info['strength'].upper()}", size=15, bold=True,
             color=GREEN if info["score"] >= 60 else YELLOW if info["score"] >= 40 else RED)
    pdf.text(f"Энтропия: ~{info['entropy_bits']} бит", size=11)
    if pwd_details and "pwned_count" in pwd_details:
        pwned = pwd_details["pwned_count"]
        pdf.text(f"Найден в утечках (HIBP): {pwned} раз", size=12, bold=bool(pwned),
                 color=RED if pwned else GREEN)

    pdf.heading("Найденные проблемы:")
    if info["issues"]:
        for issue in info["issues"]:
            pdf.bullet(issue, color=RED)
    else:
        pdf.text("✓ Пароль соответствует всем критериям надёжности", color=GREEN, indent=20)

    if info["suggestions"]:
        pdf.heading("Рекомендации по паролю:")
        for suggestion in info["suggestions"]:
            pdf.bullet(suggestion)


def _score_section(pdf: ReportWriter, score: dict):
    score_val = score.get("score", 0)
    rating = score.get("rating", "неизвестно")
    pdf.section("4. Общий рейтинг приватности", f"Рейтинг: {score_val} / 100")
    pdf.text(f"Оценка: {rating.upper()}", size=18, bold=True, color=RATING_COLORS.get(rating, MUTED))
    pdf.text(f"Общий штраф: {score.get('total_penalty', 0)} баллов", size=12)

    details = score.get("details") or {}
    if details:
        pdf.heading("Детализация по категориям:")
        if "email" in details:
            d = details["email"]
            pdf.bullet(f"Email: {d.get('breach_count', 0)} утечек, штраф: -{d.get('breach_penalty', 0)}")
        if "username" in details:
            d = details["username"]
            sites = d.get("found_on_sites", d.get("spread_count", 0))
            pdf.bullet(f"Username: найден на {sites} сайтах, штраф: -{d.get('spread_penalty', 0)}")
        if "password" in details:
            d = details["password"]
            pdf.bullet(f"Пароль: найден в {d.get('pwned_count', 0)} утечках, "
                       f"штраф: -{d.get('total_password_penalty', 0)}")

    recommendations = score.get("recommendations") or []
    if recommendations:
        pdf.heading("Персональные рекомендации:")
        for rec in recommendations:
            pdf.bullet(rec)


@router.post("/comprehensive")
async def generate_comprehensive_report(data: ComprehensiveReportRequest):
    """Комплексный PDF: email и утечки, username и найденные аккаунты, пароль, Privacy Score."""
    pdf = ReportWriter()
    _title_page(pdf, data)
    if data.email:
        _email_section(pdf, data)
    if data.username:
        _username_section(pdf, data)
    _password_section(pdf, data)
    if data.privacy_score:
        _score_section(pdf, data.privacy_score)

    pdf.section("Общие рекомендации")
    for rec in GENERAL_RECOMMENDATIONS:
        pdf.bullet(rec)
    pdf.y -= 20
    pdf.ensure_space(50)
    pdf.c.setStrokeColor(colors.lightgrey)
    pdf.c.line(pdf.LEFT, pdf.y, pdf.width - pdf.LEFT, pdf.y)
    pdf.y -= 20
    pdf.text("Данный отчёт создан инструментом Digital Alibi (Anti-OSINT). Все данные получены из "
             "открытых источников и предоставлены исключительно в образовательных целях.",
             size=9, color=colors.gray)

    return _pdf_response(pdf.finish(), "digital_alibi_report.pdf")
