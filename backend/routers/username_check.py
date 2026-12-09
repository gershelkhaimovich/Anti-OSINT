import asyncio
import secrets
import string
import html as html_lib
import re
from typing import Optional

import httpx
from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/check", tags=["Username Check"])

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,30}$")
REQUEST_TIMEOUT = 8.0
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)
MAX_HTML_BYTES = 500_000


def validate_username(username: str) -> bool:
    """Буквы, цифры, «_», «-», «.»; длина 3-30 символов."""
    return USERNAME_RE.match(username) is not None


def _site(name, url, *indicators, osint=False, api_check=False, check_url=None, api_key="id"):
    """Описание сайта для проверки.

    url — профиль, который увидит пользователь; check_url — адрес, который реально
    запрашиваем (например, публичный API), если он отличается от url.
    api_key — поле, наличие которого в JSON-ответе API означает «аккаунт есть».
    """
    return {
        "name": name,
        "url": url,
        "check_url": check_url,
        "not_found_indicators": list(indicators),
        "osint": osint,
        "api_check": api_check,
        "api_key": api_key,
    }


# osint=True — со страницы профиля пытаемся извлечь имя, bio и телефон
SITES = [
    # Разработка
    _site("GitHub", "https://github.com/{}", "Not Found", "This is not the web page you are looking for", osint=True),
    _site("GitLab", "https://gitlab.com/{}", "The page you're looking for could not be found", osint=True),
    _site("Bitbucket", "https://bitbucket.org/{}/", "Resource not found"),
    _site("CodePen", "https://codepen.io/{}", "I'm afraid you've found a page that doesn't exist", osint=True),
    _site("Docker Hub", "https://hub.docker.com/u/{}", "Page Not Found"),
    _site("Habr", "https://habr.com/ru/users/{}/", "Пользователь не найден", "Страница не найдена", osint=True),
    _site("LeetCode", "https://leetcode.com/u/{}/", "Page Not Found", "This user does not exist"),
    _site("Codeforces", "https://codeforces.com/profile/{}", "User not found"),
    _site("HackerRank", "https://www.hackerrank.com/profile/{}", "This user doesn't exist", "Page not found"),
    _site("Codecademy", "https://www.codecademy.com/profiles/{}", "This profile could not be found"),
    _site("Keybase", "https://keybase.io/{}", "User not found", "Sorry, no such user"),
    _site("itch.io", "https://{}.itch.io/", "This page doesn't exist"),
    # Соцсети и мессенджеры
    _site("VK", "https://vk.com/{}", "404 Not Found", "Данная страница не найдена", osint=True),
    _site("Telegram", "https://t.me/{}", 'you can contact <a class="tgme_username_link"', "No one is using this username yet",
          # у несуществующего ника og:title — «Telegram: Contact @ник», у существующего — имя пользователя
          'property="og:title" content="Telegram: Contact @', osint=True),
    _site("Twitter/X", "https://twitter.com/{}", "This account doesn't exist", "Page not found", osint=True),
    _site("Instagram", "https://www.instagram.com/{}/", "Sorry, this page isn't available", "Page Not Found", osint=True),
    _site("Threads", "https://www.threads.net/@{}", "Sorry, this page isn't available", osint=True),
    _site("Bluesky", "https://bsky.app/profile/{}.bsky.social", api_check=True, api_key="did",
          check_url="https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social"),
    _site("Mastodon", "https://mastodon.social/@{}", "The page you are looking for isn't here", osint=True),
    _site("Reddit", "https://www.reddit.com/user/{}", "Sorry, nobody on Reddit goes by that name", osint=True),
    _site("TikTok", "https://www.tiktok.com/@{}", "Couldn't find this account", "This account doesn't exist", osint=True),
    _site("Pikabu", "https://pikabu.ru/@{}", "Такой страницы не существует", "Пользователь не найден", osint=True),
    _site("DTF", "https://dtf.ru/u/{}", "Страница не найдена"),
    _site("VC.ru", "https://vc.ru/u/{}", "Страница не найдена"),
    _site("Tumblr", "https://{}.tumblr.com/", "There's nothing here", "Site not found"),
    _site("Pinterest", "https://www.pinterest.com/{}/", "This page is unavailable", "Page not found", osint=True),
    # Видео, музыка, стримы
    _site("YouTube", "https://www.youtube.com/@{}", "This page isn't available", "404 Not Found", osint=True),
    _site("Twitch", "https://www.twitch.tv/{}", "Sorry. Unless you've got a time machine, that content is unavailable"),
    _site("Vimeo", "https://vimeo.com/{}", "Sorry, we couldn't find that page"),
    _site("SoundCloud", "https://soundcloud.com/{}", "We can't find that user", "Sounds like someone got dropped into an unfamiliar place", osint=True),
    _site("Spotify", "https://open.spotify.com/user/{}", "Page not found", "This page doesn't exist"),
    _site("Last.fm", "https://www.last.fm/user/{}", "Page Not Found", "This user doesn't exist"),
    _site("Steam", "https://steamcommunity.com/id/{}", "The specified profile could not be found", "The specified profile is private or does not exist",
          "Steam Community :: Error", "Сообщество Steam :: Ошибка", osint=True),
    # Дизайн и фото
    _site("Dribbble", "https://dribbble.com/{}", "Whoops, that page is gone", "The page you requested doesn't exist", osint=True),
    _site("Behance", "https://www.behance.net/{}", "Oops! We can't find that page", "This profile is not available", osint=True),
    _site("DeviantArt", "https://www.deviantart.com/{}", "Llama not found", "Page not found"),
    _site("Flickr", "https://www.flickr.com/people/{}", "Page not found", "This user has been deleted"),
    _site("500px", "https://500px.com/p/{}", "Oops! This page doesn't exist", "Page not found"),
    # Блоги и публикации
    _site("Medium", "https://medium.com/@{}", "Out of nothing, something", "PAGE NOT FOUND", osint=True),
    _site("Substack", "https://substack.com/@{}", "Page not found"),
    _site("WordPress", "https://{}.wordpress.com/", "Do you want to register", "doesn&#8217;t exist"),
    _site("Blogger", "https://{}.blogspot.com/", "Sorry, the blog you were looking for does not exist"),
    _site("Goodreads", "https://www.goodreads.com/{}", "Page Not Found"),
    # Игры
    _site("Minecraft", "https://api.mojang.com/users/profiles/minecraft/{}", api_check=True),
    _site("Roblox", "https://www.roblox.com/user.aspx?username={}", "Page cannot be found or no longer exists", "User not found"),
    # Монетизация и ссылки
    _site("Patreon", "https://www.patreon.com/{}", "This page could not be found", "We couldn't find that page"),
    _site("Linktree", "https://linktr.ee/{}", "The page you’re looking for doesn’t exist", "The page you're looking for doesn't exist", osint=True),
    _site("About.me", "https://about.me/{}", "We can't find that username", "Page not found"),
    _site("Gravatar", "https://gravatar.com/{}", "Uh oh. Page not found", "Gravatar not found", osint=True),
    _site("ProductHunt", "https://www.producthunt.com/@{}", "We seem to have lost this page", "We couldn't find that user"),
]

# Заголовки, которые сайты подставляют вместо имени пользователя
_GENERIC_TITLES = {
    "instagram", "tiktok", "redirect", "x", "twitter", "telegram", "vk", "вконтакте",
    "login", "log in", "sign in", "войти", "reddit", "youtube", "medium", "pinterest",
}

# Шаблонные описания, которые сайты подставляют на любую страницу профиля
_GENERIC_BIO_RE = re.compile(
    r"you can contact @\S+ right away|if you have telegram|"
    r"войдите|log in|sign up|join .* today",
    re.IGNORECASE,
)

_PHONE_RE = re.compile(r"(?<![\d\w])\+\d{1,3}[\s\-(]*\d{2,4}[\s\-)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2,4}(?!\d)")


def _meta(html: str, prop: str) -> Optional[str]:
    """Значение <meta property|name="prop" content="..."> в любом порядке атрибутов."""
    for pattern in (
        rf'<meta[^>]*(?:property|name)=["\']{re.escape(prop)}["\'][^>]*content=["\']([^"\']*)["\']',
        rf'<meta[^>]*content=["\']([^"\']*)["\'][^>]*(?:property|name)=["\']{re.escape(prop)}["\']',
    ):
        match = re.search(pattern, html, re.IGNORECASE)
        if match:
            value = html_lib.unescape(match.group(1)).strip()
            if value:
                return value
    return None


def extract_personal_info(html: str) -> dict:
    """Извлекает публичную информацию профиля: имя, bio, аватар, телефон.

    Источники — OpenGraph-теги и <title>; телефон ищется только в видимом
    тексте и описании (не в скриптах), чтобы не ловить случайные числа.
    """
    html = html[:MAX_HTML_BYTES]
    info = {}

    name = _meta(html, "og:title")
    if not name:
        title = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
        if title:
            name = html_lib.unescape(title.group(1)).strip()
    if name:
        # «user | GitHub», «Имя — Habr» → берём первую часть
        name = re.split(r"\s+[|–—-]\s+|\s+·\s+", name)[0].strip()
        if len(name) > 2 and name.lower() not in _GENERIC_TITLES:
            info["name"] = name[:120]

    bio = _meta(html, "og:description") or _meta(html, "description")
    if bio and _GENERIC_BIO_RE.search(bio):
        bio = None
    if bio and len(bio) > 5:
        info["bio"] = bio[:200]

    avatar = _meta(html, "og:image")
    if avatar and avatar.startswith("http"):
        info["avatar"] = avatar

    visible = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.IGNORECASE | re.DOTALL)
    visible = re.sub(r"<[^>]+>", " ", visible)
    phone = _PHONE_RE.search((bio or "") + " " + visible)
    if phone:
        info["phone"] = re.sub(r"\s+", " ", phone.group(0)).strip()

    return info


UNVERIFIABLE = "Сайт отвечает «аккаунт есть» на любой ник — проверить нельзя"


def _control_username() -> str:
    """Случайный заведомо несуществующий ник: только строчные буквы и цифры,
    чтобы подходить и для адресов вида {ник}.tumblr.com."""
    alphabet = string.ascii_lowercase + string.digits
    return "zq" + "".join(secrets.choice(alphabet) for _ in range(14))


def _looks_existing(response: httpx.Response, site: dict) -> bool:
    """По ответу сайта решает, похоже ли, что профиль существует."""
    if site.get("api_check"):
        if response.status_code != 200:
            return False
        data = response.json()
        return isinstance(data, dict) and site.get("api_key", "id") in data
    if response.status_code >= 400:
        return False
    lowered = response.text.lower()
    return not any(ind.lower() in lowered for ind in site["not_found_indicators"])


async def _fetch(session: httpx.AsyncClient, site: dict, username: str) -> httpx.Response:
    url = (site.get("check_url") or site["url"]).format(username)
    return await session.get(url, follow_redirects=True, timeout=REQUEST_TIMEOUT)


async def check_site(session: httpx.AsyncClient, username: str, site: dict, with_osint: bool = True) -> dict:
    """Проверяет наличие аккаунта на одном сайте.

    Если сайт ответил «аккаунт есть», делается контрольный запрос со случайным
    несуществующим ником. Если и на него сайт отвечает «есть», значит, он не
    отличает существующие профили от несуществующих (SPA, редирект на главную и т.п.),
    и результат помечается как «не удалось проверить», а не как ложное «найдено».
    """
    url = site["url"].format(username)
    result = {"site": site["name"], "url": url, "exists": False, "status_code": None, "error": None}

    try:
        response = await _fetch(session, site, username)
        result["status_code"] = response.status_code

        if response.status_code in (401, 403, 429):
            result["error"] = "Сайт ограничил автоматические запросы"
        elif response.status_code >= 500:
            result["error"] = f"Ошибка сервера: {response.status_code}"
        elif _looks_existing(response, site):
            control = await _fetch(session, site, _control_username())
            if control.status_code in (401, 403, 429):
                result["error"] = "Сайт ограничил автоматические запросы"
            elif _looks_existing(control, site):
                result["error"] = UNVERIFIABLE
            else:
                result["exists"] = True
                if with_osint and site.get("osint") and not site.get("api_check"):
                    personal_info = extract_personal_info(response.text)
                    if personal_info:
                        result["personal_info"] = personal_info
    except httpx.TimeoutException:
        result["error"] = "Таймаут"
    except (httpx.HTTPError, ValueError) as e:
        result["error"] = type(e).__name__

    return result


async def check_all_sites(username: str, with_osint: bool = True) -> list:
    """Параллельно проверяет username на всех сайтах из SITES."""
    async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT, "Accept-Language": "ru,en;q=0.8"}) as session:
        tasks = [check_site(session, username, site, with_osint) for site in SITES]
        return await asyncio.gather(*tasks)


@router.get("/username/{username}")
async def check_username(username: str):
    """Проверяет наличие аккаунта с данным никнеймом на популярных сайтах."""
    username = username.strip()
    if not validate_username(username):
        raise HTTPException(
            status_code=400,
            detail="Некорректный формат username. Разрешены буквы, цифры, «_», «-» и «.». Длина: 3-30 символов.",
        )

    results = await check_all_sites(username)

    found = [r for r in results if r["exists"]]
    not_found = [r for r in results if not r["exists"] and not r["error"]]
    errors = [r for r in results if r["error"]]

    return {
        "username": username,
        "total_sites_checked": len(SITES),
        "found_count": len(found),
        "not_found_count": len(not_found),
        "error_count": len(errors),
        "found": found,
        "not_found": not_found,
        "errors": errors,
    }
