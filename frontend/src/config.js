// Конфигурация API
// Для локальной разработки: создайте frontend/.env.local с REACT_APP_API_URL=http://localhost:8000
// Для продакшна на Vercel: REACT_APP_API_URL=/api (задано в vercel.json)

const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

/**
 * Достаёт понятное сообщение об ошибке из ответа FastAPI.
 * Поддерживает detail-строку, ошибки валидации (422) и blob-ответы (PDF/файлы).
 */
export async function getErrorMessage(err, fallback) {
  const response = err?.response;
  if (!response) {
    return 'Сервер недоступен. Проверьте подключение и попробуйте ещё раз.';
  }

  let data = response.data;
  if (typeof Blob !== 'undefined' && data instanceof Blob) {
    try {
      data = JSON.parse(await data.text());
    } catch {
      data = null;
    }
  }

  const detail = data?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail) && detail[0]?.msg) return detail.map((d) => d.msg).join('; ');
  return fallback;
}

/**
 * Анонимный идентификатор посетителя для менеджера личностей.
 * Хранится только в браузере; на сервере сохраняется лишь его хэш.
 * Если очистить данные сайта в браузере — доступ к сохранённым личностям пропадёт.
 */
export function getOwnerToken() {
  const KEY = 'anti-osint-owner';
  try {
    let token = localStorage.getItem(KEY);
    if (!token) {
      token = (window.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(36).slice(2)}`)
        + (window.crypto?.randomUUID?.() || Math.random().toString(36).slice(2));
      localStorage.setItem(KEY, token);
    }
    return token;
  } catch {
    // localStorage недоступен (приватный режим) — токен живёт до перезагрузки страницы
    if (!window.__antiOsintOwner) window.__antiOsintOwner = `${Date.now()}-${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
    return window.__antiOsintOwner;
  }
}

export const ownerHeaders = () => ({ 'X-Owner-Token': getOwnerToken() });

export default API_URL;
