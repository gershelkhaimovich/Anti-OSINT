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

export default API_URL;
