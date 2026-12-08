import { getErrorMessage } from './config';

describe('getErrorMessage', () => {
  test('возвращает detail-строку от FastAPI', async () => {
    const err = { response: { data: { detail: 'Некорректный формат email' } } };
    expect(await getErrorMessage(err, 'fallback')).toBe('Некорректный формат email');
  });

  test('склеивает ошибки валидации 422', async () => {
    const err = { response: { data: { detail: [{ msg: 'a' }, { msg: 'b' }] } } };
    expect(await getErrorMessage(err, 'fallback')).toBe('a; b');
  });

  test('сообщает о недоступном сервере, если ответа нет', async () => {
    expect(await getErrorMessage(new Error('Network Error'), 'fallback')).toMatch(/Сервер недоступен/);
  });

  test('использует запасное сообщение', async () => {
    const err = { response: { data: {} } };
    expect(await getErrorMessage(err, 'fallback')).toBe('fallback');
  });
});
