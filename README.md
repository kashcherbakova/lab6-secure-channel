# Лабораторна робота №6 — розподілена система з шифрованим каналом

Сервер (FastAPI Web API) + консольний клієнт, що обмінюються повідомленнями через канал,
встановлений за допомогою RSA (обмін ключем) та AES (шифрування повідомлень).

## Структура
- `crypto_lib/` — спільна бібліотека: `RsaService`, `AesService` (використовується сервером і клієнтом)
- `server/` — Web API, сховище ключів і сесій у пам'яті, OpenAPI (`/docs`, `/openapi.json`)
- `client/` — консольний додаток
- `tests/` — юніт-тести RSA/AES та інтеграційний тест API
- `Dockerfile`, `.github/workflows/ci.yml` — контейнеризація та CI

## Запуск
```
pip install -r requirements.txt
pytest -v
uvicorn server.main:app --port 8000      # або: docker build -t secure-channel-api . && docker run -p 8000:8000 secure-channel-api
python -m client
```

## Ендпоінти
| Метод | Шлях | Опис |
|---|---|---|
| POST | /api/crypto-keys/generate/rsa-keys | генерує пару RSA, повертає `{id}` |
| GET | /api/crypto-keys/rsa-public-key/{id} | публічний ключ (base64) або 404 |
| GET | /api/crypto-keys/rsa-public-key | випадковий публічний ключ, id у заголовку `x-rsa-id` |
| POST | /api/sessions | заголовок `x-rsa-id`, тіло — RSA-зашифровані `{sessionId, key, iv}` |
| POST | /api/messages | заголовок `x-session-id`, тіло — AES-зашифроване повідомлення; відповідь теж зашифрована |
