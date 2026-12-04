"""Web API: RSA-ключі, встановлення сесії та обмін зашифрованими повідомленнями."""
import json
import random
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import FastAPI, Header, HTTPException, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from crypto_lib import AesKey, AesService, RsaKeys, RsaService

rsa_service = RsaService()
aes_service = AesService()

# In-memory сховища
rsa_storage: dict[int, RsaKeys] = {}
sessions: dict[str, AesKey] = {}

@asynccontextmanager
async def lifespan(_: FastAPI):
    # За sequence-діаграмою: при старті сервер генерує 10 пар RSA-ключів
    rsa_storage.clear()
    for _ in range(10):
        _store_new_pair()
    yield


app = FastAPI(
    lifespan=lifespan,
    title="Secure Channel API",
    description="Лабораторна робота №6: розподілена система з шифрованим каналом (RSA + AES)",
    version="1.0.0",
)


class GeneratedKeyResponse(BaseModel):
    id: int


class EncryptedPayload(BaseModel):
    data: str  # base64


class SessionResponse(BaseModel):
    status: str
    sessionId: str


def _store_new_pair() -> int:
    key_id = len(rsa_storage) + 1
    rsa_storage[key_id] = rsa_service.generate_crypto_keys()
    return key_id


@app.post("/api/crypto-keys/generate/rsa-keys", response_model=GeneratedKeyResponse, tags=["RSA keys"],
          responses={400: {"description": "Помилка генерації ключів"}})
def generate_rsa_keys():
    """Генерує пару ключів RSA, зберігає в пам'яті та повертає її ідентифікатор."""
    try:
        return GeneratedKeyResponse(id=_store_new_pair())
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Не вдалося згенерувати ключі: {e}")


@app.get("/api/crypto-keys/rsa-public-key/{key_id}", response_class=PlainTextResponse, tags=["RSA keys"],
         responses={404: {"description": "Пару ключів не знайдено"}})
def get_public_key(key_id: int):
    """Повертає публічний ключ (base64) за ідентифікатором пари або 404."""
    keys = rsa_storage.get(key_id)
    if keys is None:
        raise HTTPException(status_code=404, detail=f"Пару ключів з id={key_id} не знайдено")
    return keys.public_key


@app.get("/api/crypto-keys/rsa-public-key", response_class=PlainTextResponse, tags=["RSA keys"])
def get_random_public_key(response: Response):
    """Повертає випадково обраний публічний ключ; id пари — у заголовку x-rsa-id."""
    key_id = random.choice(list(rsa_storage))
    response.headers["x-rsa-id"] = str(key_id)
    return rsa_storage[key_id].public_key


@app.post("/api/sessions", response_model=SessionResponse, tags=["Secure channel"],
          responses={400: {"description": "Некоректні дані"}, 404: {"description": "Пару ключів не знайдено"}})
def create_session(payload: EncryptedPayload, x_rsa_id: int = Header(...)):
    """Приймає зашифровані RSA дані {sessionId, key, iv}, розшифровує та зберігає AES-ключ сесії."""
    keys = rsa_storage.get(x_rsa_id)
    if keys is None:
        raise HTTPException(status_code=404, detail=f"Пару ключів з id={x_rsa_id} не знайдено")
    try:
        info = json.loads(rsa_service.decrypt(keys.private_key, payload.data))
        session_id = info["sessionId"]
        sessions[session_id] = AesKey(key=info["key"], iv=info["iv"])
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Некоректні дані сесії: {e}")
    return SessionResponse(status="ok", sessionId=session_id)


@app.post("/api/messages", response_model=EncryptedPayload, tags=["Secure channel"],
          responses={400: {"description": "Некоректні дані"}, 404: {"description": "Сесію не знайдено"}})
def exchange_message(payload: EncryptedPayload, x_session_id: str = Header(...)):
    """Розшифровує повідомлення AES-ключем сесії, додає час отримання, шифрує відповідь."""
    aes_key = sessions.get(x_session_id)
    if aes_key is None:
        raise HTTPException(status_code=404, detail=f"Сесію {x_session_id} не знайдено")
    try:
        text = aes_service.decrypt(aes_key, payload.data)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Не вдалося розшифрувати повідомлення: {e}")
    print(f"[server] session={x_session_id} received: {text}")
    answer = f"{text}. Received: {datetime.now():%Y-%m-%d %H:%M:%S}"
    return EncryptedPayload(data=aes_service.encrypt(aes_key, answer))
