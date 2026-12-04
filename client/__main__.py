"""Консольний клієнт: встановлює захищений канал із сервером і обмінюється повідомленнями."""
import json
import os
import sys
import uuid

import httpx

from crypto_lib import AesService, RsaService

BASE_URL = os.environ.get("SERVER_URL", "http://localhost:8000")

rsa_service = RsaService()
aes_service = AesService()


def open_session(http: httpx.Client):
    # a. Отримати публічний ключ сервера та id пари (x-rsa-id)
    r = http.get("/api/crypto-keys/rsa-public-key")
    r.raise_for_status()
    public_key, rsa_id = r.text, r.headers["x-rsa-id"]
    print(f"  [1] Отримано публічний RSA-ключ, x-rsa-id = {rsa_id}")

    # b, c. Створити AES-ключ + IV та номер сесії
    aes_key = aes_service.generate_secret_key()
    session_id = str(uuid.uuid4())
    print(f"  [2] Згенеровано AES-ключ та IV, x-session-id = {session_id}")

    # d. Зашифрувати дані для симетричного каналу публічним ключем і відправити
    secret = json.dumps({"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv})
    r = http.post("/api/sessions", headers={"x-rsa-id": rsa_id},
                  json={"data": rsa_service.encrypt(public_key, secret)})
    r.raise_for_status()
    print(f"  [3] Сервер підтвердив збереження ключа сесії: {r.json()['status']}")
    return session_id, aes_key


def send_message(http: httpx.Client, session_id: str, aes_key, text: str) -> str:
    # f. Зашифрувати повідомлення AES та відправити
    cipher = aes_service.encrypt(aes_key, text)
    print(f"  [4] Зашифроване повідомлення: {cipher}")
    r = http.post("/api/messages", headers={"x-session-id": session_id}, json={"data": cipher})
    r.raise_for_status()
    print(f"  [5] Зашифрована відповідь:    {r.json()['data']}")
    # h. Розшифрувати відповідь
    return aes_service.decrypt(aes_key, r.json()["data"])


def main() -> None:
    print(f"Secure channel client. Сервер: {BASE_URL}. Для виходу введіть 'exit'.")
    with httpx.Client(base_url=BASE_URL, timeout=10) as http:
        while True:
            try:
                text = input("\nВведіть повідомлення: ").strip()
            except EOFError:
                break
            if text.lower() in ("exit", "quit"):
                break
            if not text:
                continue
            try:
                session_id, aes_key = open_session(http)
                answer = send_message(http, session_id, aes_key, text)
            except httpx.HTTPError as e:
                print(f"Помилка зв'язку з сервером: {e}", file=sys.stderr)
                continue
            print(f"Відповідь сервера: {answer}")
            print(f"Номер сесії: {session_id}")


if __name__ == "__main__":
    main()
