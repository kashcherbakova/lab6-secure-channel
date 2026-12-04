"""Інтеграційний тест: повний сценарій із sequence-діаграми через TestClient."""
import json
import uuid

from fastapi.testclient import TestClient

from crypto_lib import AesService, RsaService
from server.main import app

rsa, aes = RsaService(), AesService()


def test_rsa_endpoints():
    with TestClient(app) as c:
        new_id = c.post("/api/crypto-keys/generate/rsa-keys").json()["id"]
        assert new_id == 11  # 10 пар створено при старті
        assert c.get(f"/api/crypto-keys/rsa-public-key/{new_id}").status_code == 200
        assert c.get("/api/crypto-keys/rsa-public-key/9999").status_code == 404


def test_full_secure_exchange():
    with TestClient(app) as c:
        r = c.get("/api/crypto-keys/rsa-public-key")
        pub, rsa_id = r.text, r.headers["x-rsa-id"]
        key, sid = aes.generate_secret_key(), str(uuid.uuid4())
        secret = rsa.encrypt(pub, json.dumps({"sessionId": sid, "key": key.key, "iv": key.iv}))
        assert c.post("/api/sessions", headers={"x-rsa-id": rsa_id}, json={"data": secret}).status_code == 200

        r = c.post("/api/messages", headers={"x-session-id": sid}, json={"data": aes.encrypt(key, "Hello")})
        answer = aes.decrypt(key, r.json()["data"])
        assert answer.startswith("Hello. Received: ")

        assert c.post("/api/messages", headers={"x-session-id": "nope"}, json={"data": "x"}).status_code == 404
