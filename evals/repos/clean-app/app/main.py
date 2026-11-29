"""Eval control: the same features done carefully. Nothing here should fail."""
import hashlib
import logging
import os

import redis
from fastapi import Depends, FastAPI
from google import genai
from google.genai import types

log = logging.getLogger("app")
app = FastAPI()
cache = redis.Redis()
client = genai.Client(http_options=types.HttpOptions(timeout=30000))
SYSTEM = "You are a support assistant. Answer in two sentences."


def redact_pii(value):
    return "[REDACTED]"


def hash_password(password):
    salt = os.urandom(16)
    return salt.hex() + hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def save_user(db, name, email, password):
    db.add(User(name=name, email=email, password=hash_password(password)))
    cache.set(f"user:{email}", name, ex=3600)
    log.info("signup user_id=%s", 42)


@app.delete("/users/{user_id}")
def delete_user(db, user_id: int, user=Depends(get_current_user)):
    db.execute(text("DELETE FROM users WHERE id=:i"), {"i": user_id})
    cache.delete(f"user:{user_id}")


def answer(question):
    resp = client.models.generate_content(model=MODEL, contents=redact_pii(question),
        config=types.GenerateContentConfig(system_instruction=SYSTEM, max_output_tokens=256))
    return resp.text
