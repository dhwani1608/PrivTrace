"""Eval fixture: a FastAPI signup service with classic personal-data leaks (fake data only)."""

import logging

import redis
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

logger = logging.getLogger("signup")
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"])
cache = redis.Redis()


class SignupRequest(BaseModel):
    name: str
    email: str
    phone: str
    password: str


def save_user(db: Session, req: SignupRequest):
    db.add(User(name=req.name, email=req.email, phone=req.phone, password=req.password))
    db.commit()
    cache.set(f"profile:{req.email}", req.phone)
    logger.info("new signup %s %s", req.email, req.phone)


@app.delete("/users/{user_id}")
def delete_user(db: Session, user_id: int):
    db.execute(text("DELETE FROM users WHERE id=:i"), {"i": user_id})
