import os
import time
import hashlib
from dataclasses import dataclass
from typing import Dict, Optional
from datetime import datetime, timedelta, timezone

import jwt
from apscheduler.schedulers.background import BackgroundScheduler

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

APP_NAME = "BookieVerse Lite"
SECRET_KEY = os.getenv("SECRET_KEY", "change-me")
JWT_ALG = "HS256"
TOKEN_TTL_MIN = 720
STARTING_BALANCE = 1000.0

def utcnow():
    return datetime.now(timezone.utc)

def sha256(s: str):
    return hashlib.sha256(s.encode()).hexdigest()

def make_token(username: str):
    payload = {
        "sub": username,
        "exp": int((utcnow() + timedelta(minutes=TOKEN_TTL_MIN)).timestamp()),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=JWT_ALG)

def decode_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[JWT_ALG])
        return payload["sub"]
    except Exception:
        raise HTTPException(401, "Invalid token")

def auth_user(authorization: Optional[str] = Header(default=None)):
    if not authorization:
        raise HTTPException(401, "Missing auth header")
    token = authorization.split(" ", 1)[1]
    return decode_token(token)

class SignupIn(BaseModel):
    username: str
    password: str

class LoginIn(BaseModel):
    username: str
    password: str

@dataclass
class User:
    username: str
    pass_hash: str
    balance: float

users: Dict[str, User] = {}

app = FastAPI(title=APP_NAME)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/", response_class=HTMLResponse)
def root():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.post("/api/auth/signup")
def signup(body: SignupIn):
    u = body.username.lower()
    if u in users:
        raise HTTPException(400, "User exists")
    users[u] = User(u, sha256(body.password), STARTING_BALANCE)
    return {"ok": True}

@app.post("/api/auth/login")
def login(body: LoginIn):
    u = body.username.lower()
    user = users.get(u)
    if not user or user.pass_hash != sha256(body.password):
        raise HTTPException(401, "Invalid login")
    return {"token": make_token(u)}

@app.get("/api/me")
def me(username: str = Depends(auth_user)):
    u = users[username]
    return {"username": u.username, "balance": u.balance}

scheduler = BackgroundScheduler()
scheduler.start()

@app.get("/api/health")
def health():
    return {"ok": True}
