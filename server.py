import os, json, sqlite3, hmac, hashlib, urllib.parse, time
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE = Path(__file__).parent
DB = BASE / "neuro_garant.db"
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
DEV_MODE = os.getenv("DEV_MODE", "1") == "1"

app = FastAPI(title="TRADE PLAZA API")
app.mount("/static", StaticFiles(directory=BASE / "webapp"), name="static")

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS deals(
            id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id TEXT NOT NULL,
            title TEXT NOT NULL, amount REAL NOT NULL, currency TEXT NOT NULL DEFAULT 'EUR',
            counterparty TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'Черновик',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS appeals(
            id INTEGER PRIMARY KEY AUTOINCREMENT, deal_id INTEGER NOT NULL,
            owner_id TEXT NOT NULL, message TEXT NOT NULL, status TEXT DEFAULT 'Открыто',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )""")
init_db()

def verify_init_data(init_data: str):
    if DEV_MODE and not init_data:
        return {"id": 10001, "first_name": "Тестовый пользователь", "username": "demo_user"}
    if not BOT_TOKEN or not init_data:
        raise HTTPException(401, "Не удалось проверить Telegram-пользователя")
    try:
        pairs = dict(urllib.parse.parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash")
        auth_date = int(pairs.get("auth_date", "0"))
        if time.time() - auth_date > 86400:
            raise ValueError("старые данные")
        data_check = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
        secret = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
        expected = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, received_hash):
            raise ValueError("неверная подпись")
        user = json.loads(pairs["user"])
        return user
    except Exception:
        raise HTTPException(401, "Проверка Telegram initData не пройдена")

async def current_user(request: Request):
    init_data = request.headers.get("X-Telegram-Init-Data", "")
    return verify_init_data(init_data)

@app.get("/")
async def home():
    return FileResponse(BASE / "webapp" / "index.html")

@app.get("/api/me")
async def me(request: Request):
    user = await current_user(request)
    uid = str(user["id"])
    with db() as con:
        deals = con.execute("SELECT COUNT(*) n FROM deals WHERE owner_id=?", (uid,)).fetchone()["n"]
    return {"id": uid, "name": user.get("first_name", "Пользователь"), "username": user.get("username", ""), "deals_count": deals, "demo": DEV_MODE}

@app.get("/api/deals")
async def get_deals(request: Request):
    user = await current_user(request)
    with db() as con:
        rows = con.execute("SELECT * FROM deals WHERE owner_id=? ORDER BY id DESC", (str(user["id"]),)).fetchall()
    return [dict(r) for r in rows]

class DealIn(BaseModel):
    title: str = Field(min_length=3, max_length=90)
    amount: float = Field(gt=0, le=100000)
    counterparty: str = Field(default="", max_length=80)

@app.post("/api/deals")
async def create_deal(payload: DealIn, request: Request):
    user = await current_user(request)
    with db() as con:
        cur = con.execute(
            "INSERT INTO deals(owner_id,title,amount,counterparty,status) VALUES(?,?,?,?,?)",
            (str(user["id"]), payload.title, payload.amount, payload.counterparty, "Ожидает подтверждения")
        )
        deal_id = cur.lastrowid
    return {"ok": True, "id": deal_id, "message": "Демо-сделка создана"}

class AppealIn(BaseModel):
    deal_id: int
    message: str = Field(min_length=5, max_length=600)

@app.post("/api/appeals")
async def create_appeal(payload: AppealIn, request: Request):
    user = await current_user(request)
    with db() as con:
        exists = con.execute("SELECT id FROM deals WHERE id=? AND owner_id=?", (payload.deal_id, str(user["id"]))).fetchone()
        if not exists:
            raise HTTPException(404, "Сделка не найдена")
        con.execute("INSERT INTO appeals(deal_id,owner_id,message) VALUES(?,?,?)",
                    (payload.deal_id, str(user["id"]), payload.message))
    return {"ok": True, "message": "Обращение зарегистрировано в демо-режиме"}
