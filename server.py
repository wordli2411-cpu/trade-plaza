import os, json, sqlite3, hmac, hashlib, urllib.parse, time
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE = Path(__file__).parent
DB = Path(os.getenv('DATABASE_PATH', str(BASE / 'neuro_garant.db')))
BOT_TOKEN = os.getenv('BOT_TOKEN', '')
DEV_MODE = os.getenv('DEV_MODE', '0') == '1'
ADMIN_IDS = {x.strip() for x in os.getenv('ADMIN_IDS', '').split(',') if x.strip()}
app = FastAPI(title='TRADE PLAZA API', version='2.0.0')
app.mount('/static', StaticFiles(directory=BASE / 'webapp'), name='static')


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    return con


def init_db():
    with db() as con:
        con.executescript('''
        CREATE TABLE IF NOT EXISTS users (
          telegram_id TEXT PRIMARY KEY, first_name TEXT NOT NULL DEFAULT '',
          username TEXT NOT NULL DEFAULT '', bio TEXT NOT NULL DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS listings (
          id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id TEXT NOT NULL,
          title TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL,
          price REAL NOT NULL CHECK(price >= 0), currency TEXT NOT NULL DEFAULT 'EUR',
          status TEXT NOT NULL DEFAULT 'active', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(owner_id) REFERENCES users(telegram_id)
        );
        CREATE TABLE IF NOT EXISTS orders (
          id INTEGER PRIMARY KEY AUTOINCREMENT, listing_id INTEGER NOT NULL,
          buyer_id TEXT NOT NULL, seller_id TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'new', note TEXT NOT NULL DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(listing_id) REFERENCES listings(id),
          FOREIGN KEY(buyer_id) REFERENCES users(telegram_id),
          FOREIGN KEY(seller_id) REFERENCES users(telegram_id)
        );
        CREATE INDEX IF NOT EXISTS idx_listings_status_category ON listings(status, category);
        CREATE INDEX IF NOT EXISTS idx_orders_buyer ON orders(buyer_id);
        CREATE INDEX IF NOT EXISTS idx_orders_seller ON orders(seller_id);
        ''')

init_db()


def verify_init_data(init_data: str):
    if DEV_MODE and not init_data:
        return {'id': 10001, 'first_name': 'Тестовый пользователь', 'username': 'demo_user'}
    if not BOT_TOKEN or not init_data:
        raise HTTPException(401, 'Откройте приложение через Telegram')
    try:
        pairs = dict(urllib.parse.parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop('hash')
        auth_date = int(pairs.get('auth_date', '0'))
        if auth_date > time.time() + 60 or time.time() - auth_date > 86400:
            raise ValueError('expired initData')
        check = '\n'.join(f'{k}={v}' for k, v in sorted(pairs.items()))
        secret = hmac.new(b'WebAppData', BOT_TOKEN.encode(), hashlib.sha256).digest()
        expected = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, received_hash):
            raise ValueError('bad signature')
        user = json.loads(pairs['user'])
        if not user.get('id'):
            raise ValueError('missing user')
        return user
    except Exception:
        raise HTTPException(401, 'Проверка Telegram initData не пройдена')


async def current_user(request: Request):
    user = verify_init_data(request.headers.get('X-Telegram-Init-Data', ''))
    uid = str(user['id'])
    with db() as con:
        con.execute('''INSERT INTO users(telegram_id, first_name, username)
          VALUES(?,?,?) ON CONFLICT(telegram_id) DO UPDATE SET
          first_name=excluded.first_name, username=excluded.username''',
          (uid, user.get('first_name', 'Пользователь'), user.get('username', '')))
    return user


def is_admin(uid: str):
    return uid in ADMIN_IDS


@app.get('/')
async def home():
    return FileResponse(BASE / 'webapp' / 'index.html')

@app.get('/api/me')
async def me(request: Request):
    user = await current_user(request); uid = str(user['id'])
    with db() as con:
        profile = con.execute('SELECT * FROM users WHERE telegram_id=?', (uid,)).fetchone()
        listings = con.execute("SELECT COUNT(*) n FROM listings WHERE owner_id=? AND status='active'", (uid,)).fetchone()['n']
        orders = con.execute('SELECT COUNT(*) n FROM orders WHERE buyer_id=? OR seller_id=?', (uid, uid)).fetchone()['n']
    return {**dict(profile), 'is_admin': is_admin(uid), 'listings_count': listings, 'orders_count': orders, 'demo': DEV_MODE}

class ProfileIn(BaseModel):
    bio: str = Field(default='', max_length=300)

@app.patch('/api/me')
async def update_me(payload: ProfileIn, request: Request):
    user = await current_user(request); uid = str(user['id'])
    with db() as con:
        con.execute('UPDATE users SET bio=? WHERE telegram_id=?', (payload.bio.strip(), uid))
    return {'ok': True}

@app.get('/api/listings')
async def get_listings(request: Request, q: str = '', category: str = 'Все'):
    await current_user(request)
    sql = "SELECT l.*, u.first_name AS seller_name, u.username AS seller_username FROM listings l JOIN users u ON u.telegram_id=l.owner_id WHERE l.status='active'"
    args = []
    if q.strip():
        term = '%' + q.strip()[:80] + '%'
        sql += ' AND (l.title LIKE ? OR l.description LIKE ?)'; args += [term, term]
    if category and category != 'Все': sql += ' AND l.category=?'; args.append(category)
    sql += ' ORDER BY l.id DESC LIMIT 100'
    with db() as con: rows = con.execute(sql, args).fetchall()
    return [dict(r) for r in rows]

@app.get('/api/my/listings')
async def my_listings(request: Request):
    user = await current_user(request)
    with db() as con:
        rows = con.execute('SELECT * FROM listings WHERE owner_id=? ORDER BY id DESC', (str(user['id']),)).fetchall()
    return [dict(r) for r in rows]

class ListingIn(BaseModel):
    title: str = Field(min_length=3, max_length=80)
    description: str = Field(min_length=5, max_length=1200)
    category: str = Field(min_length=2, max_length=40)
    price: float = Field(ge=0, le=1000000)

@app.post('/api/listings')
async def create_listing(payload: ListingIn, request: Request):
    user = await current_user(request)
    with db() as con:
        cur = con.execute('INSERT INTO listings(owner_id,title,description,category,price) VALUES(?,?,?,?,?)',
          (str(user['id']), payload.title.strip(), payload.description.strip(), payload.category.strip(), payload.price))
    return {'ok': True, 'id': cur.lastrowid}

@app.patch('/api/listings/{listing_id}')
async def edit_listing(listing_id: int, payload: ListingIn, request: Request):
    user = await current_user(request); uid = str(user['id'])
    with db() as con:
        cur = con.execute('''UPDATE listings SET title=?,description=?,category=?,price=?,updated_at=CURRENT_TIMESTAMP
          WHERE id=? AND owner_id=? AND status!='deleted' ''',
          (payload.title.strip(), payload.description.strip(), payload.category.strip(), payload.price, listing_id, uid))
        if not cur.rowcount: raise HTTPException(404, 'Объявление не найдено')
    return {'ok': True}

@app.delete('/api/listings/{listing_id}')
async def delete_listing(listing_id: int, request: Request):
    user = await current_user(request)
    with db() as con:
        cur = con.execute("UPDATE listings SET status='deleted',updated_at=CURRENT_TIMESTAMP WHERE id=? AND owner_id=?", (listing_id, str(user['id'])))
        if not cur.rowcount: raise HTTPException(404, 'Объявление не найдено')
    return {'ok': True}

@app.post('/api/orders/{listing_id}')
async def create_order(listing_id: int, request: Request):
    user = await current_user(request); uid = str(user['id'])
    with db() as con:
        listing = con.execute("SELECT * FROM listings WHERE id=? AND status='active'", (listing_id,)).fetchone()
        if not listing: raise HTTPException(404, 'Объявление недоступно')
        if listing['owner_id'] == uid: raise HTTPException(400, 'Нельзя заказать собственное объявление')
        cur = con.execute('INSERT INTO orders(listing_id,buyer_id,seller_id) VALUES(?,?,?)', (listing_id, uid, listing['owner_id']))
    return {'ok': True, 'id': cur.lastrowid, 'message': 'Заявка создана. Оплата в приложении не проводится.'}

@app.get('/api/orders')
async def get_orders(request: Request):
    user = await current_user(request); uid = str(user['id'])
    with db() as con:
        rows = con.execute('''SELECT o.*, l.title AS listing_title, l.price, l.currency,
          b.first_name AS buyer_name, s.first_name AS seller_name
          FROM orders o JOIN listings l ON l.id=o.listing_id
          JOIN users b ON b.telegram_id=o.buyer_id JOIN users s ON s.telegram_id=o.seller_id
          WHERE o.buyer_id=? OR o.seller_id=? ORDER BY o.id DESC''', (uid, uid)).fetchall()
    return [dict(r) for r in rows]

class OrderStatusIn(BaseModel):
    status: str

@app.patch('/api/orders/{order_id}')
async def update_order(order_id: int, payload: OrderStatusIn, request: Request):
    user = await current_user(request); uid = str(user['id'])
    allowed = {'new', 'accepted', 'in_progress', 'completed', 'cancelled'}
    if payload.status not in allowed: raise HTTPException(400, 'Недопустимый статус')
    with db() as con:
        order = con.execute('SELECT * FROM orders WHERE id=?', (order_id,)).fetchone()
        if not order: raise HTTPException(404, 'Заявка не найдена')
        if uid not in (order['buyer_id'], order['seller_id']) and not is_admin(uid): raise HTTPException(403, 'Нет доступа')
        if payload.status == 'accepted' and uid != order['seller_id'] and not is_admin(uid): raise HTTPException(403, 'Принять заявку может продавец')
        if payload.status == 'completed' and uid != order['buyer_id'] and not is_admin(uid): raise HTTPException(403, 'Завершить заявку может покупатель')
        con.execute('UPDATE orders SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?', (payload.status, order_id))
    return {'ok': True}

@app.get('/api/admin/summary')
async def admin_summary(request: Request):
    user = await current_user(request)
    if not is_admin(str(user['id'])): raise HTTPException(403, 'Только для администратора')
    with db() as con:
        return {'users': con.execute('SELECT COUNT(*) n FROM users').fetchone()['n'],
                'listings': con.execute("SELECT COUNT(*) n FROM listings WHERE status='active'").fetchone()['n'],
                'orders': con.execute('SELECT COUNT(*) n FROM orders').fetchone()['n']}

@app.get('/api/admin/listings')
async def admin_listings(request: Request):
    user = await current_user(request)
    if not is_admin(str(user['id'])): raise HTTPException(403, 'Только для администратора')
    with db() as con:
        rows = con.execute('''SELECT l.*,u.first_name AS seller_name FROM listings l JOIN users u ON u.telegram_id=l.owner_id
          WHERE l.status!='deleted' ORDER BY l.id DESC LIMIT 200''').fetchall()
    return [dict(r) for r in rows]

@app.patch('/api/admin/listings/{listing_id}/hide')
async def admin_hide_listing(listing_id: int, request: Request):
    user = await current_user(request)
    if not is_admin(str(user['id'])): raise HTTPException(403, 'Только для администратора')
    with db() as con:
        cur = con.execute("UPDATE listings SET status='hidden',updated_at=CURRENT_TIMESTAMP WHERE id=?", (listing_id,))
        if not cur.rowcount: raise HTTPException(404, 'Объявление не найдено')
    return {'ok': True}
