
import os
import json
import sqlite3
import hmac
import hashlib
import urllib.parse
import time
import base64
import secrets
import re
import binascii
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE = Path(__file__).parent
DB = Path(os.getenv('DATABASE_PATH', str(BASE / 'neuro_garant.db')))
BOT_TOKEN = os.getenv('BOT_TOKEN', '')
DEV_MODE = os.getenv('DEV_MODE', '0') == '1'
ADMIN_IDS = {
    x.strip()
    for x in os.getenv('ADMIN_IDS', '').split(',')
    if x.strip()
}

app = FastAPI(title='TRADE PLAZA API', version='2.0.0')

WEBAPP = BASE / 'webapp'
WEBAPP.mkdir(parents=True, exist_ok=True)

UPLOADS = WEBAPP / 'uploads'
UPLOADS.mkdir(parents=True, exist_ok=True)

app.mount('/static', StaticFiles(directory=WEBAPP), name='static')


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    return con


def init_db():
    with db() as con:
        con.executescript('''
        CREATE TABLE IF NOT EXISTS users (
          telegram_id TEXT PRIMARY KEY,
          first_name TEXT NOT NULL DEFAULT '',
          username TEXT NOT NULL DEFAULT '',
          bio TEXT NOT NULL DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS listings (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          owner_id TEXT NOT NULL,
          title TEXT NOT NULL,
          description TEXT NOT NULL,
          category TEXT NOT NULL,
          price REAL NOT NULL CHECK(price >= 0),
          currency TEXT NOT NULL DEFAULT 'EUR',
          status TEXT NOT NULL DEFAULT 'active',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(owner_id) REFERENCES users(telegram_id)
        );

        CREATE TABLE IF NOT EXISTS orders (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          listing_id INTEGER NOT NULL,
          buyer_id TEXT NOT NULL,
          seller_id TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'new',
          note TEXT NOT NULL DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(listing_id) REFERENCES listings(id),
          FOREIGN KEY(buyer_id) REFERENCES users(telegram_id),
          FOREIGN KEY(seller_id) REFERENCES users(telegram_id)
        );

        CREATE INDEX IF NOT EXISTS idx_listings_status_category
        ON listings(status, category);

        CREATE INDEX IF NOT EXISTS idx_orders_buyer
        ON orders(buyer_id);

        CREATE INDEX IF NOT EXISTS idx_orders_seller
        ON orders(seller_id);
        ''')

        cols = {
            r['name']
            for r in con.execute(
                'PRAGMA table_info(listings)'
            ).fetchall()
        }

        if 'images' not in cols:
            con.execute(
                "ALTER TABLE listings ADD COLUMN images TEXT NOT NULL DEFAULT '[]'"
            )

        con.executescript('''
        CREATE TABLE IF NOT EXISTS trade_rooms (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          code TEXT UNIQUE NOT NULL,
          owner_id TEXT NOT NULL,
          title TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'open',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(owner_id) REFERENCES users(telegram_id)
        );

        CREATE TABLE IF NOT EXISTS room_members (
          room_id INTEGER NOT NULL,
          user_id TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'member',
          joined_at TEXT DEFAULT CURRENT_TIMESTAMP,
          PRIMARY KEY(room_id, user_id),
          FOREIGN KEY(room_id) REFERENCES trade_rooms(id)
            ON DELETE CASCADE,
          FOREIGN KEY(user_id) REFERENCES users(telegram_id)
        );

        CREATE TABLE IF NOT EXISTS room_messages (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          room_id INTEGER NOT NULL,
          user_id TEXT NOT NULL,
          body TEXT NOT NULL,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(room_id) REFERENCES trade_rooms(id)
            ON DELETE CASCADE,
          FOREIGN KEY(user_id) REFERENCES users(telegram_id)
        );

        CREATE INDEX IF NOT EXISTS idx_rooms_status
        ON trade_rooms(status, id DESC);
        ''')


init_db()


def verify_init_data(init_data: str):
    if DEV_MODE and not init_data:
        return {
            'id': 10001,
            'first_name': 'Тестовый пользователь',
            'username': 'demo_user'
        }

    if not BOT_TOKEN or not init_data:
        raise HTTPException(
            401,
            'Откройте приложение через Telegram'
        )

    try:
        pairs = dict(
            urllib.parse.parse_qsl(
                init_data,
                keep_blank_values=True
            )
        )

        received_hash = pairs.pop('hash')
        auth_date = int(pairs.get('auth_date', '0'))

        if auth_date > time.time() + 60:
            raise ValueError('invalid auth date')

        if time.time() - auth_date > 86400:
            raise ValueError('expired initData')

        check = '\n'.join(
            f'{k}={v}'
            for k, v in sorted(pairs.items())
        )

        secret = hmac.new(
            b'WebAppData',
            BOT_TOKEN.encode(),
            hashlib.sha256
        ).digest()

        expected = hmac.new(
            secret,
            check.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(expected, received_hash):
            raise ValueError('bad signature')

        user = json.loads(pairs['user'])

        if not user.get('id'):
            raise ValueError('missing user')

        return user

    except Exception:
        raise HTTPException(
            401,
            'Проверка Telegram initData не пройдена'
        )


async def current_user(request: Request):
    user = verify_init_data(
        request.headers.get('X-Telegram-Init-Data', '')
    )

    uid = str(user['id'])

    with db() as con:
        con.execute(
            '''
            INSERT INTO users(telegram_id, first_name, username)
            VALUES(?,?,?)
            ON CONFLICT(telegram_id) DO UPDATE SET
            first_name=excluded.first_name,
            username=excluded.username
            ''',
            (
                uid,
                user.get('first_name', 'Пользователь'),
                user.get('username', '')
            )
        )

    return user


def is_admin(uid: str):
    return uid in ADMIN_IDS


@app.get('/')
async def home():
    return FileResponse(WEBAPP / 'index.html')


@app.get('/api/me')
async def me(request: Request):
    user = await current_user(request)
    uid = str(user['id'])

    with db() as con:
        profile = con.execute(
            'SELECT * FROM users WHERE telegram_id=?',
            (uid,)
        ).fetchone()

        listings = con.execute(
            '''
            SELECT COUNT(*) n FROM listings
            WHERE owner_id=? AND status='active'
            ''',
            (uid,)
        ).fetchone()['n']

        orders = con.execute(
            '''
            SELECT COUNT(*) n FROM orders
            WHERE buyer_id=? OR seller_id=?
            ''',
            (uid, uid)
        ).fetchone()['n']

    return {
        **dict(profile),
        'is_admin': is_admin(uid),
        'listings_count': listings,
        'orders_count': orders,
        'demo': DEV_MODE
    }


class ProfileIn(BaseModel):
    bio: str = Field(default='', max_length=300)


@app.patch('/api/me')
async def update_me(payload: ProfileIn, request: Request):
    user = await current_user(request)
    uid = str(user['id'])

    with db() as con:
        con.execute(
            'UPDATE users SET bio=? WHERE telegram_id=?',
            (payload.bio.strip(), uid)
        )

    return {'ok': True}


@app.get('/api/listings')
async def get_listings(
    request: Request,
    q: str = '',
    category: str = 'Все'
):
    await current_user(request)

    sql = '''
    SELECT l.*, u.first_name AS seller_name,
    u.username AS seller_username
    FROM listings l
    JOIN users u ON u.telegram_id=l.owner_id
    WHERE l.status='active'
    '''

    args = []

    if q.strip():
        term = '%' + q.strip()[:80] + '%'
        sql += ' AND (l.title LIKE ? OR l.description LIKE ?)'
        args += [term, term]

    if category and category != 'Все':
        sql += ' AND l.category=?'
        args.append(category)

    sql += ' ORDER BY l.id DESC LIMIT 100'

    with db() as con:
        rows = con.execute(sql, args).fetchall()

    return [
        dict(r, images=json.loads(r['images'] or '[]'))
        for r in rows
    ]


@app.get('/api/my/listings')
async def my_listings(request: Request):
    user = await current_user(request)

    with db() as con:
        rows = con.execute(
            '''
            SELECT * FROM listings
            WHERE owner_id=?
            ORDER BY id DESC
            ''',
            (str(user['id']),)
        ).fetchall()

    return [
        dict(r, images=json.loads(r['images'] or '[]'))
        for r in rows
    ]


class ListingIn(BaseModel):
    title: str = Field(min_length=3, max_length=80)
    description: str = Field(min_length=5, max_length=1200)
    category: str = Field(min_length=2, max_length=40)
    price: float = Field(ge=0, le=1000000)
    images: list[str] = Field(default_factory=list, max_length=5)


@app.post('/api/listings')
async def create_listing(payload: ListingIn, request: Request):
    user = await current_user(request)

    with db() as con:
        cur = con.execute(
            '''
            INSERT INTO listings(
                owner_id, title, description,
                category, price, images
            )
            VALUES(?,?,?,?,?,?)
            ''',
            (
                str(user['id']),
                payload.title.strip(),
                payload.description.strip(),
                payload.category.strip(),
                payload.price,
                json.dumps(payload.images[:5])
            )
        )

    return {
        'ok': True,
        'id': cur.lastrowid
    }


@app.patch('/api/listings/{listing_id}')
async def edit_listing(
    listing_id: int,
    payload: ListingIn,
    request: Request
):
    user = await current_user(request)
    uid = str(user['id'])

    with db() as con:
        cur = con.execute(
            '''
            UPDATE listings
            SET title=?, description=?, category=?,
                price=?, images=?, updated_at=CURRENT_TIMESTAMP
            WHERE id=? AND owner_id=? AND status!='deleted'
            ''',
            (
                payload.title.strip(),
                payload.description.strip(),
                payload.category.strip(),
                payload.price,
                json.dumps(payload.images[:5]),
                listing_id,
                uid
            )
        )

        if not cur.rowcount:
            raise HTTPException(
                404,
                'Объявление не найдено'
            )

    return {'ok': True}


@app.delete('/api/listings/{listing_id}')
async def delete_listing(
    listing_id: int,
    request: Request
):
    user = await current_user(request)

    with db() as con:
        cur = con.execute(
            '''
            UPDATE listings
            SET status='deleted',
                updated_at=CURRENT_TIMESTAMP
            WHERE id=? AND owner_id=?
            ''',
            (listing_id, str(user['id']))
        )

        if not cur.rowcount:
            raise HTTPException(
                404,
                'Объявление не найдено'
            )

    return {'ok': True}


@app.post('/api/orders/{listing_id}')
async def create_order(
    listing_id: int,
    request: Request
):
    user = await current_user(request)
    uid = str(user['id'])

    with db() as con:
        listing = con.execute(
            '''
            SELECT * FROM listings
            WHERE id=? AND status='active'
            ''',
            (listing_id,)
        ).fetchone()

        if not listing:
            raise HTTPException(
                404,
                'Объявление недоступно'
            )

        if listing['owner_id'] == uid:
            raise HTTPException(
                400,
                'Нельзя заказать собственное объявление'
            )

        cur = con.execute(
            '''
            INSERT INTO orders(listing_id, buyer_id, seller_id)
            VALUES(?,?,?)
            ''',
            (
                listing_id,
                uid,
                listing['owner_id']
            )
        )

    return {
        'ok': True,
        'id': cur.lastrowid,
        'message': 'Заявка создана. Оплата в приложении не проводится.'
    }


@app.get('/api/orders')
async def get_orders(request: Request):
    user = await current_user(request)
    uid = str(user['id'])

    with db() as con:
        rows = con.execute(
            '''
            SELECT o.*, l.title AS listing_title,
            l.price, l.currency,
            b.first_name AS buyer_name,
            s.first_name AS seller_name
            FROM orders o
            JOIN listings l ON l.id=o.listing_id
            JOIN users b ON b.telegram_id=o.buyer_id
            JOIN users s ON s.telegram_id=o.seller_id
            WHERE o.buyer_id=? OR o.seller_id=?
            ORDER BY o.id DESC
            ''',
            (uid, uid)
        ).fetchall()

    return [dict(r) for r in rows]


class OrderStatusIn(BaseModel):
    status: str


@app.patch('/api/orders/{order_id}')
async def update_order(
    order_id: int,
    payload: OrderStatusIn,
    request: Request
):
    user = await current_user(request)
    uid = str(user['id'])

    allowed = {
        'new',
        'accepted',
        'in_progress',
        'completed',
        'cancelled'
    }

    if payload.status not in allowed:
        raise HTTPException(
            400,
            'Недопустимый статус'
        )

    with db() as con:
        order = con.execute(
            'SELECT * FROM orders WHERE id=?',
            (order_id,)
        ).fetchone()

        if not order:
            raise HTTPException(
                404,
                'Заявка не найдена'
            )

        if uid not in (
            order['buyer_id'],
            order['seller_id']
        ) and not is_admin(uid):
            raise HTTPException(
                403,
                'Нет доступа'
            )

        if (
            payload.status == 'accepted'
            and uid != order['seller_id']
            and not is_admin(uid)
        ):
            raise HTTPException(
                403,
                'Принять заявку может продавец'
            )

        if (
            payload.status == 'completed'
            and uid != order['buyer_id']
            and not is_admin(uid)
        ):
            raise HTTPException(
                403,
                'Завершить заявку может покупатель'
            )

        con.execute(
            '''
            UPDATE orders
            SET status=?, updated_at=CURRENT_TIMESTAMP
            WHERE id=?
            ''',
            (payload.status, order_id)
        )

    return {'ok': True}


@app.get('/api/admin/summary')
async def admin_summary(request: Request):
    user = await current_user(request)

    if not is_admin(str(user['id'])):
        raise HTTPException(
            403,
            'Только для администратора'
        )

    with db() as con:
        return {
            'users': con.execute(
                'SELECT COUNT(*) n FROM users'
            ).fetchone()['n'],

            'listings': con.execute(
                '''
                SELECT COUNT(*) n FROM listings
                WHERE status='active'
                '''
            ).fetchone()['n'],

            'orders': con.execute(
                'SELECT COUNT(*) n FROM orders'
            ).fetchone()['n']
        }


@app.get('/api/admin/listings')
async def admin_listings(request: Request):
    user = await current_user(request)

    if not is_admin(str(user['id'])):
        raise HTTPException(
            403,
            'Только для администратора'
        )

    with db() as con:
        rows = con.execute(
            '''
            SELECT l.*, u.first_name AS seller_name
            FROM listings l
            JOIN users u ON u.telegram_id=l.owner_id
            WHERE l.status!='deleted'
            ORDER BY l.id DESC
            LIMIT 200
            '''
        ).fetchall()

    return [dict(r) for r in rows]


@app.patch('/api/admin/listings/{listing_id}/hide')
async def admin_hide_listing(
    listing_id: int,
    request: Request
):
    user = await current_user(request)

    if not is_admin(str(user['id'])):
        raise HTTPException(
            403,
            'Только для администратора'
        )

    with db() as con:
        cur = con.execute(
            '''
            UPDATE listings
            SET status='hidden',
                updated_at=CURRENT_TIMESTAMP
            WHERE id=?
            ''',
            (listing_id,)
        )

        if not cur.rowcount:
            raise HTTPException(
                404,
                'Объявление не найдено'
            )

    return {'ok': True}


class ImageIn(BaseModel):
    data: str = Field(
        min_length=30,
        max_length=7_000_000
    )


@app.post('/api/uploads')
async def upload_image(
    payload: ImageIn,
    request: Request
):
    await current_user(request)

    match = re.fullmatch(
        r'data:image/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)',
        payload.data
    )

    if not match:
        raise HTTPException(
            400,
            'Поддерживаются только JPG, PNG и WEBP'
        )

    try:
        raw = base64.b64decode(
            match.group(2),
            validate=True
        )
    except (binascii.Error, ValueError):
        raise HTTPException(
            400,
            'Некорректные данные изображения'
        )

    if len(raw) > 4 * 1024 * 1024:
        raise HTTPException(
            413,
            'Изображение больше 4 МБ'
        )

    ext = {
        'jpeg': 'jpg',
        'png': 'png',
        'webp': 'webp'
    }[match.group(1)]

    signatures = {
        'jpeg': raw.startswith(b'\xff\xd8\xff'),
        'png': raw.startswith(b'\x89PNG\r\n\x1a\n'),
        'webp': (
            len(raw) >= 12
            and raw[:4] == b'RIFF'
            and raw[8:12] == b'WEBP'
        )
    }

    if not signatures[match.group(1)]:
        raise HTTPException(
            400,
            'Файл не является корректным изображением'
        )

    name = secrets.token_hex(16) + '.' + ext
    (UPLOADS / name).write_bytes(raw)

    return {
        'url': '/static/uploads/' + name
    }


class RoomIn(BaseModel):
    title: str = Field(
        min_length=3,
        max_length=80
    )
    description: str = Field(
        default='',
        max_length=800
    )


@app.post('/api/rooms')
async def create_room(
    payload: RoomIn,
    request: Request
):
    u = await current_user(request)
    uid = str(u['id'])

    code = (
        secrets.token_urlsafe(7)
        .replace('-', '')
        .replace('_', '')[:9].upper()
    )

    with db() as con:
        cur = con.execute(
            '''
            INSERT INTO trade_rooms(
                code, owner_id, title, description
            )
            VALUES(?,?,?,?)
            ''',
            (
                code,
                uid,
                payload.title.strip(),
                payload.description.strip()
            )
        )

        rid = cur.lastrowid

        con.execute(
            '''
            INSERT INTO room_members(room_id, not listing: raise HTTPException(404, 'Объявление недоступно')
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


class ImageIn(BaseModel):
    data: str = Field(min_length=30, max_length=7_000_000)

@app.post('/api/uploads')
async def upload_image(payload: ImageIn, request: Request):
    await current_user(request)
    match = __import__('re').fullmatch(r'data:image/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)', payload.data)
    if not match: raise HTTPException(400, 'Поддерживаются только JPG, PNG и WEBP')
    raw = base64.b64decode(match.group(2), validate=True)
    if len(raw) > 4 * 1024 * 1024: raise HTTPException(413, 'Изображение больше 4 МБ')
    ext = {'jpeg':'jpg','png':'png','webp':'webp'}[match.group(1)]
    name = secrets.token_hex(16) + '.' + ext
    (UPLOADS / name).write_bytes(raw)
    return {'url': '/static/uploads/' + name}

class RoomIn(BaseModel):
    title: str = Field(min_length=3, max_length=80)
    description: str = Field(default='', max_length=800)

@app.post('/api/rooms')
async def create_room(payload: RoomIn, request: Request):
    u = await current_user(request); uid = str(u['id'])
    code = secrets.token_urlsafe(7).replace('-', '').replace('_', '')[:9].upper()
    with db() as con:
        cur = con.execute('INSERT INTO trade_rooms(code,owner_id,title,description) VALUES(?,?,?,?)', (code,uid,payload.title.strip(),payload.description.strip()))
        rid = cur.lastrowid
        con.execute("INSERT INTO room_members(room_id,user_id,role) VALUES(?,?,'owner')", (rid,uid))
    return {'ok':True,'id':rid,'code':code}

@app.get('/api/rooms')
async def list_rooms(request: Request, mine: bool = False):
    u = await current_user(request); uid = str(u['id'])
    with db() as con:
        if mine:
            rows = con.execute('''SELECT r.*,u.first_name owner_name,(SELECT COUNT(*) FROM room_members m WHERE m.room_id=r.id) members
              FROM trade_rooms r JOIN users u ON u.telegram_id=r.owner_id JOIN room_members rm ON rm.room_id=r.id
              WHERE rm.user_id=? ORDER BY r.id DESC''',(uid,)).fetchall()
        else:
            rows = con.execute('''SELECT r.*,u.first_name owner_name,(SELECT COUNT(*) FROM room_members m WHERE m.room_id=r.id) members
              FROM trade_rooms r JOIN users u ON u.telegram_id=r.owner_id WHERE r.status='open' ORDER BY r.id DESC LIMIT 100''').fetchall()
    return [dict(r, mine=(r['owner_id']==uid)) for r in rows]

@app.post('/api/rooms/join/{code}')
async def join_room(code: str, request: Request):
    u=await current_user(request); uid=str(u['id'])
    with db() as con:
        room=con.execute("SELECT * FROM trade_rooms WHERE code=? AND status='open'",(code.upper(),)).fetchone()
        if not room: raise HTTPException(404,'Комната не найдена или закрыта')
        con.execute('INSERT OR IGNORE INTO room_members(room_id,user_id) VALUES(?,?)',(room['id'],uid))
    return {'ok':True,'id':room['id']}

@app.get('/api/rooms/{room_id}')
async def room_detail(room_id:int, request:Request):
    u=await current_user(request); uid=str(u['id'])
    with db() as con:
        room=con.execute('''SELECT r.*,u.first_name owner_name FROM trade_rooms r JOIN users u ON u.telegram_id=r.owner_id WHERE r.id=?''',(room_id,)).fetchone()
        if not room: raise HTTPException(404,'Комната не найдена')
        member=con.execute('SELECT role FROM room_members WHERE room_id=? AND user_id=?',(room_id,uid)).fetchone()
        if not member: raise HTTPException(403,'Сначала войдите в комнату по коду')
        members=con.execute('''SELECT u.first_name,u.username,m.role FROM room_members m JOIN users u ON u.telegram_id=m.user_id WHERE m.room_id=? ORDER BY m.joined_at''',(room_id,)).fetchall()
        messages=con.execute('''SELECT m.*,u.first_name FROM room_messages m JOIN users u ON u.telegram_id=m.user_id WHERE m.room_id=? ORDER BY m.id DESC LIMIT 100''',(room_id,)).fetchall()
    return {'room':dict(room),'role':member['role'],'members':[dict(x) for x in members],'messages':[dict(x) for x in reversed(messages)]}

class RoomMessageIn(BaseModel):
    body: str = Field(min_length=1,max_length=1500)

@app.post('/api/rooms/{room_id}/messages')
async def room_message(room_id:int,payload:RoomMessageIn,request:Request):
    u=await current_user(request); uid=str(u['id'])
    with db() as con:
        if not con.execute('SELECT 1 FROM room_members WHERE room_id=? AND user_id=?',(room_id,uid)).fetchone(): raise HTTPException(403,'Нет доступа к комнате')
        con.execute('INSERT INTO room_messages(room_id,user_id,body) VALUES(?,?,?)',(room_id,uid,payload.body.strip()))
    return {'ok':True}

@app.patch('/api/rooms/{room_id}')
async def close_room(room_id:int,request:Request):
    u=await current_user(request); uid=str(u['id'])
    with db() as con:
        cur=con.execute("UPDATE trade_rooms SET status='closed' WHERE id=? AND owner_id=?",(room_id,uid))
        if not cur.rowcount: raise HTTPException(404,'Комната не найдена или вы не владелец')
    return {'ok':True}
        if l['owner_id']==u['id']: raise HTTPException(400,'Нельзя написать самому себе')
        con.execute('INSERT INTO messages(listing_id,sender_id,recipient_id,body) VALUES(?,?,?,?)',(payload.listing_id,u['id'],l['owner_id'],payload.body.strip()))
    return {'ok':True}

@app.get('/api/messages')
async def get_messages(request:Request):
    u=await current_user(request)
    with db() as con:
        rows=con.execute('SELECT m.*,l.title listing_title,s.name sender_name,r.name recipient_name FROM messages m JOIN listings l ON l.id=m.listing_id JOIN users s ON s.user_id=m.sender_id JOIN users r ON r.user_id=m.recipient_id WHERE m.sender_id=? OR m.recipient_id=? ORDER BY m.id DESC LIMIT 100',(u['id'],u['id'])).fetchall()
    return [dict(r) for r in rows]

@app.post('/api/orders/{listing_id}')
async def create_order(listing_id:int,request:Request):
    u=await current_user(request)
    with db() as con:
        l=con.execute("SELECT owner_id FROM listings WHERE id=? AND status='active'",(listing_id,)).fetchone()
        if not l: raise HTTPException(404,'Объявление не найдено')
        if l['owner_id']==u['id']: raise HTTPException(400,'Нельзя заказать собственное объявление')
        cur=con.execute('INSERT INTO orders(listing_id,buyer_id,seller_id) VALUES(?,?,?)',(listing_id,u['id'],l['owner_id']))
    return {'ok':True,'id':cur.lastrowid,'message':'Запрос сохранён. Оплата не производилась.'}

@app.get('/api/orders')
async def get_orders(request:Request):
    u=await current_user(request)
    with db() as con:
        rows=con.execute('SELECT o.*,l.title,l.price,l.currency,b.name buyer_name,s.name seller_name FROM orders o JOIN listings l ON l.id=o.listing_id JOIN users b ON b.user_id=o.buyer_id JOIN users s ON s.user_id=o.seller_id WHERE o.buyer_id=? OR o.seller_id=? ORDER BY o.id DESC',(u['id'],u['id'])).fetchall()
    return [dict(r) for r in rows]

class AppealIn(BaseModel):
    message:str=Field(min_length=5,max_length=600)
@app.post('/api/appeals')
async def create_appeal(payload:AppealIn,request:Request):
    u=await current_user(request)
    with db() as con: cur=con.execute('INSERT INTO support_tickets(user_id,message) VALUES(?,?)',(u['id'],payload.message.strip()))
    return {'ok':True,'id':cur.lastrowid}

@app.get('/api/admin/overview')
async def admin_overview(request:Request):
    u=await current_user(request)
    if not is_admin(u['id']): raise HTTPException(403,'Нет доступа администратора. Укажи ADMIN_IDS в Render.')
    with db() as con:
        users=con.execute('SELECT user_id,name,username,blocked,created_at FROM users ORDER BY created_at DESC LIMIT 200').fetchall()
        listings=con.execute('SELECT l.*,u.name seller_name FROM listings l JOIN users u ON u.user_id=l.owner_id ORDER BY l.id DESC LIMIT 200').fetchall()
        appeals=con.execute('SELECT a.*,u.name FROM support_tickets a JOIN users u ON u.user_id=a.user_id ORDER BY a.id DESC LIMIT 100').fetchall()
        counts={'users':con.execute('SELECT COUNT(*) n FROM users').fetchone()['n'],'listings':con.execute("SELECT COUNT(*) n FROM listings WHERE status='active'").fetchone()['n'],'orders':con.execute('SELECT COUNT(*) n FROM orders').fetchone()['n'],'appeals':con.execute("SELECT COUNT(*) n FROM support_tickets WHERE status='Открыто'").fetchone()['n']}
    return {'counts':counts,'users':[dict(x) for x in users],'listings':[dict(x) for x in listings],'appeals':[dict(x) for x in appeals]}

class AdminAction(BaseModel):
    blocked:bool
@app.patch('/api/admin/users/{user_id}')
async def admin_user(user_id:str,payload:AdminAction,request:Request):
    u=await current_user(request)
    if not is_admin(u['id']): raise HTTPException(403,'Нет доступа')
    if user_id==u['id']: raise HTTPException(400,'Нельзя блокировать собственный аккаунт')
    with db() as con:
        cur=con.execute('UPDATE users SET blocked=? WHERE user_id=?',(1 if payload.blocked else 0,user_id))
        if not cur.rowcount: raise HTTPException(404,'Пользователь не найден')
    return {'ok':True}

@app.delete('/api/admin/listings/{listing_id}')
async def admin_delete_listing(listing_id:int,request:Request):
    u=await current_user(request)
    if not is_admin(u['id']): raise HTTPException(403,'Нет доступа')
    with db() as con: con.execute("UPDATE listings SET status='removed' WHERE id=?",(listing_id,))
    return {'ok':True}
