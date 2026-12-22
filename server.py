import os, json, sqlite3, hmac, hashlib, urllib.parse, time
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE = Path(__file__).parent
DB = BASE / 'neuro_garant.db'
BOT_TOKEN = os.getenv('BOT_TOKEN', '')
DEV_MODE = os.getenv('DEV_MODE', '1') == '1'
ADMIN_IDS = {x.strip() for x in os.getenv('ADMIN_IDS', '').split(',') if x.strip()}
app = FastAPI(title='TRADE PLAZA X API', version='2.0.0')
app.mount('/static', StaticFiles(directory=BASE / 'webapp'), name='static')


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    return con


def init_db():
    with db() as con:
        con.executescript('''
        CREATE TABLE IF NOT EXISTS users(
          user_id TEXT PRIMARY KEY, name TEXT NOT NULL, username TEXT DEFAULT '', bio TEXT DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP, blocked INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS listings(
          id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id TEXT NOT NULL, title TEXT NOT NULL,
          description TEXT NOT NULL, category TEXT NOT NULL, price REAL NOT NULL,
          currency TEXT NOT NULL DEFAULT 'RUB', status TEXT NOT NULL DEFAULT 'active',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(owner_id) REFERENCES users(user_id)
        );
        CREATE TABLE IF NOT EXISTS favorites(
          user_id TEXT NOT NULL, listing_id INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          PRIMARY KEY(user_id, listing_id), FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS messages(
          id INTEGER PRIMARY KEY AUTOINCREMENT, listing_id INTEGER NOT NULL, sender_id TEXT NOT NULL,
          recipient_id TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS orders(
          id INTEGER PRIMARY KEY AUTOINCREMENT, listing_id INTEGER NOT NULL, buyer_id TEXT NOT NULL,
          seller_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Новый запрос', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(listing_id) REFERENCES listings(id)
        );
        CREATE TABLE IF NOT EXISTS support_tickets(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, message TEXT NOT NULL,
          status TEXT DEFAULT 'Открыто', created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_listings_status ON listings(status, id DESC);
        CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(listing_id, sender_id, recipient_id, id);
        ''')
init_db()


def verify_init_data(init_data: str):
    if DEV_MODE and not init_data:
        return {'id': 10001, 'first_name': 'Демо-пользователь', 'username': 'demo_user'}
    if not BOT_TOKEN or not init_data:
        raise HTTPException(401, 'Открой приложение через Telegram')
    try:
        pairs = dict(urllib.parse.parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop('hash')
        auth_date = int(pairs.get('auth_date', '0'))
        if time.time() - auth_date > 86400 or auth_date > time.time() + 60:
            raise ValueError('expired')
        data_check = '\n'.join(f'{k}={v}' for k, v in sorted(pairs.items()))
        secret = hmac.new(b'WebAppData', BOT_TOKEN.encode(), hashlib.sha256).digest()
        expected = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, received_hash):
            raise ValueError('bad hash')
        return json.loads(pairs['user'])
    except Exception:
        raise HTTPException(401, 'Не удалось проверить Telegram-пользователя')


async def current_user(request: Request):
    user = verify_init_data(request.headers.get('X-Telegram-Init-Data', ''))
    uid = str(user['id'])
    name = (user.get('first_name') or 'Пользователь')[:80]
    username = (user.get('username') or '')[:80]
    with db() as con:
        con.execute('INSERT INTO users(user_id,name,username) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET name=excluded.name, username=excluded.username', (uid, name, username))
        row = con.execute('SELECT blocked FROM users WHERE user_id=?', (uid,)).fetchone()
        if row and row['blocked']:
            raise HTTPException(403, 'Аккаунт ограничен администрацией')
    user['id'] = uid
    return user


def is_admin(uid):
    return str(uid) in ADMIN_IDS


@app.get('/')
async def home():
    return FileResponse(BASE / 'webapp' / 'index.html')

@app.get('/health')
async def health():
    return {'ok': True, 'app': 'TRADE PLAZA X', 'version': '2.0.0'}

@app.get('/api/me')
async def me(request: Request):
    u = await current_user(request)
    with db() as con:
        count = con.execute("SELECT COUNT(*) n FROM listings WHERE owner_id=? AND status='active'", (u['id'],)).fetchone()['n']
        orders = con.execute('SELECT COUNT(*) n FROM orders WHERE buyer_id=? OR seller_id=?', (u['id'],u['id'])).fetchone()['n']
        profile = con.execute('SELECT bio FROM users WHERE user_id=?', (u['id'],)).fetchone()
    return {'id':u['id'],'name':u.get('first_name','Пользователь'),'username':u.get('username',''),'listings_count':count,'orders_count':orders,'bio':profile['bio'] if profile else '', 'admin':is_admin(u['id']), 'demo':DEV_MODE}

class ProfileIn(BaseModel):
    bio: str = Field(default='', max_length=300)

@app.put('/api/profile')
async def update_profile(payload: ProfileIn, request: Request):
    u=await current_user(request)
    with db() as con: con.execute('UPDATE users SET bio=? WHERE user_id=?',(payload.bio.strip(),u['id']))
    return {'ok':True}

@app.get('/api/listings')
async def listings(request: Request, q: str='', category: str='Все', sort: str='new'):
    u=await current_user(request)
    sql="SELECT l.*,u.name seller_name,u.username seller_username FROM listings l JOIN users u ON u.user_id=l.owner_id WHERE l.status='active'"
    args=[]
    if q.strip(): sql += ' AND (l.title LIKE ? OR l.description LIKE ?)'; args += [f'%{q.strip()}%',f'%{q.strip()}%']
    if category and category!='Все': sql += ' AND l.category=?'; args.append(category)
    sql += ' ORDER BY l.price ASC' if sort=='cheap' else (' ORDER BY l.price DESC' if sort=='expensive' else ' ORDER BY l.id DESC')
    with db() as con:
        rows=con.execute(sql,args).fetchall()
        favs={r['listing_id'] for r in con.execute('SELECT listing_id FROM favorites WHERE user_id=?',(u['id'],)).fetchall()}
    return [dict(r, favorite=r['id'] in favs, mine=r['owner_id']==u['id']) for r in rows]

class ListingIn(BaseModel):
    title: str=Field(min_length=3,max_length=90)
    description: str=Field(min_length=5,max_length=1200)
    category: str=Field(min_length=2,max_length=40)
    price: float=Field(gt=0,le=100000000)

@app.post('/api/listings')
async def create_listing(payload: ListingIn, request: Request):
    u=await current_user(request)
    with db() as con:
        cur=con.execute('INSERT INTO listings(owner_id,title,description,category,price) VALUES(?,?,?,?,?)',(u['id'],payload.title.strip(),payload.description.strip(),payload.category,payload.price))
    return {'ok':True,'id':cur.lastrowid}

@app.put('/api/listings/{listing_id}')
async def edit_listing(listing_id:int,payload:ListingIn,request:Request):
    u=await current_user(request)
    with db() as con:
        cur=con.execute("UPDATE listings SET title=?,description=?,category=?,price=? WHERE id=? AND owner_id=? AND status='active'",(payload.title.strip(),payload.description.strip(),payload.category,payload.price,listing_id,u['id']))
        if not cur.rowcount: raise HTTPException(404,'Объявление не найдено')
    return {'ok':True}

@app.delete('/api/listings/{listing_id}')
async def delete_listing(listing_id:int,request:Request):
    u=await current_user(request)
    with db() as con:
        cur=con.execute("UPDATE listings SET status='hidden' WHERE id=? AND owner_id=?",(listing_id,u['id']))
        if not cur.rowcount: raise HTTPException(404,'Объявление не найдено')
    return {'ok':True}

@app.post('/api/favorites/{listing_id}')
async def toggle_favorite(listing_id:int,request:Request):
    u=await current_user(request)
    with db() as con:
        exists=con.execute('SELECT 1 FROM listings WHERE id=? AND status=\'active\'',(listing_id,)).fetchone()
        if not exists: raise HTTPException(404,'Объявление не найдено')
        old=con.execute('SELECT 1 FROM favorites WHERE user_id=? AND listing_id=?',(u['id'],listing_id)).fetchone()
        if old: con.execute('DELETE FROM favorites WHERE user_id=? AND listing_id=?',(u['id'],listing_id)); state=False
        else: con.execute('INSERT INTO favorites(user_id,listing_id) VALUES(?,?)',(u['id'],listing_id)); state=True
    return {'ok':True,'favorite':state}

@app.get('/api/favorites')
async def favorites(request:Request):
    u=await current_user(request)
    with db() as con:
        rows=con.execute("SELECT l.*,u.name seller_name,u.username seller_username,1 favorite,CASE WHEN l.owner_id=? THEN 1 ELSE 0 END mine FROM favorites f JOIN listings l ON l.id=f.listing_id JOIN users u ON u.user_id=l.owner_id WHERE f.user_id=? AND l.status='active' ORDER BY f.created_at DESC",(u['id'],u['id'])).fetchall()
    return [dict(r) for r in rows]

class MessageIn(BaseModel):
    listing_id:int
    body:str=Field(min_length=1,max_length=1000)

@app.post('/api/messages')
async def send_message(payload:MessageIn,request:Request):
    u=await current_user(request)
    with db() as con:
        l=con.execute("SELECT owner_id FROM listings WHERE id=? AND status='active'",(payload.listing_id,)).fetchone()
        if not l: raise HTTPException(404,'Объявление не найдено')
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
