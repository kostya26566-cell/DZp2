import asyncio
import bcrypt
import jwt
import datetime
from aiohttp import web
import aiosqlite

SECRET_KEY = "my-secret-key"
DATABASE = "ads.db"

async def init_db():
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE,
                password TEXT
            )
        ''')
        await db.execute('''
            CREATE TABLE IF NOT EXISTS ads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT,
                description TEXT,
                owner_id INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (owner_id) REFERENCES users(id)
            )
        ''')
        await db.commit()

async def get_db():
    db = await aiosqlite.connect(DATABASE)
    db.row_factory = aiosqlite.Row
    return db

def hash_pw(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def check_pw(password, hashed):
    return bcrypt.checkpw(password.encode(), hashed.encode())

def create_token(user_id, username):
    payload = {
        'user_id': user_id,
        'username': username,
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm='HS256')

def decode_token(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
    except:
        return None

async def register(request):
    data = await request.json()
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return web.json_response({'error': 'Нужны username и password'}, status=400)
    
    async with await get_db() as db:
        cursor = await db.execute('SELECT id FROM users WHERE username = ?', (username,))
        if await cursor.fetchone():
            return web.json_response({'error': 'Пользователь уже существует'}, status=400)
        
        await db.execute(
            'INSERT INTO users (username, password) VALUES (?, ?)',
            (username, hash_pw(password))
        )
        await db.commit()
    
    return web.json_response({'message': 'Пользователь создан'}, status=201)

async def login(request):
    data = await request.json()
    username = data.get('username')
    password = data.get('password')
    
    async with await get_db() as db:
        cursor = await db.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = await cursor.fetchone()
        
        if not user or not check_pw(password, user['password']):
            return web.json_response({'error': 'Неверные данные'}, status=401)
        
        token = create_token(user['id'], user['username'])
        return web.json_response({'access_token': token})

async def create_ad(request):
    user_id = request['user_id']
    data = await request.json()
    title = data.get('title')
    description = data.get('description')
    
    if not title or not description:
        return web.json_response({'error': 'Нужны title и description'}, status=400)
    
    async with await get_db() as db:
        cursor = await db.execute(
            'INSERT INTO ads (title, description, owner_id) VALUES (?, ?, ?)',
            (title, description, user_id)
        )
        await db.commit()
        ad_id = cursor.lastrowid
    
    return web.json_response({'id': ad_id, 'title': title, 'description': description}, status=201)

async def get_ads(request):
    async with await get_db() as db:
        cursor = await db.execute('''
            SELECT ads.*, users.username as owner 
            FROM ads 
            JOIN users ON ads.owner_id = users.id
            ORDER BY ads.created_at DESC
        ''')
        ads = await cursor.fetchall()
    
    return web.json_response([dict(ad) for ad in ads])

async def get_ad(request):
    ad_id = int(request.match_info['ad_id'])
    
    async with await get_db() as db:
        cursor = await db.execute('''
            SELECT ads.*, users.username as owner 
            FROM ads 
            JOIN users ON ads.owner_id = users.id
            WHERE ads.id = ?
        ''', (ad_id,))
        ad = await cursor.fetchone()
    
    if not ad:
        return web.json_response({'error': 'Объявление не найдено'}, status=404)
    
    return web.json_response(dict(ad))

async def update_ad(request):
    ad_id = int(request.match_info['ad_id'])
    user_id = request['user_id']
    data = await request.json()
    
    async with await get_db() as db:
        cursor = await db.execute('SELECT owner_id FROM ads WHERE id = ?', (ad_id,))
        ad = await cursor.fetchone()
        
        if not ad:
            return web.json_response({'error': 'Объявление не найдено'}, status=404)
        
        if ad['owner_id'] != user_id:
            return web.json_response({'error': 'Нет прав'}, status=403)
        
        await db.execute(
            'UPDATE ads SET title = ?, description = ? WHERE id = ?',
            (data.get('title'), data.get('description'), ad_id)
        )
        await db.commit()
    
    return web.json_response({'message': 'Обновлено'})

async def delete_ad(request):
    ad_id = int(request.match_info['ad_id'])
    user_id = request['user_id']
    
    async with await get_db() as db:
        cursor = await db.execute('SELECT owner_id FROM ads WHERE id = ?', (ad_id,))
        ad = await cursor.fetchone()
        
        if not ad:
            return web.json_response({'error': 'Объявление не найдено'}, status=404)
        
        if ad['owner_id'] != user_id:
            return web.json_response({'error': 'Нет прав'}, status=403)
        
        await db.execute('DELETE FROM ads WHERE id = ?', (ad_id,))
        await db.commit()
    
    return web.json_response({'message': 'Удалено'})

@web.middleware
async def auth_middleware(request, handler):
    if request.path in ['/register', '/login']:
        return await handler(request)
    
    auth = request.headers.get('Authorization')
    if not auth:
        return web.json_response({'error': 'Нет токена'}, status=401)
    
    try:
        token = auth.split(' ')[1]
        payload = decode_token(token)
        if not payload:
            return web.json_response({'error': 'Неверный токен'}, status=401)
        
        request['user_id'] = payload['user_id']
        request['username'] = payload['username']
        return await handler(request)
    except:
        return web.json_response({'error': 'Неверный токен'}, status=401)

app = web.Application(middlewares=[auth_middleware])

app.router.add_post('/register', register)
app.router.add_post('/login', login)
app.router.add_post('/ads', create_ad)
app.router.add_get('/ads', get_ads)
app.router.add_get('/ads/{ad_id}', get_ad)
app.router.add_put('/ads/{ad_id}', update_ad)
app.router.add_delete('/ads/{ad_id}', delete_ad)

if __name__ == '__main__':
    asyncio.run(init_db())
    web.run_app(app, port=8080)