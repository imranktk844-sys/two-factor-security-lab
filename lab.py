"""Local-only defensive authentication lab. Dummy accounts only."""
import argparse, base64, hashlib, hmac, html, os, secrets, sqlite3, struct, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlparse
from pathlib import Path

PERIOD = 30
TTL = 300
MAX_ATTEMPTS = 5
LOCKOUT = 60
ROUNDS = 300_000

def password_digest(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, ROUNDS)

def totp(secret, timestep):
    digest = hmac.digest(secret, struct.pack('>Q', timestep), 'sha1')
    offset = digest[-1] & 15
    number = struct.unpack('>I', digest[offset:offset+4])[0] & 0x7fffffff
    return f'{number % 1_000_000:06d}'

class Store:
    def __init__(self, filename, now=time.time):
        self.filename = str(filename)
        self.now = now
        with self.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
              name TEXT PRIMARY KEY, salt BLOB NOT NULL, password BLOB NOT NULL,
              secret BLOB NOT NULL, last_step INTEGER NOT NULL DEFAULT -1,
              failures INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS sessions (
              id TEXT PRIMARY KEY, name TEXT, stage TEXT NOT NULL,
              csrf TEXT NOT NULL, expires REAL NOT NULL);
            """)
    def connect(self):
        db=sqlite3.connect(self.filename, timeout=5)
        db.row_factory=sqlite3.Row
        return db
    def add_demo_user(self, name, password):
        if len(password)<12: raise ValueError('Use at least 12 characters for the dummy password')
        secret=secrets.token_bytes(20)
        salt=secrets.token_bytes(16)
        with self.connect() as db:
            db.execute('INSERT INTO users(name,salt,password,secret) VALUES(?,?,?,?)',
                      (name,salt,password_digest(password,salt),secret))
        return secret
    def new_session(self, name=None, stage='anonymous'):
        sid=secrets.token_urlsafe(32)
        csrf=secrets.token_urlsafe(32)
        with self.connect() as db:
            db.execute('INSERT INTO sessions VALUES(?,?,?,?,?)', (sid,name,stage,csrf,self.now()+TTL))
            db.execute('DELETE FROM sessions WHERE expires<=?', (self.now(),))
        return sid
    def get_session(self, sid):
        if not sid: return None
        with self.connect() as db:
            return db.execute('SELECT * FROM sessions WHERE id=? AND expires>?', (sid,self.now())).fetchone()
    def rotate(self, sid, name, stage):
        new=secrets.token_urlsafe(32)
        with self.connect() as db:
            db.execute('DELETE FROM sessions WHERE id=?',(sid,))
            db.execute('INSERT INTO sessions VALUES(?,?,?,?,?)', (new,name,stage,secrets.token_urlsafe(32),self.now()+TTL))
        return new
    def logout(self,sid):
        with self.connect() as db:
            db.execute('DELETE FROM sessions WHERE id=?',(sid,))
    def validate_csrf(self,sid,candidate):
        s=self.get_session(sid)
        return bool(s and candidate.isascii() and hmac.compare_digest(s['csrf'],candidate))
    def password(self,sid,name,password):
        session=self.get_session(sid)
        if not session or session['stage']!='anonymous': return None,'Sign in again'
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            user=db.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
            if user and user['locked_until']>self.now(): return None,'Try again later'
            # Dummy hash prevents cheap enumeration timing differences.
            supplied=password_digest(password,user['salt'] if user else bytes(16))
            if user is None or not hmac.compare_digest(user['password'],supplied):
                if user: self._fail(db,user)
                return None,'Invalid credentials'
            # Password success does not clear second-factor failures.
            new=secrets.token_urlsafe(32)
            changed=db.execute('DELETE FROM sessions WHERE id=? AND stage=? AND expires>?',(sid,'anonymous',self.now())).rowcount
            if not changed: return None,'Sign in again'
            db.execute('INSERT INTO sessions VALUES(?,?,?,?,?)',(new,name,'pending',secrets.token_urlsafe(32),self.now()+TTL))
            return new,'Second factor required'
    def _fail(self, db, user):
        count=user['failures']+1
        lock=self.now()+LOCKOUT if count>=MAX_ATTEMPTS else 0
        db.execute('UPDATE users SET failures=?,locked_until=? WHERE name=?',
                   (0 if lock else count,lock,user['name']))
    def second_factor(self,sid,code):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            session=db.execute('SELECT * FROM sessions WHERE id=? AND expires>?',(sid,self.now())).fetchone()
            if not session or session['stage']!='pending': return None,'Sign in again'
            user=db.execute('SELECT * FROM users WHERE name=?',(session['name'],)).fetchone()
            if user['locked_until']>self.now(): return None,'Try again later'
            step=int(self.now())//PERIOD
            valid=code.isascii() and code.isdigit() and len(code)==6 and hmac.compare_digest(totp(user['secret'],step),code)
            if not valid or step<=user['last_step']:
                self._fail(db,user)
                return None,'Invalid or already-used code'
            db.execute('UPDATE users SET last_step=?,failures=0,locked_until=0 WHERE name=?',(step,user['name']))
            # Consume the pending session and issue a fresh authenticated session atomically.
            new=secrets.token_urlsafe(32)
            db.execute('DELETE FROM sessions WHERE id=?',(sid,))
            db.execute('INSERT INTO sessions VALUES(?,?,?,?,?)',(new,user['name'],'authenticated',secrets.token_urlsafe(32),self.now()+TTL))
            return new,'Workspace access granted'
    def authorized(self,sid):
        s=self.get_session(sid)
        return bool(s and s['stage']=='authenticated')

STYLE = """
*{box-sizing:border-box}body{margin:0;font:18px system-ui;background:#0b1724;color:#e8f3f6}
header{padding:24px 40px;background:#172e3e;display:flex;justify-content:space-between;border-bottom:1px solid #375b68}
header b{font-size:25px;color:#8eedcc}small{letter-spacing:1.5px;color:#a4bcc8}
main{max-width:1160px;margin:48px auto;display:grid;grid-template-columns:1.2fr .8fr;gap:25px;padding:0 20px}
section,aside{padding:35px;border:1px solid #365363;background:#142a39;border-radius:22px}
h1{font-size:43px;margin:12px 0}p{color:#adbecb;line-height:1.5}.tag{font-size:15px;letter-spacing:2px;color:#f4ca86;font-weight:800}
label{display:block;margin:16px 0 6px;color:#b5c9d6}input{width:100%;padding:15px;font:inherit;background:#0c1c2a;color:#f4f7f8;border:1px solid #42616f;border-radius:10px}
button,a.button{display:inline-block;margin-top:20px;border:0;border-radius:10px;background:#2dccac;color:#092c25;font:700 18px system-ui;padding:15px 20px;text-decoration:none;cursor:pointer}
.status{padding:15px 20px;border-radius:10px;background:#503238;color:#ffc2bc;margin:15px 0}
.ok{background:#15463b;color:#98f6d7}.step{border-bottom:1px solid #395968;padding:17px 0;color:#bbd0db}
footer{padding:22px 40px;border-top:1px solid #365363;color:#a4bcc8}
"""
def page(title, body, stage, message=''):
    labels={'anonymous':('Required','Locked'),'pending':('Verified','Required'),'authenticated':('Verified','Verified')}
    a,b=labels.get(stage,labels['anonymous'])
    m=(f'<div class="status{" ok" if stage=="authenticated" else ""}">{html.escape(message)}</div>' if message else '')
    return f"""<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title><style>{STYLE}</style><header><b>▣ Northstar IT · Employee portal</b><small>ISOLATED LOCAL LAB · DUMMY ACCOUNT</small></header><main><section><div class=tag>DEFENSIVE AUTHENTICATION LAB</div><h1>{html.escape(title)}</h1>{m}{body}</section><aside><div class=tag>SECURITY MONITOR</div><h2>Access control</h2><div class=step>Password: <b>{a}</b></div><div class=step>Second factor: <b>{b}</b></div><div class=step>Workspace: <b>{'Authorized' if stage=='authenticated' else 'Locked'}</b></div><p>Server-side session checks, one-time code verification, session rotation and sign-out invalidation.</p><p>No real system or account is targeted.</p></aside></main><footer>2FA Security Lab · Educational portfolio project · Loopback-only server</footer></html>"""

def make_handler(store):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def sid(self):
            try:
                jar=SimpleCookie(self.headers.get('Cookie',''))
                return jar['lab_session'].value if 'lab_session' in jar else ''
            except Exception: return ''
        def respond(self,content,status=200,sid=None):
            data=content.encode()
            self.send_response(status)
            self.send_header('Content-Type','text/html; charset=utf-8')
            self.send_header('Content-Length',str(len(data)))
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header('Referrer-Policy','no-referrer')
            if sid is not None: self.send_header('Set-Cookie',f'lab_session={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL}')
            self.end_headers();self.wfile.write(data)
        def render(self, sid=None, message='', status=200):
            s=store.get_session(sid)
            if s is None: sid=store.new_session();s=store.get_session(sid)
            csrf=f'<input type=hidden name=csrf value="{html.escape(s["csrf"])}">'
            stage=s['stage']
            if stage=='anonymous':
                body=f'<p>Sign in with the dummy staff account.</p><form method=post action="/login">{csrf}<label for=name>Employee username</label><input id=name name=name required autocomplete=username><label for=password>Password</label><input id=password type=password name=password required autocomplete=current-password><button>Verify password</button></form>'
                title='Sign in to your workspace'
            elif stage=='pending':
                body=f'<p>Password verified. Confirm the current six-digit authenticator code.</p><form method=post action="/factor">{csrf}<label for=code>Authenticator code</label><input id=code name=code type=password maxlength=6 minlength=6 inputmode=numeric required autocomplete=one-time-code><button>Verify second factor</button></form>'
                title='Second factor required'
            else:
                body=f'<p>Welcome, {html.escape(s["name"])}. Your demo account has access to the protected staff workspace.</p><form method=post action="/logout">{csrf}<button>Sign out</button></form>'
                title='Workspace access granted'
            self.respond(page(title,body,stage,message),status,sid)
        def do_GET(self):
            path=urlparse(self.path).path
            sid=self.sid()
            if path=='/': self.render(sid);return
            if path=='/workspace':
                if store.authorized(sid): self.render(sid);return
                self.render(sid,'Workspace access denied: complete both factors',403);return
            self.respond('Not found',404)
        def do_POST(self):
            try: length=int(self.headers.get('Content-Length','0'))
            except ValueError: self.respond('Bad request',400);return
            if length<0 or length>4096 or self.headers.get('Content-Type','').split(';')[0]!='application/x-www-form-urlencoded':
                self.respond('Invalid form',400);return
            try: data=parse_qs(self.rfile.read(length).decode(),max_num_fields=10)
            except (UnicodeError,ValueError): self.respond('Invalid form',400);return
            field=lambda k:data.get(k,[''])[0]
            sid=self.sid()
            if not store.validate_csrf(sid,field('csrf')):
                self.respond('Invalid request token',403);return
            if self.path=='/login':
                new,msg=store.password(sid,field('name')[:100],field('password')[:512])
            elif self.path=='/factor':
                new,msg=store.second_factor(sid,field('code'))
            elif self.path=='/logout':
                store.logout(sid); self.render(None,'Signed out. Session revoked.');return
            else: self.respond('Not found',404);return
            self.render(new or sid,msg,200 if new else 403)
    return Handler

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db',default='demo.sqlite3')
    p.add_argument('--port',type=int,default=8765)
    p.add_argument('--init-demo',action='store_true',help='Create a dummy user and print local enrollment secret once')
    args=p.parse_args()
    store=Store(args.db)
    if args.init_demo:
        import getpass
        password=getpass.getpass('Choose a disposable dummy password: ')
        secret=store.add_demo_user('demo.employee',password)
        print('Dummy authenticator enrollment key:',base64.b32encode(secret).decode())
        print('Use this key in a TOTP authenticator for the isolated demo only.')
        return
    server=ThreadingHTTPServer(('127.0.0.1',args.port),make_handler(store))
    print(f'Local lab: http://127.0.0.1:{server.server_port}',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
if __name__=='__main__': main()
