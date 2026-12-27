import tempfile, unittest, threading, urllib.request, urllib.error, urllib.parse, http.cookiejar, re
from pathlib import Path
from lab import Store,totp,make_handler,TTL,LOCKOUT,MAX_ATTEMPTS
from http.server import ThreadingHTTPServer

class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock=1_800_000_000
        self.store=Store(Path(self.tmp.name)/'test.sqlite3',lambda:self.clock)
        self.password='Dummy password 123'
        self.secret=self.store.add_demo_user('demo.employee',self.password)
    def pending(self):
        old=self.store.new_session()
        new,msg=self.store.password(old,'demo.employee',self.password)
        self.assertTrue(new)
        return old,new
    def code(self):
        return totp(self.secret,int(self.clock)//30)
    def authenticated(self):
        _,sid=self.pending()
        new,msg=self.store.second_factor(sid,self.code())
        self.assertTrue(new)
        return sid,new
    def test_password_hash(self):
        with self.store.connect() as db:
            r=db.execute('SELECT * FROM users').fetchone()
        self.assertNotEqual(r['password'],self.password.encode())
        self.assertEqual(len(r['salt']),16)
    def test_weak_password_rejected(self):
        with self.assertRaises(ValueError): self.store.add_demo_user('other','weak')
    def test_totp_known_vector(self):
        self.assertEqual(totp(b'12345678901234567890',1),'287082')
    def test_anonymous_denied(self): self.assertFalse(self.store.authorized(self.store.new_session()))
    def test_unknown_denied(self): self.assertFalse(self.store.authorized('unknown'))
    def test_password_only_denied(self):
        old,new=self.pending()
        self.assertFalse(self.store.authorized(new))
        self.assertIsNone(self.store.get_session(old))
    def test_password_wrong(self):
        new,_=self.store.password(self.store.new_session(),'demo.employee','wrong')
        self.assertIsNone(new)
    def test_unknown_user(self):
        new,_=self.store.password(self.store.new_session(),'unknown','wrong')
        self.assertIsNone(new)
    def test_valid_factor(self):
        pending,active=self.authenticated()
        self.assertTrue(self.store.authorized(active))
        self.assertIsNone(self.store.get_session(pending))
    def test_invalid_factor(self):
        _,sid=self.pending()
        new,_=self.store.second_factor(sid,'not otp')
        self.assertIsNone(new)
        self.assertFalse(self.store.authorized(sid))
    def test_expired_factor(self):
        _,sid=self.pending()
        code=self.code()
        self.clock+=30
        self.assertIsNone(self.store.second_factor(sid,code)[0])
    def test_reused_factor_denied(self):
        self.authenticated()
        _,sid=self.pending()
        self.assertIsNone(self.store.second_factor(sid,self.code())[0])
    def test_logout_revokes(self):
        _,sid=self.authenticated()
        self.store.logout(sid)
        self.assertFalse(self.store.authorized(sid))
    def test_session_expiry(self):
        _,sid=self.authenticated()
        self.clock+=TTL
        self.assertFalse(self.store.authorized(sid))
    def test_csrf(self):
        sid=self.store.new_session()
        self.assertTrue(self.store.validate_csrf(sid,self.store.get_session(sid)['csrf']))
        self.assertFalse(self.store.validate_csrf(sid,'bad'))
        self.assertFalse(self.store.validate_csrf(sid,'é'))
    def test_password_rate_limit(self):
        for _ in range(MAX_ATTEMPTS):
            self.store.password(self.store.new_session(),'demo.employee','wrong')
        self.assertIsNone(self.store.password(self.store.new_session(),'demo.employee',self.password)[0])
        self.clock+=LOCKOUT+1
        self.pending()
    def test_factor_rate_limit(self):
        _,sid=self.pending()
        for _ in range(MAX_ATTEMPTS): self.store.second_factor(sid,'bad')
        self.assertIsNone(self.store.second_factor(sid,self.code())[0])
        self.clock+=LOCKOUT+1
        self.assertTrue(self.store.second_factor(sid,self.code())[0])
    def test_http_flow(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),make_handler(self.store))
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        base=f'http://127.0.0.1:{server.server_port}'
        jar=http.cookiejar.CookieJar()
        client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        def request(path,payload=None,status=200):
            try: r=client.open(base+path,None if payload is None else urllib.parse.urlencode(payload).encode(),timeout=5)
            except urllib.error.HTTPError as e:r=e
            with r:
                self.assertEqual(r.code,status)
                return r.read().decode(),r.headers
        def token(body):
            return re.search(r'name=csrf value="([^"]+)"',body)[1]
        body,headers=request('/')
        self.assertIn('HttpOnly',headers['Set-Cookie'])
        self.assertIn('SameSite=Strict',headers['Set-Cookie'])
        self.assertIn('frame-ancestors',headers['Content-Security-Policy'])
        self.assertEqual(headers['Cache-Control'],'no-store')
        request('/login',{'name':'demo.employee','password':self.password,'csrf':'bad'},403)
        body,_=request('/login',{'name':'demo.employee','password':self.password,'csrf':token(body)})
        self.assertIn('Second factor required',body)
        body,_=request('/workspace',status=403)
        self.assertIn('Workspace access denied',body)
        body,_=request('/factor',{'code':'00000','csrf':token(body)},403)
        body,_=request('/factor',{'code':self.code(),'csrf':token(body)})
        self.assertIn('Workspace access granted',body)
        request('/workspace')
        body,_=request('/logout',{'csrf':token(body)})
        self.assertIn('Session revoked',body)
        request('/workspace',status=403)

if __name__=='__main__': unittest.main()
