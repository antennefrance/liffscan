#!/usr/bin/env python3
"""liffscan の動作確認用 模擬 LIFF ミニアプリ（ローカル専用。外部に公開しないこと）

  python3 examples/mock_liff_app.py [--pattern id_token|exchange|user_id] [--secure] [--port 9000]

--pattern  認証方式
  id_token : 毎回 Authorization: Bearer <IDトークン>           (B)
  exchange : IDトークンを /api/auth/line で Cookie セッションに交換 (A)
  user_id  : userId をクエリで送るだけ                           (D)
--secure   正しく実装した版（署名・exp・aud を検証し、クエリの userId は無視する）
           付けない場合はわざと脆弱な版（さらに反射型 XSS、オープンリダイレクト付き）
"""
import argparse
import base64
import hashlib
import hmac
import html
import json
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SECRET = b"mock-line-channel-secret"
CHANNEL_ID = "1650000000"
ME = "Utestuser000000000000000000000001"
USERS = {
    ME: {"name": "テスト太郎", "points": 120},
    "Uvictim0000000000000000000000002": {"name": "被害花子", "points": 9800},
}
SESSIONS = {}
ARGS = None


def b64(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_id_token(sub=ME, aud=CHANNEL_ID, ttl=3600):
    h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64(json.dumps({"iss": "https://access.line.me", "sub": sub, "aud": aud, "exp": int(time.time()) + ttl, "iat": int(time.time())}).encode())
    s = b64(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{s}"


def verify(tok: str):
    """secure: 署名・alg・exp・aud を検証（実物では LINE の /oauth2/v2.1/verify を使う）。
    脆弱版: 何も検証せずペイロードを信用する。"""
    try:
        h, p, s = tok.split(".")
        header, claims = json.loads(b64d(h)), json.loads(b64d(p))
    except Exception:
        return None
    if not ARGS.secure:
        return claims
    if header.get("alg") != "HS256":
        return None
    good = b64(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(good, s) or claims.get("exp", 0) < time.time() or claims.get("aud") != CHANNEL_ID:
        return None
    return claims


def page_js():
    if ARGS.pattern == "exchange":
        return """
  await fetch('/api/auth/line', {method:'POST', headers:{'Content-Type':'application/json'},
     body: JSON.stringify({idToken: liff.getIDToken()})});
  const r = await fetch('/api/me', {credentials:'include'});"""
    if ARGS.pattern == "user_id":
        return """
  const r = await fetch('/api/me?userId=' + liff.getDecodedIDToken().sub);"""
    return """
  const r = await fetch('/api/me?userId=' + liff.getDecodedIDToken().sub,
     {headers:{Authorization:'Bearer ' + liff.getIDToken()}});"""


def page():
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Mock Mini App</title>
<script src="/liff-sdk.js"></script></head><body>
<h1>モックミニアプリ ({ARGS.pattern}{' / secure' if ARGS.secure else ''})</h1><div id="me">loading...</div>
<a href="/liff/mypage">マイページ</a> <a href="/liff/orders">注文履歴</a> <a href="/liff/delete">退会する</a>
<form action="/search"><input name="q" value="test"><button type="submit">検索</button></form>
<script>
liff.init({{liffId:"{CHANNEL_ID}-mock"}}).then(async()=>{{
  if(!liff.isLoggedIn()){{ liff.login(); return; }}{page_js()}
  document.getElementById('me').textContent = JSON.stringify(await r.json());
}});
</script></body></html>"""


# 本物の LIFF SDK と同じく、トークンは localStorage の LIFF_STORE:<liffId>:* に保存する
SDK = """window.liff=(function(){
 const K='LIFF_STORE:1650000000-mock:';
 const m=location.hash.match(/liff_id_token=([^&]+)/);
 if(m){localStorage.setItem(K+'IDToken',m[1]);history.replaceState(null,'',location.pathname+location.search);}
 const tok=()=>localStorage.getItem(K+'IDToken');
 const dec=t=>JSON.parse(atob(t.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
 return {ready:Promise.resolve(),init:async()=>{},isLoggedIn:()=>!!tok(),isInClient:()=>false,
  login:()=>{location.href='/mock-line-login?redirect='+encodeURIComponent(location.href)},
  getIDToken:tok,getAccessToken:()=>tok()?'mockaccess'+dec(tok()).sub:null,
  getDecodedIDToken:()=>tok()?dec(tok()):null};
})();"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if ARGS.secure:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
        else:
            self.send_header("Access-Control-Allow-Origin", "*")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def json(self, code, obj, extra=()):
        self.send(code, json.dumps(obj, ensure_ascii=False), "application/json", extra)

    def user_from_request(self, q):
        """認証方式ごとに利用者を決める"""
        claims = None
        if ARGS.pattern == "id_token":
            a = self.headers.get("Authorization", "")
            if not a.startswith("Bearer "):
                return None, 401
            claims = verify(a[7:])
        elif ARGS.pattern == "exchange":
            c = self.headers.get("Cookie", "")
            sid = next((x.split("=", 1)[1] for x in c.split("; ") if x.startswith("sid=")), None)
            claims = SESSIONS.get(sid)
        elif ARGS.pattern == "user_id":
            uid = q.get("userId", [None])[0]
            return (uid, 200) if uid else (None, 401)
        if not claims:
            return None, 401
        if ARGS.secure:
            return claims["sub"], 200  # クエリの userId は無視する
        return q.get("userId", [claims["sub"]])[0], 200  # 脆弱: クエリを優先

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/liff-sdk.js":
            return self.send(200, SDK, "application/javascript")
        if u.path.startswith("/liff"):
            return self.send(200, page())
        if u.path == "/mock-line-login":
            # LINE ログインの代役（実物では access.line.me で本人が操作する）
            dest = q.get("redirect", ["/liff/"])[0]
            if ARGS.secure and not dest.startswith(f"http://{self.headers.get('Host')}/"):
                dest = "/liff/"
            return self.send(302, "", extra=[("Location", f"{dest.split('#')[0]}#liff_id_token={make_id_token()}")])
        if u.path == "/search":
            term = q.get("q", [""])[0]
            return self.send(200, f"<html><body>検索結果: {html.escape(term) if ARGS.secure else term}</body></html>")
        if u.path == "/api/me":
            uid, code = self.user_from_request(q)
            if not uid:
                return self.json(code, {"error": "unauthorized"})
            user = USERS.get(uid)
            if not user:
                return self.json(404, {"error": "not found"})
            return self.json(200, {"userId": uid, **user})
        if u.path == "/foreign-token":
            return self.send(200, make_id_token(aud="1659999999"), "text/plain")
        self.send(404, "not found")

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n) if n else b""
        if u.path == "/api/auth/line" and ARGS.pattern == "exchange":
            try:
                claims = verify(json.loads(body)["idToken"])
            except Exception:
                claims = None
            if not claims:
                return self.json(401, {"error": "invalid token"})
            sid = secrets.token_hex(16)
            SESSIONS[sid] = claims
            flags = "; HttpOnly; Secure; SameSite=Lax" if ARGS.secure else ""
            return self.json(200, {"ok": True}, extra=[("Set-Cookie", f"sid={sid}; Path=/{flags}")])
        self.send(404, "not found")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pattern", choices=["id_token", "exchange", "user_id"], default="id_token")
    ap.add_argument("--secure", action="store_true")
    ap.add_argument("--port", type=int, default=9000)
    ARGS = ap.parse_args()
    print(f"mock LIFF app ({ARGS.pattern}, {'secure' if ARGS.secure else 'VULNERABLE'}) on http://127.0.0.1:{ARGS.port}/liff/")
    ThreadingHTTPServer(("0.0.0.0", ARGS.port), H).serve_forever()
