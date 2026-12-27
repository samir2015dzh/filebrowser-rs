"""端到端测试：python3 tests/e2e.py <二进制路径>。只用标准库。"""
import http.client, io, json, os, socket, subprocess, sys, tempfile, time, urllib.parse, zipfile

BIN = os.path.abspath(sys.argv[1])
tmp = tempfile.TemporaryDirectory()
ROOT, DATA = f"{tmp.name}/root", f"{tmp.name}/data"
os.makedirs(f"{ROOT}/电影/A")
open(f"{ROOT}/电影/A/片 #1?.mkv", "wb").write(bytes(range(256)) * 4000)
open(f"{tmp.name}/secret", "w").write("secret")
os.symlink("../secret", f"{ROOT}/escape")
os.symlink("../../../secret", f"{ROOT}/电影/A/escape")
with socket.socket() as s:
    s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]
ENV = dict(os.environ, FB_ROOT=ROOT, FB_DATA=DATA, FB_LISTEN=f"127.0.0.1:{PORT}", FB_ADMIN_PASSWORD="password1")
srv = subprocess.Popen([BIN], env=ENV, stderr=subprocess.DEVNULL)

class Client:
    def __init__(self): self.cookies = {}
    def __call__(self, method, url, body=None, /, headers=None, raw=False, csrf=True, **q):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        h = dict(headers or {})
        if csrf: h["X-Requested-With"] = "t"
        if self.cookies: h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode(); h["Content-Type"] = "application/json"
        c.request(method, url + ("?" + urllib.parse.urlencode(q) if q else ""), body, h)
        r = c.getresponse(); data = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                n, val = v.split(";")[0].split("=", 1); self.cookies[n] = val
        self.headers = r.headers
        return r.status, data if raw else (json.loads(data) if data else None)

def eq(a, b):
    if a != b: raise AssertionError(f"{a!r} != {b!r}")

def wait(fn):
    for _ in range(100):
        if fn(): return
        time.sleep(0.05)
    raise AssertionError("timeout")

def up():
    try: return Client()("GET", "/health", raw=True)[0] == 200
    except OSError: return False

try:
    wait(up)
    eq(subprocess.run([BIN, "health"], env=ENV).returncode, 0)
    a, anon = Client(), Client()

    # 登录与 CSRF
    for m, p in [("GET", "/api/list"), ("GET", "/api/file"), ("GET", "/api/search?q=a"), ("PUT", "/api/upload?path=/x"), ("GET", "/api/users"),
                 ("POST", "/api/rescan"), ("GET", "/api/shares"), ("GET", "/api/jobs"), ("GET", "/api/status"), ("GET", "/api/zip?names=[]")]:
        eq((p, anon(m, p, b"" if m != "GET" else None)[0]), (p, 401))
    eq(anon("POST", "/api/login", {"name": "admin", "password": "nope"})[0], 401)
    eq(anon("POST", "/api/login", {"name": "admin", "password": "password1"}, csrf=False)[0], 403)
    eq(a("POST", "/api/login", {"name": "admin", "password": "password1"})[0], 200)
    assert "HttpOnly" in a.headers["Set-Cookie"]

    # 浏览与下载
    eq([i["name"] for i in a("GET", "/api/list", path="/电影/A")[1]["items"] if not i["bad"]], ["片 #1?.mkv"])
    eq(a("GET", "/api/list", path="/../..")[0], 400)
    eq(a("GET", "/api/list", path="/none")[0], 404)
    assert a("GET", "/api/file", path="/escape")[0] >= 400
    whole = bytes(range(256)) * 4000
    st, d = a("GET", "/api/file", path="/电影/A/片 #1?.mkv", raw=True)
    eq((st, d == whole, a.headers["Content-Disposition"].startswith("attachment")), (200, True, True))
    etag = a.headers["ETag"]
    st, d = a("GET", "/api/file", path="/电影/A/片 #1?.mkv", raw=True, headers={"Range": "bytes=300-1299", "If-Range": etag})
    eq((st, d == whole[300:1300], a.headers["Content-Range"]), (206, True, f"bytes 300-1299/{len(whole)}"))
    eq(a("GET", "/api/file", path="/电影/A/片 #1?.mkv", raw=True, headers={"Range": "bytes=1-2", "If-Range": '"old"'})[0], 200)
    eq(a("GET", "/api/file", path="/电影/A/片 #1?.mkv", raw=True, headers={"Range": "bytes=9999999-"})[0], 416)
    st, d = a("GET", "/api/zip", path="/", names='["电影"]', raw=True)
    z = zipfile.ZipFile(io.BytesIO(d)); eq(z.testzip(), None); eq(z.read("电影/A/片 #1?.mkv") == whole, True)
    eq(a("GET", "/api/zip", path="/", names='["../data"]')[0], 400)

    # 上传
    big = os.urandom(30 << 20)
    eq(a("PUT", "/api/upload", big, path="/新/子/大.bin", mtime=1500000000000), (200, {"path": "/新/子/大.bin"}))
    eq(open(f"{ROOT}/新/子/大.bin", "rb").read() == big, True)
    eq(int(os.stat(f"{ROOT}/新/子/大.bin").st_mtime), 1500000000)
    eq(a("PUT", "/api/upload", b"x", path="/新/子/大.bin")[0], 409)
    eq(a("PUT", "/api/upload", b"x", path="/新/子/大.bin", conflict="rename")[1]["path"], "/新/子/大 (1).bin")
    eq(a("PUT", "/api/upload", b"y", path="/新/子/大.bin", conflict="overwrite")[0], 200)
    eq(open(f"{ROOT}/新/子/大.bin").read(), "y")
    eq(a("PUT", "/api/upload", b"", path="/新/空")[0], 200)
    s = socket.create_connection(("127.0.0.1", PORT))
    s.sendall((f"PUT /api/upload?path=/cut HTTP/1.1\r\nHost: x\r\nX-Requested-With: t\r\nCookie: fbrs={a.cookies['fbrs']}\r\n"
               "Content-Length: 9999999\r\n\r\n").encode() + b"z" * 3000000)
    wait(lambda: any(n.startswith(".fbrs-part-") for n in os.listdir(ROOT)))
    s.close()
    wait(lambda: not any(n.startswith(".fbrs-part-") or n == "cut" for n in os.listdir(ROOT)))

    # 索引跟随改动
    wait(lambda: len(a("GET", "/api/search", q="新 大")[1]["items"]) == 2)

    # 分享
    eq(a("POST", "/api/shares", {"path": "/"})[0], 400)
    tok = a("POST", "/api/shares", {"path": "/电影", "days": 1})[1]["token"]
    pub = f"/api/public/{tok}"
    st, v = anon("GET", pub); eq((st, v["name"], v["items"][0]["name"], "free" in v), (200, "电影", "A", False))
    eq(anon("GET", pub, path="/../新")[0], 400)
    assert anon("GET", pub + "/file", path="/A/escape")[0] >= 400
    eq(anon("GET", pub + "/file", path="/A/片 #1?.mkv", raw=True)[1] == whole, True)
    eq(anon("PUT", pub + "/upload", b"x", path="/x")[0], 403)
    eq(anon("GET", "/api/public/00")[0], 404)
    one = a("POST", "/api/shares", {"path": "/新/子/大.bin"})[1]["token"]
    eq(anon("GET", f"/api/public/{one}/file", raw=True), (200, b"y"))
    lock = a("POST", "/api/shares", {"path": "/新", "password": "sharepass", "upload": True})[1]["token"]
    eq(anon("GET", f"/api/public/{lock}")[0], 401); eq(anon("GET", f"/api/public/{lock}/file", path="/空")[0], 401)
    eq(anon("PUT", f"/api/public/{lock}/upload", b"x", path="/x")[0], 401)
    eq(anon("POST", f"/api/public/{lock}/auth", {"password": "bad"})[0], 401)
    eq(anon("POST", f"/api/public/{lock}/auth", {"password": "sharepass"})[0], 200)
    eq(anon("GET", f"/api/public/{lock}")[0], 200)
    eq(anon("PUT", f"/api/public/{lock}/upload", b"new", path="/空", conflict="overwrite")[1]["path"], "/空 (1)")
    eq(os.path.getsize(f"{ROOT}/新/空"), 0)

    # 改名、移动、复制、删除
    eq(a("POST", "/api/mkdir", {"path": "/目标"})[0], 200); eq(a("POST", "/api/mkdir", {"path": "/目标"})[0], 409)
    eq(a("POST", "/api/rename", {"path": "/电影", "name": "../x"})[0], 400)
    eq(a("POST", "/api/rename", {"path": "/电影", "name": "影片"})[0], 200)
    eq(anon("GET", pub)[1]["name"], "影片")
    eq(a("POST", "/api/transfer", {"paths": ["/影片"], "to": "/目标", "move": True})[1]["error"], None)
    eq(anon("GET", pub)[0], 200)
    wait(lambda: a("GET", "/api/search", q="mkv")[1]["items"][0]["dir"] == "/目标/影片/A")
    eq(a("POST", "/api/transfer", {"paths": ["/目标/影片"], "to": "/", "move": False})[1]["error"], None)
    eq(a("POST", "/api/transfer", {"paths": ["/目标/影片"], "to": "/", "move": False})[0], 409)
    assert "自己" in a("POST", "/api/transfer", {"paths": ["/目标"], "to": "/目标/影片", "move": True})[1]["error"]
    assert a("POST", "/api/delete", {"paths": ["/"]})[1]["error"]
    eq(a("POST", "/api/delete", {"paths": ["/目标"]})[1]["error"], None)
    eq((os.path.exists(f"{ROOT}/目标"), os.path.exists(f"{ROOT}/影片/A")), (False, True))
    eq(anon("GET", pub)[0], 404)  # 分享随文件删除

    # 账号
    eq(a("POST", "/api/users", {"name": "bob", "password": "short"})[0], 400)
    eq(a("POST", "/api/users", {"name": "bob", "password": "password2"})[0], 200)
    b = Client(); eq(b("POST", "/api/login", {"name": "bob", "password": "password2"})[0], 200)
    eq(b("GET", "/api/users")[0], 403); eq(b("GET", "/api/list")[0], 200)
    eq(b("POST", "/api/password", {"old": "x", "new": "password3"})[0], 400)
    eq(b("POST", "/api/password", {"old": "password2", "new": "password3"})[0], 200)
    eq(b("GET", "/api/me")[0], 401)
    me = a("GET", "/api/me")[1]["id"]; eq(a("DELETE", "/api/users", id=me)[0], 400)
    out = subprocess.run([BIN, "passwd", "bob"], env=ENV, capture_output=True, text=True).stdout
    eq(b("POST", "/api/login", {"name": "bob", "password": out.strip().split("：")[1]})[0], 200)
    codes = [Client()("POST", "/api/login", {"name": "bob", "password": "bad"})[0] for _ in range(6)]
    eq(codes[-1], 429); eq(a("GET", "/api/me")[0], 200)
    eq(a("POST", "/api/logout")[0], 200); eq(a("GET", "/api/me")[0], 401)

    # 静态页
    st, page = anon("GET", "/s/abc", raw=True); eq(st, 200); assert b"app.js" in page and "default-src 'self'" in anon.headers["Content-Security-Policy"]
    print("e2e ok")
finally:
    srv.kill(); srv.wait(); tmp.cleanup()
