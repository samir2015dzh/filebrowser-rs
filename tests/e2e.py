"""端到端测试：python3 tests/e2e.py <二进制路径>。只用标准库。"""
import base64, hashlib, hmac, http.client, io, json, os, socket, subprocess, sys, tempfile, time, urllib.parse, zipfile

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

def start():
    global srv
    srv = subprocess.Popen([BIN], env=ENV, stderr=subprocess.DEVNULL)
    wait(up)

def raw_put():
    def put(q, head, *chunks, hang=False):
        s = socket.create_connection(("127.0.0.1", PORT), timeout=20)
        s.sendall(f"PUT /api/upload?{urllib.parse.urlencode(q)} HTTP/1.1\r\nHost: x\r\nX-Requested-With: t\r\nCookie: fbrs={a.cookies['fbrs']}\r\n{head}\r\n\r\n".encode())
        for c in chunks: s.sendall(c)
        if hang: return s.close()
        r = s.recv(9999); s.close(); return r
    # 不说明长度（curl -T -）也能传；传到一半断开则不留下文件
    chunked = "Transfer-Encoding: chunked\r\nConnection: close"
    assert b'"path":"/raw/a"' in put({"path": "/raw/a"}, chunked, b"5\r\nhello\r\n", b"0\r\n\r\n")
    eq(open(f"{ROOT}/raw/a").read(), "hello")
    put({"path": "/raw/b"}, chunked, b"5\r\nhello\r\n", hang=True)
    # 发完就断开：文件要么没有，要么能搜到，并且重试会得到原来的结果
    data = os.urandom(3 << 20)
    for i in range(12):
        q = dict(path=f"/raw/gone{i}", size=len(data), mtime=1, attempt=f"t{i}")
        put(q, f"Content-Length: {len(data)}", data, hang=True)
        time.sleep(0.002 * i)
        eq(a("PUT", "/api/upload", data, **q), (200, {"path": f"/raw/gone{i}"}))
    wait(lambda: len(a("GET", "/api/search", q="gone")[1]["items"]) == 12)
    eq(sorted(os.listdir(f"{ROOT}/raw")), sorted(["a"] + [f"gone{i}" for i in range(12)]))
    a("POST", "/api/delete", {"paths": ["/raw"]})

def resumable():
    data, M = os.urandom(20 << 20), 1 << 20
    q = dict(path="/续传/大.bin", size=len(data), mtime=1500000000000)
    url, dst = "/api/upload", f"{ROOT}/续传"
    part = lambda at, end, **k: a("PUT", url, data[at:end], offset=at, **q | k)
    eq(a("POST", url, **q), (200, {"offset": 0}))
    eq(part(0, 8 * M), (200, {"offset": 8 * M}))
    eq(a("POST", url, **q), (200, {"offset": 8 * M}))
    # 位置超前时告诉对方从哪里接；重复发送的部分会被覆盖，不会重复追加。
    eq(part(9 * M, 10 * M), (200, {"offset": 8 * M}))
    eq(part(4 * M, 9 * M), (200, {"offset": 9 * M}))
    eq(part(9 * M, 9 * M + 5, size=9 * M + 5), (200, {"offset": 0}))  # 大小不同就是另一个上传
    a("DELETE", url, **q | {"size": 9 * M + 5})
    # 连接断在一块中间：已收到的保留。旧连接没断干净时，新连接直接接手。
    def half(n):
        s = socket.create_connection(("127.0.0.1", PORT))
        s.sendall((f"PUT {url}?{urllib.parse.urlencode(q | {'offset': 9 * M})} HTTP/1.1\r\nHost: x\r\nX-Requested-With: t\r\n"
                   f"Cookie: fbrs={a.cookies['fbrs']}\r\nContent-Length: {8 * M}\r\n\r\n").encode() + data[9 * M:9 * M + n])
        return s
    s = half(3 * M)
    wait(lambda: a("POST", url, **q)[1]["offset"] >= 11 * M)
    eq(part(10 * M, 13 * M), (200, {"offset": 13 * M}))
    s.close()
    # 列表和打包里看不到，重启后还在（最后一块可能没落盘，重发）。
    eq(a("GET", "/api/list", path="/续传")[1]["items"], [])
    srv.terminate(); srv.wait(); time.sleep(1.1); start(); time.sleep(1.1)
    eq(a("POST", url, **q), (200, {"offset": 0}))
    eq(part(12 * M, 14 * M), (200, {"offset": 14 * M}))
    eq(a("POST", url, **q), (200, {"offset": 14 * M}))
    eq(part(14 * M, 20 * M, attempt="1"), (200, {"path": "/续传/大.bin"}))
    eq(open(f"{dst}/大.bin", "rb").read() == data, True)
    eq(int(os.stat(f"{dst}/大.bin").st_mtime), 1500000000)
    eq(os.listdir(dst), ["大.bin"])
    # 答复丢失后重问，不会报重名，也不会再传一遍。
    eq(a("POST", url, attempt="1", **q), (200, {"path": "/续传/大.bin"}))
    eq(a("POST", url, attempt="2", **q)[0], 409)
    eq(a("POST", url, **q)[0], 409)
    eq(a("POST", url, conflict="overwrite", **q), (200, {"offset": 0}))
    eq(part(0, 1 * M, conflict="overwrite")[0], 200)
    eq(a("DELETE", url, **q)[0], 200); eq(a("DELETE", url, **q)[0], 200)
    eq(os.listdir(dst), ["大.bin"])
    eq(part(0, 5, path="/续传/超.bin", size=4)[0], 400)
    eq(a("POST", url, path="/续传/x", size=1 << 60)[0], 507)
    eq(a("POST", url, path="/续传/x")[0], 400)  # 缺少大小
    eq(a("POST", url, path="/../x", size=1)[0], 400)
    eq(Client()("POST", url, **q)[0], 401)
    eq(a("DELETE", url, **q | {"path": "/续传/超.bin", "size": 4})[0], 200)
    assert not any(n.startswith(".fbrs") for n in os.listdir(dst)), os.listdir(dst)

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
    raw_put()
    eq(a("POST", "/api/transfer", {"paths": ["/新/空"], "move": True})[0], 400)  # 没说移到哪
    time.sleep(1.1)  # 服务器启动的同一秒内写入的部分，会被当成重启前留下的
    resumable()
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
    st, v = anon("GET", pub + "/list"); eq((st, v["name"], v["items"][0]["name"], "disk" in v), (200, "电影", "A", False))
    eq(anon("GET", pub + "/list", path="/../新")[0], 400)
    assert anon("GET", pub + "/file", path="/A/escape")[0] >= 400
    eq(anon("GET", pub + "/file", path="/A/片 #1?.mkv", raw=True)[1] == whole, True)
    eq(anon("PUT", pub + "/upload", b"x", path="/x")[0], 403)
    eq(anon("GET", "/api/public/00/list")[0], 404)
    one = a("POST", "/api/shares", {"path": "/新/子/大.bin"})[1]["token"]
    eq(anon("GET", f"/api/public/{one}/file", raw=True), (200, b"y"))
    lock = a("POST", "/api/shares", {"path": "/新", "password": "sharepass", "upload": True})[1]["token"]
    eq(anon("GET", f"/api/public/{lock}/list")[0], 401); eq(anon("GET", f"/api/public/{lock}/file", path="/空")[0], 401)
    eq(anon("PUT", f"/api/public/{lock}/upload", b"x", path="/x")[0], 401)
    eq(anon("POST", f"/api/public/{lock}/auth", {"password": "bad"})[0], 401)
    eq(anon("POST", f"/api/public/{lock}/auth", {"password": "sharepass"})[0], 200)
    eq(anon("GET", f"/api/public/{lock}/list")[0], 200)
    eq(anon("PUT", f"/api/public/{lock}/upload", b"new", path="/空", conflict="overwrite")[1]["path"], "/空 (1)")
    eq(os.path.getsize(f"{ROOT}/新/空"), 0)
    vu, vq = f"/api/public/{lock}/upload", dict(path="/访客", size=4)
    eq(anon("PUT", vu, b"ab", key="1", offset=0, **vq)[1], {"offset": 2})
    eq(anon("POST", vu, key="2", **vq)[1], {"offset": 0})
    eq(a("PUT", "/api/upload", b"zz", path="/新/访客", size=4, offset=0)[1], {"offset": 2})
    eq(anon("PUT", vu, b"cd", key="1", offset=2, **vq)[1], {"path": "/访客"})
    eq(open(f"{ROOT}/新/访客").read(), "abcd")
    eq(Client()("POST", vu, **vq)[0], 401); eq(anon("POST", pub + "/upload", **vq)[0], 403)
    a("DELETE", "/api/upload", path="/新/访客", size=4)

    # 改名、移动、复制、删除
    eq(a("POST", "/api/mkdir", {"path": "/目标"})[0], 200); eq(a("POST", "/api/mkdir", {"path": "/目标"})[0], 409)
    eq(a("POST", "/api/rename", {"path": "/电影", "name": "../x"})[0], 400)
    eq(a("POST", "/api/rename", {"path": "/电影", "name": "影片"})[0], 200)
    eq(anon("GET", pub + "/list")[1]["name"], "影片")
    eq(a("POST", "/api/transfer", {"paths": ["/影片"], "to": "/目标", "move": True})[1]["error"], None)
    eq(anon("GET", pub + "/list")[0], 200)
    wait(lambda: a("GET", "/api/search", q="mkv")[1]["items"][0]["dir"] == "/目标/影片/A")
    eq(a("POST", "/api/transfer", {"paths": ["/目标/影片"], "to": "/", "move": False})[1]["error"], None)
    eq(a("POST", "/api/transfer", {"paths": ["/目标/影片"], "to": "/", "move": False})[0], 409)
    assert "自己" in a("POST", "/api/transfer", {"paths": ["/目标"], "to": "/目标/影片", "move": True})[1]["error"]
    assert a("POST", "/api/delete", {"paths": ["/"]})[1]["error"]
    eq(a("POST", "/api/delete", {"paths": ["/目标"]})[1]["error"], None)
    eq((os.path.exists(f"{ROOT}/目标"), os.path.exists(f"{ROOT}/影片/A")), (False, True))
    eq(anon("GET", pub + "/list")[0], 404)  # 分享随文件删除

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

    # 换掉初始管理员
    a = Client(); eq(a("POST", "/api/login", {"name": "admin", "password": "password1"})[0], 200)
    ids = lambda c: {u["name"]: u["id"] for u in c("GET", "/api/users")[1]}
    eq(a("DELETE", "/api/users", id=ids(a)["admin"])[0], 400)
    eq(a("POST", "/api/users", {"name": "boss", "password": "password4"})[0], 200)
    m = Client(); eq(m("POST", "/api/login", {"name": "boss", "password": "password4"})[1]["admin"], False)
    eq(m("POST", "/api/users/edit", {"id": 1, "admin": False})[0], 403)
    eq(a("POST", "/api/users/edit", {"id": ids(a)["boss"], "admin": True})[0], 200)
    eq(m("DELETE", "/api/users", id=ids(m)["admin"])[0], 200)
    eq((a("GET", "/api/me")[0], "admin" in ids(m)), (401, False))
    eq(m("POST", "/api/name", {"name": "bob"})[0], 409); eq(m("POST", "/api/name", {"name": " "})[0], 400)
    eq(m("POST", "/api/name", {"name": "老板"})[0], 200); eq(m("GET", "/api/me")[1]["name"], "老板")

    # 两步验证；验证码由这里独立计算
    def code(secret, shift=0):
        d = hmac.new(base64.b32decode(secret), int(time.time() // 30 + shift).to_bytes(8, "big"), hashlib.sha1).digest()
        o = d[19] & 15
        return f"{(int.from_bytes(d[o:o + 4], 'big') & 0x7fffffff) % 10**6:06}"
    who = {"name": "老板", "password": "password4"}
    other = Client(); eq(other("POST", "/api/login", who)[0], 200)
    new = m("POST", "/api/2fa/new")[1]; s = new["secret"]
    assert s in new["uri"] and new["qr"]["path"]
    eq(m("GET", "/api/me")[1]["totp"], False)
    eq(m("POST", "/api/2fa", {"secret": s, "password": "bad", "code": code(s)})[0], 400)
    eq(m("POST", "/api/2fa", {"secret": s, "password": "password4", "code": code(s, 9)})[0], 400)
    eq(m("POST", "/api/2fa", {"secret": "x", "password": "password4", "code": "000000"})[0], 400)
    if time.time() % 30 > 27: time.sleep(3.1)  # 上一个验证码快要过期
    eq(m("POST", "/api/2fa", {"secret": s, "password": "password4", "code": code(s, -1)})[0], 200)
    eq((m("GET", "/api/me")[1]["totp"], other("GET", "/api/me")[0]), (True, 401))
    n = Client(); eq(n("POST", "/api/login", who), (200, {"need_code": True})); eq((n.cookies, n("GET", "/api/me")[0]), ({}, 401))
    eq(n("POST", "/api/login", dict(who, password="bad", code=code(s)))[0], 401)
    used = code(s)
    eq(n("POST", "/api/login", dict(who, code=used))[0], 200); eq(n("GET", "/api/me")[0], 200)
    eq(Client()("POST", "/api/login", dict(who, code=used))[0], 400)  # 同一个验证码只能用一次
    eq(m("POST", "/api/users/edit", {"id": ids(m)["老板"], "totp_off": True})[0], 400)
    eq(m("DELETE", "/api/2fa", {"password": "password4", "code": code(s, 9)})[0], 400)
    eq(m("DELETE", "/api/2fa", {"password": "password4", "code": code(s)})[0], 200)
    eq(Client()("POST", "/api/login", who)[1]["name"], "老板")
    s = m("POST", "/api/2fa/new")[1]["secret"]
    eq(m("POST", "/api/2fa", {"secret": s, "password": "password4", "code": code(s)})[0], 200)
    codes = [Client()("POST", "/api/login", dict(who, code=code(s, 9)))[0] for _ in range(6)]
    eq(codes, [401] * 5 + [429])
    eq(subprocess.run([BIN, "2fa-off", "老板"], env=ENV, capture_output=True).returncode, 0)
    eq(Client()("POST", "/api/login", who)[1]["totp"], False)

    # IP 封禁：经过反代时封真实 IP，不封反代
    def guess(ip, name, pw="bad"):
        return Client()("POST", "/api/login", {"name": name, "password": pw}, headers={"X-Forwarded-For": ip})[0]
    eq([guess("1.1.1.1, 8.8.8.8", f"u{i // 4}") for i in range(11)], [401] * 10 + [403])
    eq(guess("8.8.8.8", "老板", "password4"), 403)
    eq(guess("8.8.4.4", "老板", "password4"), 200); eq(guess("1.1.1.1", "老板", "password4"), 200)
    eq([guess("192.168.1.5", f"v{i // 4}") for i in range(24)], [401] * 24)
    eq(Client()("POST", "/api/login", who)[0], 200)
    eq(m("POST", "/api/login", who)[0], 200)
    b.cookies = {}; eq(b("GET", "/api/bans")[0], 401)
    v = m("GET", "/api/bans", headers={"X-Forwarded-For": "9.9.9.9"})[1]
    eq(([x["ip"] for x in v["bans"]], v["me"], v["private"], m("GET", "/api/bans")[1]["private"]), (["8.8.8.8"], "9.9.9.9", False, True))
    eq(m("GET", "/api/me", headers={"X-Forwarded-For": "8.8.8.8"})[0], 200)  # 已登录的不受影响
    eq(m("DELETE", "/api/bans", ip="8.8.8.8")[0], 200); eq(guess("8.8.8.8", "老板", "password4"), 200)
    # 没登录的人只能发很小的请求，名字太长也不会被记下来
    eq(Client()("POST", "/api/login", {"name": "x" * 5000, "password": "x"})[0], 413)
    eq(Client()("POST", "/api/login", {"name": "x" * 3000, "password": "x"})[0], 401)
    lock = m("POST", "/api/shares", {"path": "/新", "password": "sharepass"})[1]["token"]
    eq([Client()("POST", f"/api/public/{lock}/auth", {"password": "bad"}, headers={"X-Forwarded-For": "7.7.7.7"})[0] for _ in range(6)], [401] * 5 + [429])
    eq([guess("7.7.7.7", f"w{i // 4}") for i in range(6)], [401] * 5 + [403])
    eq(subprocess.run([BIN, "unban", "all"], env=ENV, capture_output=True, text=True).stdout.strip(), "已解除 1 个封禁")
    eq(guess("7.7.7.7", "老板", "password4"), 200)

    # 重启后不会重新创建 admin
    srv.kill(); srv.wait(); srv = subprocess.Popen([BIN], env=ENV, stderr=subprocess.DEVNULL); wait(up)
    eq(Client()("POST", "/api/login", {"name": "admin", "password": "password1"})[0], 401)
    eq(m("POST", "/api/login", who)[0], 200); eq(sorted(ids(m)), ["bob", "老板"])

    # 静态页
    st, page = anon("GET", "/s/abc", raw=True); eq(st, 200); assert b"app.js" in page and "default-src 'self'" in anon.headers["Content-Security-Policy"]
    print("e2e ok")
finally:
    srv.kill(); srv.wait(); tmp.cleanup()
