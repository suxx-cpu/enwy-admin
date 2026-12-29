import hashlib, hmac, json, os, re, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ["GITHUB_TOKEN"].strip()
PASSWORD = os.environ["ADMIN_PASSWORD"]
if len(PASSWORD) < 10:
    raise SystemExit("ADMIN_PASSWORD must be at least 10 characters.")
API = os.environ.get("GITHUB_API", "https://api.github.com") + "/repos/suxx-cpu/enwy.xyz/contents/"
HERE = os.path.dirname(os.path.abspath(__file__))

def sign(text):
    return hmac.new((PASSWORD + TOKEN).encode(), text.encode(), hashlib.sha256).hexdigest()

class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body=b"", kind="text/plain", extra={}):
        self.send_response(code)
        for k, v in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store", **extra}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            expires, _, sig = value.partition(".")
            if (name == "session" and expires.isdigit() and int(expires) > time.time()
                    and hmac.compare_digest(sig.encode(), sign(expires).encode())):
                return True
        return False

    def page(self, name):
        with open(os.path.join(HERE, name), "rb") as f:
            self.reply(200, f.read(), "text/html; charset=utf-8")

    def do_POST(self):
        if self.path != "/login":
            return self.reply(404)
        length = min(int(self.headers.get("Content-Length", 0)), 1000)
        if not hmac.compare_digest(self.rfile.read(length), PASSWORD.encode()):
            time.sleep(2)  # slows down password guessing
            return self.reply(401)
        expires = str(int(time.time()) + 7 * 86400)
        self.reply(200, extra={"Set-Cookie": f"session={expires}.{sign(expires)}; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Strict"})

    def github(self, method):
        path = self.path[4:]
        if not re.fullmatch(r"(js|assets)/[\w./-]+", path) or ".." in path:
            return self.reply(403)
        data = None
        url = API + path
        if method == "PUT":
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            body["branch"] = "main"
            data = json.dumps(body).encode()
        else:
            url += "?ref=main"
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + TOKEN, "User-Agent": "enwy-admin",
            "Accept": self.headers.get("Accept", "application/vnd.github+json")})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                self.reply(r.status, r.read(), r.headers.get("Content-Type", "application/json"))
        except urllib.error.HTTPError as e:
            self.reply(e.code, e.read())

    def do_GET(self):
        if self.path.startswith("/gh/"):
            return self.github("GET") if self.allowed() else self.reply(401, extra={"X-Login": "1"})
        if self.path in ("/", "/index.html"):
            return self.page("index.html" if self.allowed() else "login.html")
        self.reply(404)

    def do_PUT(self):
        if not self.allowed():
            return self.reply(401, extra={"X-Login": "1"})
        self.github("PUT") if self.path.startswith("/gh/") else self.reply(404)

ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", 10000))), Handler).serve_forever()
