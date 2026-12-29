import base64, hmac, json, os, re, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ["GITHUB_TOKEN"].strip()
PASSWORD = os.environ["ADMIN_PASSWORD"]
if len(PASSWORD) < 10:
    raise SystemExit("ADMIN_PASSWORD must be at least 10 characters.")
API = os.environ.get("GITHUB_API", "https://api.github.com") + "/repos/suxx-cpu/enwy.xyz/contents/"
HERE = os.path.dirname(os.path.abspath(__file__))

class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body=b"", kind="text/plain", extra={}):
        self.send_response(code)
        for k, v in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store", **extra}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        try:
            sent = base64.b64decode(self.headers.get("Authorization", "").split()[1]).decode().split(":", 1)[1]
        except Exception:
            sent = None
        if sent is not None and hmac.compare_digest(sent.encode(), PASSWORD.encode()):
            return True
        if sent is not None:
            time.sleep(2)  # slows down password guessing
        self.reply(401, b"Password needed", extra={"WWW-Authenticate": 'Basic realm="Add member"'})
        return False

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
        if not self.allowed():
            return
        if self.path.startswith("/gh/"):
            return self.github("GET")
        if self.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self.reply(200, f.read(), "text/html; charset=utf-8")
        self.reply(404)

    def do_PUT(self):
        if self.allowed():
            self.github("PUT") if self.path.startswith("/gh/") else self.reply(404)

ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", 10000))), Handler).serve_forever()
