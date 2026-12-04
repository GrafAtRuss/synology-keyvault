#!/usr/bin/env python3
import datetime, glob, hashlib, json, os, pwd
import lic
import vault
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VAR = "/var/packages/KeyVault/var"
TARGET = "/var/packages/KeyVault/target"
PORT = 8091


def files_intact():
    folder = os.path.dirname(os.path.abspath(__file__))
    manifest = os.path.join(folder, "manifest.json")
    try:
        with open(manifest, encoding="utf-8") as handle:
            expected = json.load(handle)
    except Exception:
        return False
    if not isinstance(expected, dict) or not expected:
        return False
    for name, digest in expected.items():
        if "/" in name or name.startswith("."):
            return False
        path = os.path.join(folder, name)
        try:
            data = open(path, "rb").read()
        except OSError:
            return False
        if hashlib.sha256(data).hexdigest() != digest:
            return False
    return True


INTACT = files_intact()


def drop_root():
    if os.geteuid() != 0:
        return
    try:
        user = pwd.getpwnam("KeyVault")
    except KeyError:
        return
    try:
        os.initgroups(user.pw_name, user.pw_gid)
    except Exception:
        os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)
    os.environ["HOME"] = VAR
    os.environ["USERPROFILE"] = VAR


os.makedirs(VAR, exist_ok=True)


def log(msg):
    try:
        with open(os.path.join(VAR, "webui.log"), "a", encoding="utf-8") as handle:
            handle.write("%s %s\n" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def browse(path):
    skip_prefix = ("@", ".", "#")
    path = path or "/"
    if path in ("", "/"):
        items = []
        for vol in sorted(glob.glob("/volume*")):
            if os.path.isdir(vol) and not os.path.islink(vol):
                items.append({"name": os.path.basename(vol), "path": vol})
        return {"path": "/", "parent": "", "items": items}
    path = os.path.realpath(path)
    if not path.startswith("/volume"):
        return {"path": "/", "parent": "", "items": [], "error": "Можно выбирать только папки на томах"}
    parent = os.path.dirname(path)
    if not parent.startswith("/volume"):
        parent = "/"
    if not os.path.isdir(path):
        return {"path": path, "parent": parent, "items": [], "error": "Папка не найдена"}
    try:
        names = sorted(os.listdir(path), key=str.lower)
    except OSError:
        return {
            "path": path,
            "parent": parent,
            "items": [],
            "error": "Нет доступа к %s. Пользователю пакета KeyVault нужны права чтения и записи. Нажмите «Выдать доступ» или откройте Панель управления → Общая папка → Разрешения → Системные внутренние пользователи." % path,
        }
    items = []
    for name in names:
        if name.startswith(skip_prefix) or name in ("lost+found",):
            continue
        full = os.path.join(path, name)
        if os.path.isdir(full) and not os.path.islink(full):
            items.append({"name": name, "path": full})
    return {"path": path, "parent": parent, "items": items}


def make_dir(parent, name):
    parent = os.path.realpath(parent or "")
    if not parent.startswith("/volume") or not os.path.isdir(parent):
        return {"ok": False, "msg": "Сначала откройте папку на томе"}
    name = (name or "").strip()
    if not name or name in (".", "..") or "/" in name or "\\" in name or len(name) > 64:
        return {"ok": False, "msg": "Недопустимое имя папки"}
    dest = os.path.join(parent, name)
    try:
        os.makedirs(dest, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "msg": "Не удалось создать папку: %s" % exc}
    return {"ok": True, "path": dest}


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(200, {"ok": True})

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            n = 0
        if n < 0:
            n = 0
        if n > 2 * 1024 * 1024:
            return {"_too_big": True}
        raw = self.rfile.read(n) if n else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def do_GET(self):
        if not INTACT:
            self._send(503, {"ok": False, "integrity": False, "error": "Файлы пакета изменены. Установите пакет заново из Центра пакетов."})
            return
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path == "/api/vault":
            self._send(200, vault.state((query.get("q") or [""])[0]))
            return
        if path == "/api/browse":
            self._send(200, browse((query.get("path") or ["/"])[0]))
            return
        if path == "/api/license":
            self._send(200, lic.refresh(False))
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not INTACT:
            self._send(503, {"ok": False, "integrity": False, "error": "Файлы пакета изменены. Установите пакет заново из Центра пакетов."})
            return
        path = urlparse(self.path).path
        data = self._body()
        if data.get("_too_big"):
            self._send(200, {"ok": False, "msg": "Слишком большой запрос"})
            return
        if path == "/api/license":
            secret = (data.get("secret") or "").strip()
            hinted = (data.get("serial") or "").strip()
            if secret:
                self._send(200, lic.activate_offline(secret, hinted, data.get("key") or ""))
                return
            self._send(200, lic.refresh(True, data.get("key"), hinted))
            return
        if path == "/api/folder":
            self._send(200, vault.set_folder(data.get("folder") or ""))
            return
        if path == "/api/group":
            self._send(200, vault.save_group(data))
            return
        if path == "/api/group_delete":
            self._send(200, vault.delete_group(data.get("id") or ""))
            return
        if path == "/api/item":
            self._send(200, vault.save_item(data))
            return
        if path == "/api/item_delete":
            self._send(200, vault.delete_item(data.get("id") or ""))
            return
        if path == "/api/policy":
            self._send(200, vault.save_policy(data))
            return
        if path == "/api/generate":
            self._send(200, vault.generate_password(data.get("rule") or data))
            return
        if path == "/api/reveal":
            self._send(200, vault.reveal(data.get("id") or ""))
            return
        if path == "/api/mkdir":
            self._send(200, make_dir(data.get("path") or "", data.get("name") or ""))
            return
        self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    drop_root()
    os.makedirs(VAR, exist_ok=True)
    try:
        ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
    except Exception as exc:
        log("webui: %s" % exc)
        raise
