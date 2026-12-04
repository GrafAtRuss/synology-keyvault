#!/usr/bin/env python3
"""Зашифрованное хранилище ключей и паролей. Файл открывается на любом NAS с этим пакетом."""
import datetime, fcntl, hashlib, json, os, re, secrets, time
import lic

VAR = "/var/packages/KeyVault/var"
VAULT_NAME = "synology.keyvault"
_BOOK = b"ip-ermakov.keyvault.v1"
FREE_ITEMS = 3
FREE_GROUPS = 2


def vault_key():
    return hashlib.sha256(_BOOK).digest()


def _stamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    line = "%s %s" % (_stamp(), str(msg).replace("\n", " ")[:400])
    try:
        os.makedirs(VAR, exist_ok=True)
        with open(os.path.join(VAR, "vault.log"), "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


class locked(object):
    def __enter__(self):
        os.makedirs(VAR, exist_ok=True)
        self.handle = open(os.path.join(VAR, "vault.lock"), "a")
        fcntl.flock(self.handle, fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            fcntl.flock(self.handle, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            self.handle.close()
        except OSError:
            pass
        return False


def settings_path():
    return os.path.join(VAR, "settings.json")


def read_settings():
    try:
        with open(settings_path(), encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def write_settings(data):
    os.makedirs(VAR, exist_ok=True)
    path = settings_path()
    tmp = "%s.%s.tmp" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def current_folder():
    folder = os.path.realpath(str(read_settings().get("folder") or ""))
    if folder.startswith("/volume") and os.path.isdir(folder):
        return folder
    return ""


def vault_file(folder):
    return os.path.join(folder, VAULT_NAME)


def clean(text, limit):
    text = str(text or "").replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    return text[:limit]


def safe_id(value):
    value = str(value or "")
    if re.match(r"^[A-Za-z0-9_-]{1,40}$", value):
        return value
    return ""


def new_id():
    return "%d-%s" % (int(time.time() * 1000), os.urandom(3).hex())


GROUP_ICONS = ("folder", "site", "app", "service", "server", "mail", "key", "user", "bank", "cloud")
_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LOWER = "abcdefghijklmnopqrstuvwxyz"
_DIGITS = "0123456789"
_SYMBOLS = "!@#$%^&*()-_=+"
_SIMILAR = set("0Oo1lI")


def group_icon(value):
    value = str(value or "").strip()
    return value if value in GROUP_ICONS else "folder"


def _flag(raw, name, default):
    if not isinstance(raw, dict) or name not in raw:
        return default
    return bool(raw.get(name))


def _symbol_set(text):
    seen = []
    for ch in str(text or ""):
        if ch <= " " or ord(ch) > 126 or ch in seen:
            continue
        seen.append(ch)
    return "".join(seen)


def normalize_policy(raw):
    raw = raw if isinstance(raw, dict) else {}
    try:
        length = int(raw.get("length") if raw.get("length") not in (None, "") else 20)
    except (TypeError, ValueError):
        length = 20
    if length < 4:
        length = 4
    if length > 128:
        length = 128
    extra = _symbol_set(raw.get("extra") if isinstance(raw, dict) and "extra" in raw else _SYMBOLS)
    if not extra:
        extra = _SYMBOLS
    return {
        "length": length,
        "upper": _flag(raw, "upper", True),
        "lower": _flag(raw, "lower", True),
        "digits": _flag(raw, "digits", True),
        "symbols": _flag(raw, "symbols", True),
        "extra": extra,
        "nosimilar": _flag(raw, "nosimilar", False),
    }


def _pool(text, nosimilar):
    if not nosimilar:
        return text
    return "".join(ch for ch in text if ch not in _SIMILAR)


def generate_password(raw):
    policy = normalize_policy(raw)
    chosen = []
    if policy["upper"]:
        chosen.append(_pool(_UPPER, policy["nosimilar"]))
    if policy["lower"]:
        chosen.append(_pool(_LOWER, policy["nosimilar"]))
    if policy["digits"]:
        chosen.append(_pool(_DIGITS, policy["nosimilar"]))
    if policy["symbols"]:
        chosen.append(_pool(policy["extra"], policy["nosimilar"]))
    if not chosen:
        return {"ok": False, "msg": "Отметьте хотя бы один набор символов."}
    if any(not pool for pool in chosen):
        return {"ok": False, "msg": "В одном из наборов не осталось символов. Снимите «Без похожих» или добавьте другие знаки."}
    pools = chosen
    if policy["length"] < len(pools):
        return {"ok": False, "msg": "Длина меньше числа выбранных наборов. Увеличьте длину или снимите лишний набор."}
    alphabet = []
    for pool in pools:
        for ch in pool:
            if ch not in alphabet:
                alphabet.append(ch)
    picks = [secrets.choice(pool) for pool in pools]
    while len(picks) < policy["length"]:
        picks.append(secrets.choice("".join(alphabet)))
    index = len(picks) - 1
    while index > 0:
        swap = secrets.randbelow(index + 1)
        picks[index], picks[swap] = picks[swap], picks[index]
        index -= 1
    return {"ok": True, "password": "".join(picks), "policy": policy}


def empty_store():
    return {"groups": [], "items": [], "policy": normalize_policy({})}


def normalize(data):
    groups = []
    seen = set()
    for raw in (data or {}).get("groups") or []:
        if not isinstance(raw, dict):
            continue
        gid = safe_id(raw.get("id"))
        name = clean(raw.get("name"), 80).strip()
        if not gid or not name or gid in seen:
            continue
        seen.add(gid)
        groups.append({"id": gid, "name": name, "icon": group_icon(raw.get("icon"))})
    known = {row["id"] for row in groups}
    items = []
    seen_items = set()
    for raw in (data or {}).get("items") or []:
        if not isinstance(raw, dict):
            continue
        iid = safe_id(raw.get("id"))
        title = clean(raw.get("title"), 200).strip()
        if not iid or not title or iid in seen_items:
            continue
        kind = raw.get("kind")
        if kind not in ("key", "password"):
            kind = "password"
        gid = safe_id(raw.get("group_id"))
        if gid not in known:
            gid = ""
        seen_items.add(iid)
        row = {
            "id": iid,
            "group_id": gid,
            "kind": kind,
            "title": title,
            "login": clean(raw.get("login"), 200).strip(),
            "secret": clean(raw.get("secret"), 8000),
            "url": clean(raw.get("url"), 500).strip(),
            "note": clean(raw.get("note"), 4000),
            "updated": clean(raw.get("updated"), 19),
        }
        if kind == "password" and isinstance(raw.get("rule"), dict):
            row["rule"] = normalize_policy(raw.get("rule"))
        items.append(row)
    return {"groups": groups, "items": items, "policy": normalize_policy((data or {}).get("policy"))}


def seal_store(data):
    raw = json.dumps(normalize(data), ensure_ascii=False, separators=(",", ":"))
    return "KV1." + lic.aes_seal(raw, vault_key()) + "\n"


def open_store(text):
    text = (text or "").strip()
    if not text.startswith("KV1."):
        return None
    plain = lic.aes_open(text[4:].strip(), vault_key())
    if plain is None:
        return None
    try:
        data = json.loads(plain)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return normalize(data)


def read_vault(folder):
    path = vault_file(folder)
    if not os.path.isfile(path):
        return empty_store()
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise RuntimeError("Нет доступа к файлу хранилища: %s" % exc)
    data = open_store(text)
    if data is None:
        raise RuntimeError("Файл хранилища не прочитался и не был изменён.")
    return data


def write_vault(folder, data):
    path = vault_file(folder)
    tmp = "%s.%s.tmp" % (path, os.getpid())
    blob = seal_store(data)
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o640)
    except OSError:
        pass


def public_item(item):
    return {
        "id": item.get("id") or "",
        "group_id": item.get("group_id") or "",
        "kind": item.get("kind") or "password",
        "title": item.get("title") or "",
        "login": item.get("login") or "",
        "url": item.get("url") or "",
        "note": item.get("note") or "",
        "updated": item.get("updated") or "",
        "has_secret": bool(item.get("secret")),
        "rule": item.get("rule") or None,
    }


def _hay(item):
    parts = [
        item.get("title") or "",
        item.get("login") or "",
        item.get("url") or "",
        item.get("note") or "",
        item.get("secret") or "",
    ]
    return "\n".join(parts).lower()


def counts(data):
    return {"items": len(data.get("items") or []), "groups": len(data.get("groups") or [])}


def state(query=""):
    folder = current_folder()
    base = {
        "folder": folder,
        "ready": False,
        "need_folder": not bool(folder),
        "groups": [],
        "items": [],
        "counts": {"items": 0, "groups": 0},
        "free_items": FREE_ITEMS,
        "free_groups": FREE_GROUPS,
        "error": "",
        "file": VAULT_NAME,
        "policy": normalize_policy({}),
    }
    if not folder:
        return base
    try:
        data = read_vault(folder)
    except RuntimeError as exc:
        base["error"] = str(exc)
        return base
    base["ready"] = True
    base["counts"] = counts(data)
    base["policy"] = data.get("policy") or normalize_policy({})
    base["groups"] = [{"id": row["id"], "name": row["name"], "icon": row.get("icon") or "folder"} for row in data["groups"]]
    needle = (query or "").strip().lower()
    rows = []
    for item in data["items"]:
        if needle and needle not in _hay(item):
            continue
        rows.append(public_item(item))
    rows.sort(key=lambda row: ((row.get("title") or "").lower(), row.get("id") or ""))
    base["items"] = rows
    return base


def set_folder(path):
    folder = os.path.realpath(str(path or ""))
    if not folder.startswith("/volume") or not os.path.isdir(folder):
        return {"ok": False, "msg": "Выберите папку на томе NAS."}
    target = vault_file(folder)
    with locked():
        if os.path.isfile(target):
            try:
                with open(target, encoding="utf-8") as handle:
                    text = handle.read()
            except OSError as exc:
                return {"ok": False, "msg": "Нет доступа к файлу хранилища: %s" % exc}
            if open_store(text) is None:
                return {"ok": False, "msg": "Файл хранилища в этой папке не прочитался и не был изменён."}
        else:
            try:
                write_vault(folder, empty_store())
            except OSError as exc:
                return {"ok": False, "msg": "Не удалось создать хранилище: %s" % exc}
        write_settings({"folder": folder})
    log("Папка хранилища: %s" % folder)
    return {"ok": True, "folder": folder, "msg": "Хранилище в папке %s" % folder}


def _mutate(change):
    folder = current_folder()
    if not folder:
        return {"ok": False, "msg": "Сначала выберите папку хранилища."}
    with locked():
        try:
            data = read_vault(folder)
        except RuntimeError as exc:
            return {"ok": False, "msg": str(exc)}
        old_groups = list(data["groups"])
        old_items = list(data["items"])
        result = change(data)
        if not result.get("ok"):
            return result
        allowed, why = lic.allows_store(data["groups"], data["items"], old_groups, old_items)
        if not allowed:
            return {"ok": False, "msg": why}
        try:
            write_vault(folder, data)
        except OSError as exc:
            return {"ok": False, "msg": "Не удалось записать хранилище: %s" % exc}
        return result


def save_group(payload):
    payload = payload or {}
    name = clean(payload.get("name"), 80).strip()
    if not name:
        return {"ok": False, "msg": "Введите название группы."}
    icon = group_icon(payload.get("icon"))

    def change(data):
        gid = safe_id(payload.get("id"))
        for row in data["groups"]:
            if row["name"].lower() == name.lower() and row["id"] != gid:
                return {"ok": False, "msg": "Группа с таким названием уже есть."}
        if gid:
            for row in data["groups"]:
                if row["id"] == gid:
                    row["name"] = name
                    row["icon"] = icon
                    return {"ok": True, "id": gid, "msg": "Группа сохранена."}
            return {"ok": False, "msg": "Группа не найдена."}
        gid = new_id()
        data["groups"].append({"id": gid, "name": name, "icon": icon})
        return {"ok": True, "id": gid, "msg": "Группа создана."}

    result = _mutate(change)
    if result.get("ok"):
        log("Группа: %s" % name)
    return result


def save_policy(payload):
    policy = normalize_policy(payload)

    def change(data):
        data["policy"] = policy
        return {"ok": True, "policy": policy, "msg": "Общие правила сохранены."}

    result = _mutate(change)
    if result.get("ok"):
        log("Общие правила пароля сохранены")
    return result


def delete_group(group_id):
    gid = safe_id(group_id)
    if not gid:
        return {"ok": False, "msg": "Группа не выбрана."}

    def change(data):
        before = len(data["groups"])
        data["groups"] = [row for row in data["groups"] if row["id"] != gid]
        if len(data["groups"]) == before:
            return {"ok": False, "msg": "Группа не найдена."}
        for item in data["items"]:
            if item.get("group_id") == gid:
                item["group_id"] = ""
        return {"ok": True, "msg": "Группа удалена. Записи остались без группы."}

    result = _mutate(change)
    if result.get("ok"):
        log("Группа удалена")
    return result


def save_item(payload):
    payload = payload or {}
    title = clean(payload.get("title"), 200).strip()
    if not title:
        return {"ok": False, "msg": "Введите название."}
    kind = payload.get("kind")
    if kind not in ("key", "password"):
        return {"ok": False, "msg": "Выберите тип: ключ или пароль."}
    gid = safe_id(payload.get("group_id"))
    secret = clean(payload.get("secret"), 8000)

    def change(data):
        known = {row["id"] for row in data["groups"]}
        use_group = gid if gid in known else ""
        if gid and gid not in known:
            return {"ok": False, "msg": "Группа не найдена."}
        iid = safe_id(payload.get("id"))
        found = None
        for item in data["items"]:
            if item["id"] == iid:
                found = item
                break
        if secret == "********":
            if not found:
                return {"ok": False, "msg": "Введите ключ или пароль."}
            stored = found.get("secret") or ""
        else:
            stored = secret
        if not found and not stored:
            return {"ok": False, "msg": "Введите ключ или пароль."}
        row = {
            "id": iid or new_id(),
            "group_id": use_group,
            "kind": kind,
            "title": title,
            "login": clean(payload.get("login"), 200).strip(),
            "secret": stored,
            "url": clean(payload.get("url"), 500).strip(),
            "note": clean(payload.get("note"), 4000),
            "updated": _stamp(),
        }
        if kind == "password":
            if "rule" in payload:
                rule = payload.get("rule")
                if isinstance(rule, dict):
                    row["rule"] = normalize_policy(rule)
            elif found and isinstance(found.get("rule"), dict):
                row["rule"] = normalize_policy(found.get("rule"))
        if found:
            index = data["items"].index(found)
            data["items"][index] = row
        else:
            data["items"].append(row)
        return {"ok": True, "id": row["id"], "msg": "Запись сохранена."}

    result = _mutate(change)
    if result.get("ok"):
        log("Запись: %s" % title)
    return result


def delete_item(item_id):
    iid = safe_id(item_id)
    if not iid:
        return {"ok": False, "msg": "Запись не выбрана."}

    def change(data):
        before = len(data["items"])
        data["items"] = [item for item in data["items"] if item["id"] != iid]
        if len(data["items"]) == before:
            return {"ok": False, "msg": "Запись не найдена."}
        return {"ok": True, "msg": "Запись удалена."}

    result = _mutate(change)
    if result.get("ok"):
        log("Запись удалена")
    return result


def reveal(item_id):
    iid = safe_id(item_id)
    if not iid:
        return {"ok": False, "msg": "Запись не выбрана."}
    folder = current_folder()
    if not folder:
        return {"ok": False, "msg": "Сначала выберите папку хранилища."}
    with locked():
        try:
            data = read_vault(folder)
        except RuntimeError as exc:
            return {"ok": False, "msg": str(exc)}
    for item in data["items"]:
        if item["id"] == iid:
            return {
                "ok": True,
                "id": iid,
                "secret": item.get("secret") or "",
                "login": item.get("login") or "",
                "title": item.get("title") or "",
            }
    return {"ok": False, "msg": "Запись не найдена."}
