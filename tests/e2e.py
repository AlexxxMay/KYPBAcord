import atexit
import json, os, re, subprocess, sys, time, urllib.request, hashlib, shutil, signal

BIN = os.environ.get("KYPBACORD_BIN", "target/release/kypbacord")
ROOT = os.environ.get("KYPBACORD_E2E_ROOT", "/tmp/kbtest-e2e")
shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(ROOT + "/hostcfg"); os.makedirs(ROOT + "/clientcfg")

procs = []
def start(name, cfgdir, uiport):
    env = dict(os.environ, KYPBACORD_CONFIG_DIR=cfgdir)
    p = subprocess.Popen([BIN, "--no-browser", "--ui-port", str(uiport)], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(p)
    return p

def token(uiport):
    for _ in range(50):
        try:
            html = urllib.request.urlopen(f"http://127.0.0.1:{uiport}/", timeout=3).read().decode()
            m = re.search(r'name="kypbacord-token" content="([0-9a-f]+)"', html)
            if m: return m.group(1)
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("UI не поднялся на порту %s" % uiport)

def api(uiport, tok, path, obj=None):
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{uiport}{path}", data=data, method="POST" if data else "GET",
                                 headers={"X-Kypbacord-Token": tok, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")

def state(uiport, tok):
    s, v = api(uiport, tok, "/api/state")
    assert s == 200, (s, v)
    return v

def wait_for(fn, desc, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if fn(): return
        time.sleep(0.25)
    raise RuntimeError("Timeout: " + desc)

host_ui, client_ui, host_port = 24778, 24779, 24777
start("host", ROOT+"/hostcfg", host_ui)
start("client", ROOT+"/clientcfg", client_ui)
htok, ctok = token(host_ui), token(client_ui)
print("tokens ok")

s, v = api(host_ui, htok, "/api/host/create", {"login":"owner","name":"Хозяин","password":"secret123","data_dir":ROOT+"/hostdata","port":host_port})
assert s == 200 and v.get("ok"), (s, v)
print("host created+started")

# автопоиск: клиент должен увидеть хост по маяку локальной сети
wait_for(lambda: any(d.get("addr","").endswith(f":{host_port}") for d in state(client_ui, ctok).get("discovered_hosts", [])), "discovered host via beacon", timeout=20)
disc = [d for d in state(client_ui, ctok)["discovered_hosts"] if d["addr"].endswith(f":{host_port}")][0]
print("discovered host:", disc)
assert disc.get("login") == "owner", disc

# код-приглашение хоста
s, v = api(host_ui, htok, "/api/invite")
assert s == 200 and v.get("ok") and v.get("code","").startswith("kypbacord://join?") and "addr=" in v["code"], (s, v)
print("invite code OK:", v["code"][:80] + "...")

s, v = api(client_ui, ctok, "/api/connect", {"addr":disc["addr"],"login":"owner","password":"secret123","name":"Алиса"})
assert s == 200 and v.get("ok"), (s, v)
wait_for(lambda: state(host_ui, htok)["pending"], "pending approval")
pend = state(host_ui, htok)["pending"][0]
print("pending:", pend["name"], pend["fp"][:8])
s, v = api(host_ui, htok, "/api/approve", {"fp": pend["fp"]})
assert s == 200
wait_for(lambda: state(client_ui, ctok)["status"] == "online", "client online")
print("client online, participants:", [(p["name"], p["paired"], p["online"]) for p in state(client_ui, ctok)["participants"]])

api(client_ui, ctok, "/api/chat", {"text":"Привет от Алисы!"})
api(host_ui, htok, "/api/chat", {"text":"Привет, Алиса! Это хост."})
time.sleep(0.8)
chatlog = open(ROOT+"/hostdata/chat.jsonl", encoding="utf-8").read()
assert "Привет от Алисы" in chatlog and "Это хост" in chatlog, "chat not stored on host"
print("chat stored on host OK")

# файл 300 КБ
import base64, random
random.seed(42)
blob = bytes(random.randrange(256) for _ in range(300_000))
sha = hashlib.sha256(blob).hexdigest()
s, v = api(client_ui, ctok, "/api/file/start", {"name":"отчёт.bin","size":len(blob)})
assert s == 200 and v.get("fid"), (s, v)
fid = v["fid"]
off = 0
while off < len(blob):
    part = blob[off:off+262144]
    s, v = api(client_ui, ctok, "/api/file/chunk", {"fid":fid,"data":base64.b64encode(part).decode()})
    assert s == 200, (s, v)
    off += len(part)
s, v = api(client_ui, ctok, "/api/file/finish", {"fid":fid})
assert s == 200, (s, v)
wait_for(lambda: os.path.exists(f"{ROOT}/hostdata/files/{fid}.blob"), "blob on host")
got = open(f"{ROOT}/hostdata/files/{fid}.blob","rb").read()
assert hashlib.sha256(got).hexdigest() == sha, "host blob sha mismatch"
print("upload to host sha OK", fid)

# скачивание клиентом обратно
s, v = api(client_ui, ctok, "/api/file/fetch", {"fid":fid,"name":"отчёт.bin","size":len(blob),"sha256":sha})
assert s == 200, (s, v)
wait_for(lambda: os.path.exists(f"{ROOT}/clientcfg/downloads/{fid}.blob") and
         hashlib.sha256(open(f"{ROOT}/clientcfg/downloads/{fid}.blob","rb").read()).hexdigest()==sha, "client download")
print("download to client sha OK")

# хост отключает участника (разрыв сопряжения)
fp = pend["fp"]
s, v = api(host_ui, htok, "/api/kick", {"fp": fp})
assert s == 200
wait_for(lambda: not state(client_ui, ctok)["has_saved_pairing"], "pairing cleared after kick")
print("kick/unpair OK, client has_saved_pairing =", state(client_ui, ctok)["has_saved_pairing"])

# повторное подключение с паролем -> снова pending -> approve
api(client_ui, ctok, "/api/connect", {"addr":f"127.0.0.1:{host_port}","login":"owner","password":"secret123","name":"Алиса"})
wait_for(lambda: state(host_ui, htok)["pending"], "pending 2")
api(host_ui, htok, "/api/approve", {"fp": state(host_ui, htok)["pending"][0]["fp"]})
wait_for(lambda: state(client_ui, ctok)["status"] == "online", "client re-online")
print("re-pairing OK")

# разрыв соединения (не сопряжения) + автоподключение по токену
api(client_ui, ctok, "/api/disconnect", {})
time.sleep(0.5)
assert state(client_ui, ctok)["has_saved_pairing"]
s, v = api(client_ui, ctok, "/api/reconnect", {})
assert s == 200, (s, v)
wait_for(lambda: state(client_ui, ctok)["status"] == "online", "auto reconnect", timeout=20)
print("auto-reconnect by token OK")

# неверный пароль отклоняется
api(client_ui, ctok, "/api/disconnect", {})
api(client_ui, ctok, "/api/connect", {"addr":f"127.0.0.1:{host_port}","login":"owner","password":"WRONGPASS","name":"Боб"})
time.sleep(1.5)
st = state(client_ui, ctok)
assert st["status"] != "online", st
print("wrong password rejected OK, status:", st["status"], "| err:", st["last_error"][:60])

print("ALL E2E PASSED")

import atexit as _a
def _cleanup():
    for p in procs:
        try: p.send_signal(signal.SIGTERM)
        except Exception: pass
_a.register(_cleanup)
