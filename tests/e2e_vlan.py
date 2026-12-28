#!/usr/bin/env python3
"""E2E виртуальной локальной сети: релей + хост + участник сопрягаются через виртуальные IP
(хост на 10.77.0.1 за «интернетом» релея, у хоста KYPBAcord нет публичного адреса — только исходящее
соединение к релею). Проверяет: выдачу VIP, список пиров, подключение по VIP с подтверждением хоста,
чат, файл туда-обратно с SHA-256, отказ при неверном токене сети.
"""
import atexit, base64, hashlib, json, os, re, shutil, signal, subprocess, sys, time, urllib.request, urllib.error

BIN = os.environ.get("KYPBACORD_BIN", "target/release/kypbacord")
ROOT = os.environ.get("KYPBACORD_VLAN_E2E_ROOT", "/tmp/kbtest-vlan-e2e")
shutil.rmtree(ROOT, ignore_errors=True)
for d in ("relaycfg", "hostcfg", "clientcfg", "badcfg"):
    os.makedirs(f"{ROOT}/{d}")

procs = []
def start(name, cfgdir, uiport, extra=None):
    env = dict(os.environ, KYPBACORD_CONFIG_DIR=cfgdir)
    cmd = [BIN, "--no-browser", "--ui-port", str(uiport)] + (extra or [])
    p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(p)
    return p

def cleanup():
    for p in procs:
        try: p.send_signal(signal.SIGTERM)
        except Exception: pass
    for p in procs:
        try: p.wait(timeout=5)
        except Exception:
            try: p.kill()
            except Exception: pass
atexit.register(cleanup)

def token(uiport):
    for _ in range(75):
        try:
            html = urllib.request.urlopen(f"http://127.0.0.1:{uiport}/", timeout=3).read().decode()
            m = re.search(r'name="kypbacord-token" content="([0-9a-f]+)"', html)
            if m: return m.group(1)
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("UI не поднялся на порту %s" % uiport)

def api(uiport, tok, path, obj=None):
    data = json.dumps(obj).encode() if obj is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{uiport}{path}", data=data,
        method="POST" if data else "GET",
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

def wait_for(fn, desc, timeout=25):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if fn(): return
        time.sleep(0.25)
    raise RuntimeError("Timeout: " + desc)

RELAY_PORT, HOST_UI, CLIENT_UI, BAD_UI, HOST_PORT = 24880, 24878, 24879, 24881, 24777
NET, NET_TOKEN = "testnet", "netsecret-1"

# релей отдельным процессом (без UI)
env = dict(os.environ, KYPBACORD_CONFIG_DIR=f"{ROOT}/relaycfg")
relay = subprocess.Popen([BIN, "--relay", "--relay-port", str(RELAY_PORT), "--relay-token", NET_TOKEN],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
procs.append(relay)
time.sleep(0.8)
assert relay.poll() is None, "relay exited early"
print("relay up on", RELAY_PORT)

start("host", ROOT+"/hostcfg", HOST_UI)
start("client", ROOT+"/clientcfg", CLIENT_UI)
htok, ctok = token(HOST_UI), token(CLIENT_UI)

s, v = api(HOST_UI, htok, "/api/host/create",
           {"login": "owner", "name": "Хозяин", "password": "secret123", "data_dir": ROOT+"/hostdata", "port": HOST_PORT})
assert s == 200 and v.get("ok"), (s, v)
print("host created (local port %d)" % HOST_PORT)

# хост включает виртуальную сеть (исходящее соединение к релею, получает 10.77.0.1)
s, v = api(HOST_UI, htok, "/api/vlan/enable", {"relay_addr": f"127.0.0.1:{RELAY_PORT}", "net": NET, "token": NET_TOKEN})
assert s == 200 and v.get("ok"), (s, v)
wait_for(lambda: (state(HOST_UI, htok).get("virtual_lan") or {}).get("my_vip") == "10.77.0.1",
         "host vip 10.77.0.1")
print("host virtual lan:", state(HOST_UI, htok)["virtual_lan"])

# участник включает виртуальную сеть и проброс 24777 -> host:24777
s, v = api(CLIENT_UI, ctok, "/api/vlan/enable",
           {"relay_addr": f"127.0.0.1:{RELAY_PORT}", "net": NET, "token": NET_TOKEN,
            "mappings": [{"local_port": 24788, "peer_vip": "host", "peer_port": HOST_PORT, "proto": "tcp"}]})
assert s == 200 and v.get("ok"), (s, v)
wait_for(lambda: (state(CLIENT_UI, ctok).get("virtual_lan") or {}).get("connected")
         and state(CLIENT_UI, ctok)["virtual_lan"]["my_vip"] not in ("", "10.77.0.1"),
         "client vip")
cv = state(CLIENT_UI, ctok)["virtual_lan"]
print("client virtual lan:", cv)
peers = {p["vip"]: p for p in cv["peers"]}
assert "10.77.0.1" in peers and peers["10.77.0.1"]["role"] == "host", peers
print("peers via relay OK:", peers)

# устройство с неверным токеном сети не должно зарегистрироваться
start("bad", ROOT+"/badcfg", BAD_UI)
btok = token(BAD_UI)
s, v = api(BAD_UI, btok, "/api/vlan/enable", {"relay_addr": f"127.0.0.1:{RELAY_PORT}", "net": NET, "token": "wrong-token"})
assert s == 200, (s, v)
time.sleep(3.0)
bv = state(BAD_UI, btok).get("virtual_lan") or {}
assert not bv.get("connected") and not bv.get("my_vip"), bv
print("wrong network token rejected OK")

# подключение участника к хосту ПО ВИРТУАЛЬНОМУ IP (через релей)
s, v = api(CLIENT_UI, ctok, "/api/connect",
           {"addr": f"10.77.0.1:{HOST_PORT}", "login": "owner", "password": "secret123", "name": "Алиса"})
assert s == 200 and v.get("ok"), (s, v)
wait_for(lambda: state(HOST_UI, htok)["pending"], "pending via vlan")
pend = state(HOST_UI, htok)["pending"][0]
print("pending via virtual IP:", pend["name"], pend["fp"][:8])
s, v = api(HOST_UI, htok, "/api/approve", {"fp": pend["fp"]})
assert s == 200
wait_for(lambda: state(CLIENT_UI, ctok)["status"] == "online", "client online via vlan")
parts = state(CLIENT_UI, ctok)["participants"]
print("client participants:", [(p["name"], p["paired"], p["online"], p.get("vip")) for p in parts])
host_part = [p for p in parts if p["name"] == "Хозяин"]
assert host_part and host_part[0].get("vip") == "10.77.0.1", parts
print("pairing over virtual LAN OK; host vip visible OK")

api(CLIENT_UI, ctok, "/api/chat", {"text": "Привет из виртуальной сети!"})
api(HOST_UI, htok, "/api/chat", {"text": "И тебе привет по туннелю!"})
time.sleep(0.8)
chatlog = open(ROOT+"/hostdata/chat.jsonl", encoding="utf-8").read()
assert "Привет из виртуальной сети" in chatlog and "И тебе привет по туннелю" in chatlog
print("chat over relay stored on host OK")

# файл 100 КБ туда-обратно через виртуальную сеть
blob = bytes((i * 37 + 11) % 256 for i in range(100_000))
sha = hashlib.sha256(blob).hexdigest()
s, v = api(CLIENT_UI, ctok, "/api/file/start", {"name": "vlan.bin", "size": len(blob)})
assert s == 200 and v.get("fid"), (s, v)
fid = v["fid"]
s, v = api(CLIENT_UI, ctok, "/api/file/chunk", {"fid": fid, "data": base64.b64encode(blob).decode()})
assert s == 200, (s, v)
s, v = api(CLIENT_UI, ctok, "/api/file/finish", {"fid": fid})
assert s == 200, (s, v)
wait_for(lambda: os.path.exists(f"{ROOT}/hostdata/files/{fid}.blob"), "blob on host via vlan")
assert hashlib.sha256(open(f"{ROOT}/hostdata/files/{fid}.blob", "rb").read()).hexdigest() == sha
s, v = api(CLIENT_UI, ctok, "/api/file/fetch", {"fid": fid, "name": "vlan.bin", "size": len(blob), "sha256": sha})
assert s == 200, (s, v)
wait_for(lambda: os.path.exists(f"{ROOT}/clientcfg/downloads/{fid}.blob")
         and hashlib.sha256(open(f"{ROOT}/clientcfg/downloads/{fid}.blob", "rb").read()).hexdigest() == sha,
         "download via vlan")
print("file up/down over virtual LAN sha OK")

# переподключение по локальному адресу через проброс виртуальной сети (host:24777)
assert any(m["local_port"] == 24788 for m in (state(CLIENT_UI, ctok).get("virtual_lan") or {}).get("mappings", [])), \
    state(CLIENT_UI, ctok)["virtual_lan"]
api(CLIENT_UI, ctok, "/api/disconnect", {})
time.sleep(0.5)
s, v = api(CLIENT_UI, ctok, "/api/connect",
           {"addr": f"127.0.0.1:24788", "login": "owner", "password": "secret123", "name": "Алиса"})
assert s == 200 and v.get("ok"), (s, v)
wait_for(lambda: state(CLIENT_UI, ctok)["status"] == "online", "client online via port mapping")
print("reconnect via local port mapping OK")

# UDP-проброс: эхо-сервер на «устройстве хоста» (тот же процесс теста = локальный сервис хоста)
import socket as _socket, threading as _threading
echo_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
echo_sock.bind(("127.0.0.1", 24890))
def _echo():
    while True:
        try:
            data, addr = echo_sock.recvfrom(65536)
        except OSError:
            return
        echo_sock.sendto(b"echo:" + data, addr)
_threading.Thread(target=_echo, daemon=True).start()
s, v = api(CLIENT_UI, ctok, "/api/vlan/mapping/add",
           {"local_port": 24891, "peer_vip": "host", "peer_port": 24890, "proto": "udp"})
assert s == 200 and v.get("ok"), (s, v)
time.sleep(0.5)
us = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
us.settimeout(3)
us.sendto(b"ping-udp", ("127.0.0.1", 24891))
data, _ = us.recvfrom(65536)
assert data == b"echo:ping-udp", data
print("UDP port mapping OK")

print("ALL VLAN E2E PASSED")
