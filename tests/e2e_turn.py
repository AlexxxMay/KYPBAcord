#!/usr/bin/env python3
"""E2E локального TURN-шлюза: медиапакеты браузеров (STUN/TURN) проходят через интернет —
устройство A (хост, 10.77.0.1) и устройство B (участник, 10.77.0.2) за релеем;
клиент A делает Allocate на своём loopback-TURN, шлёт Send Indication на relayed-адрес B,
клиент B получает Data Indication и отвечает ChannelData; затем наоборот через ChannelData.
Это ровно тот путь, по которому пойдёт медиа WebRTC звонков/трансляций.
"""
import atexit, json, os, random, re, shutil, signal, socket, struct, subprocess, time, urllib.request, urllib.error

BIN = os.environ.get("KYPBACORD_BIN", "target/release/kypbacord")
ROOT = os.environ.get("KYPBACORD_TURN_E2E_ROOT", "/tmp/kbtest-turn-e2e")
shutil.rmtree(ROOT, ignore_errors=True)
for d in ("relaycfg", "hostcfg", "clientcfg"):
    os.makedirs(f"{ROOT}/{d}")

procs = []
def start(cfgdir, uiport, turn_port=None, extra=None):
    env = dict(os.environ, KYPBACORD_CONFIG_DIR=cfgdir)
    if turn_port is not None:
        env["KYPBACORD_TURN_PORT"] = str(turn_port)
    p = subprocess.Popen([BIN, "--no-browser", "--ui-port", str(uiport)] + (extra or []),
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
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

# --- минимальный STUN/TURN клиент ---
MAGIC = 0x2112A442
def xor_addr(ip, port):
    parts = [int(x) for x in ip.split(".")]
    xport = port ^ (MAGIC >> 16)
    xip = [(parts[i] ^ ((MAGIC >> (24 - 8 * i)) & 0xFF)) for i in range(4)]
    return b"\x00\x01" + struct.pack(">H", xport) + bytes(xip)

def decode_xor(v):
    xport = struct.unpack(">H", v[2:4])[0] ^ (MAGIC >> 16)
    xip = ".".join(str(v[4 + i] ^ ((MAGIC >> (24 - 8 * i)) & 0xFF)) for i in range(4))
    return xip, xport

def build_msg(mtype, attrs):
    body = b""
    for t, v in attrs:
        body += struct.pack(">HH", t, len(v)) + v
        while len(body) % 4:
            body += b"\x00"
    txn = bytes(random.randrange(256) for _ in range(12))
    return struct.pack(">HHI", mtype, len(body), MAGIC) + txn + body

def parse_attrs(body):
    out = {}
    i = 0
    while i + 4 <= len(body):
        t, l = struct.unpack(">HH", body[i:i + 4])
        out.setdefault(t, []).append(body[i + 4:i + 4 + l])
        i += 4 + ((l + 3) & ~3)
    return out

class TurnClient:
    def __init__(self, server_port):
        self.server = ("127.0.0.1", server_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(5)

    def request(self, mtype, attrs, expect_type):
        self.sock.sendto(build_msg(mtype, attrs), self.server)
        data, _ = self.sock.recvfrom(65536)
        rt = struct.unpack(">H", data[:2])[0]
        assert rt == expect_type, (hex(rt), hex(expect_type), data[:40])
        mlen = struct.unpack(">H", data[2:4])[0]
        return parse_attrs(data[20:20 + mlen])

    def binding(self):
        a = self.request(0x0001, [], 0x0101)
        return decode_xor(a[0x0020][0])

    def allocate(self):
        a = self.request(0x0003, [], 0x0103)
        return decode_xor(a[0x0016][0])  # relayed

    def create_permission(self, ip, port):
        self.request(0x0008, [(0x001C, xor_addr(ip, port))], 0x0108)

    def channel_bind(self, channel, ip, port):
        self.request(0x0009, [(0x000C, struct.pack(">H", channel)), (0x001C, xor_addr(ip, port))], 0x0109)

    def send_indication(self, ip, port, payload):
        self.sock.sendto(build_msg(0x0016, [(0x001C, xor_addr(ip, port)), (0x0019, payload)]), self.server)

    def send_channel(self, channel, payload):
        self.sock.sendto(struct.pack(">HH", channel, len(payload)) + payload, self.server)

    def recv_media(self, timeout=10):
        """Возвращает ('data', (ip,port), payload) или ('channel', num, payload)."""
        self.sock.settimeout(timeout)
        data, _ = self.sock.recvfrom(65536)
        if data and (data[0] & 0xC0) == 0x40:
            ch, ln = struct.unpack(">HH", data[:4])
            return ("channel", ch, data[4:4 + ln])
        mtype = struct.unpack(">H", data[:2])[0]
        assert mtype == 0x0017, hex(mtype)
        mlen = struct.unpack(">H", data[2:4])[0]
        attrs = parse_attrs(data[20:20 + mlen])
        return ("data", decode_xor(attrs[0x001C][0]), attrs[0x0019][0])

RELAY_PORT, HOST_UI, CLIENT_UI, HOST_PORT = 24980, 24978, 24979, 24777
NET, NET_TOKEN = "turnnet", "turnsecret-1"
TURN_A, TURN_B = 3481, 3482

env = dict(os.environ, KYPBACORD_CONFIG_DIR=f"{ROOT}/relaycfg")
relay = subprocess.Popen([BIN, "--relay", "--relay-port", str(RELAY_PORT), "--relay-token", NET_TOKEN],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
procs.append(relay)
time.sleep(0.8)
assert relay.poll() is None, "relay exited early"
print("relay up")

start(ROOT + "/hostcfg", HOST_UI, turn_port=TURN_A)
start(ROOT + "/clientcfg", CLIENT_UI, turn_port=TURN_B)
htok, ctok = token(HOST_UI), token(CLIENT_UI)

s, v = api(HOST_UI, htok, "/api/host/create",
           {"login": "owner", "name": "Хозяин", "password": "secret123", "data_dir": ROOT + "/hostdata", "port": HOST_PORT})
assert s == 200 and v.get("ok"), (s, v)
for ui, tk in ((HOST_UI, htok), (CLIENT_UI, ctok)):
    s, v = api(ui, tk, "/api/vlan/enable", {"relay_addr": f"127.0.0.1:{RELAY_PORT}", "net": NET, "token": NET_TOKEN})
    assert s == 200 and v.get("ok"), (s, v)
wait_for(lambda: (state(HOST_UI, htok).get("virtual_lan") or {}).get("my_vip") == "10.77.0.1", "host vip")
wait_for(lambda: (state(CLIENT_UI, ctok).get("virtual_lan") or {}).get("my_vip") == "10.77.0.2", "client vip")
print("both devices in virtual LAN; local TURNs:", TURN_A, TURN_B)

A = TurnClient(TURN_A)   # клиент на устройстве хоста
B = TurnClient(TURN_B)   # клиент на устройстве участника

mapped = A.binding()
print("A binding mapped:", mapped)
relayed_a = A.allocate()
print("A relayed:", relayed_a)
assert relayed_a == ("10.77.0.1", TURN_A), relayed_a
relayed_b = B.allocate()
print("B relayed:", relayed_b)
assert relayed_b == ("10.77.0.2", TURN_B), relayed_b

A.create_permission(*relayed_b)
B.create_permission(*relayed_a)
print("permissions OK")

# A -> B Send Indication через интернет (релей)
for _ in range(5):
    A.send_indication(*relayed_b, b"hello-from-A")
    try:
        kind, peer, payload = B.recv_media(timeout=3)
        break
    except (socket.timeout, AssertionError):
        continue
else:
    raise RuntimeError("B did not receive Data indication from A")
print("B received:", kind, peer, payload)
assert payload == b"hello-from-A", payload
assert peer[0] == "10.77.0.1", peer

# B -> A через ChannelData (B заранее биндит канал на A)
B.channel_bind(0x4000, *relayed_a)
for _ in range(5):
    B.send_channel(0x4000, b"reply-from-B")
    try:
        kind, ch_or_peer, made_payload = A.recv_media(timeout=3)
        break
    except (socket.timeout, AssertionError):
        continue
else:
    raise RuntimeError("A did not receive media from B")
print("A received:", kind, ch_or_peer, made_payload)
assert made_payload == b"reply-from-B", made_payload

# A -> B через ChannelData (A биндит канал на B)
A.channel_bind(0x4001, *relayed_b)
for _ in range(5):
    A.send_channel(0x4001, b"channel-A-to-B")
    try:
        kind, ch, payload = B.recv_media(timeout=3)
        break
    except (socket.timeout, AssertionError):
        continue
else:
    raise RuntimeError("B did not receive ChannelData from A")
print("B received channel:", kind, ch, payload)
assert kind == "channel" and ch == 0x4000 and payload == b"channel-A-to-B", (kind, ch, payload)

print("ALL TURN E2E PASSED")
