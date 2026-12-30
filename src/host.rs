//! Ядро хоста: TCP-слушатель, рукопожатие, одобрение сопряжений, ретрансляция чата/сигналов,
//! хранение чата и файлов в папке данных хоста. Хост — единственная точка встречи участников;
//! сторонних серверов нет, трафик идёт только между сопряжёнными устройствами.

use crate::json::{Json, s};
use crate::proto::*;
use crate::sha256::Sha256;
use crate::state::{AppState, CmdTx, OutCmd, Participant, PendingInfo, Uplink};
use crate::store::{ChatStore, FileMeta, HostConfig, Paired};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

struct PeerConn {
    tx: crate::state::CmdTx,
    name: String,
    conn_id: String,
}

struct Upload {
    from_fp: String,
    from_name: String,
    name: String,
    #[allow(dead_code)]
    declared_size: u64,
    received: u64,
    sha: Sha256,
    file: std::fs::File,
}

#[derive(Clone)]
struct CallState {
    audio: bool,
    video: bool,
    screen: bool,
    label: String,
}

pub struct HostCore {
    cfg: Mutex<HostConfig>,
    store: Mutex<ChatStore>,
    paired: Mutex<Vec<Paired>>,
    peers: Mutex<HashMap<String, PeerConn>>,
    pending_decide: Mutex<HashMap<String, mpsc::Sender<bool>>>,
    pending_info: Mutex<HashMap<String, PendingInfo>>,
    uploads: Mutex<HashMap<String, Upload>>,
    download_ack: Mutex<HashMap<String, mpsc::Sender<u64>>>,
    call: Mutex<HashMap<String, CallState>>,
    failures: Mutex<HashMap<String, (u32, u64)>>,
    pub stop: Arc<AtomicBool>,
    state: Arc<AppState>,
    listener_port: u16,
}

pub fn start_host(state: Arc<AppState>, cfg: HostConfig, data_dir: PathBuf) -> Result<Arc<HostCore>, String> {
    let store = ChatStore::new(&data_dir).map_err(|e| format!("Не удалось открыть папку данных {}: {}", data_dir.display(), e))?;
    let paired = crate::store::load_paired();
    let port = cfg.port;
    let listener = TcpListener::bind(("0.0.0.0", port)).map_err(|e| format!("Не удалось занять порт {}: {}", port, e))?;
    listener.set_nonblocking(true).map_err(|e| format!("Ошибка сокета: {}", e))?;
    let core = Arc::new(HostCore {
        cfg: Mutex::new(cfg),
        store: Mutex::new(store),
        paired: Mutex::new(paired),
        peers: Mutex::new(HashMap::new()),
        pending_decide: Mutex::new(HashMap::new()),
        pending_info: Mutex::new(HashMap::new()),
        uploads: Mutex::new(HashMap::new()),
        download_ack: Mutex::new(HashMap::new()),
        call: Mutex::new(HashMap::new()),
        failures: Mutex::new(HashMap::new()),
        stop: Arc::new(AtomicBool::new(false)),
        state: state.clone(),
        listener_port: port,
    });
    let host_name = core.cfg.lock().unwrap().name.clone();
    state.set_mode(crate::state::Mode::Host, &host_name, "host");
    state.set_data_dir(&data_dir.to_string_lossy());
    state.set_port(port);
    state.set_uplink(Some(Uplink::Host(core.clone())));
    state.set_status("online");
    state.clear_error();
    let c2 = core.clone();
    std::thread::spawn(move || accept_loop(listener, c2));
    // Маяк автопоиска: участники в локальной сети увидят этот хост в списке.
    crate::discovery::spawn_broadcaster(core.clone());
    eprintln!("[kypbacord] Хост «{}» слушает порт {} (TCP), данные: {}", host_name, port, data_dir.display());
    Ok(core)
}

impl HostCore {
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Данные для маяка автопоиска: (имя, логин, порт).
    pub fn advertised(&self) -> (String, String, u16) {
        let c = self.cfg.lock().unwrap();
        (c.name.clone(), c.login.clone(), c.port)
    }
}

pub fn stop_host(core: &HostCore) {
    core.stop.store(true, Ordering::SeqCst);
    // разбудить accept не обязательно (поллинг 100 мс), но соединения закрываем явно
    let peers: Vec<_> = core.peers.lock().unwrap().values().map(|p| p.tx.clone()).collect();
    for tx in peers { let _ = tx.send(OutCmd::Close); }
    let _ = TcpStream::connect(("127.0.0.1", core.listener_port));
}

fn accept_loop(listener: TcpListener, core: Arc<HostCore>) {
    while !core.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, addr)) => {
                let c = core.clone();
                std::thread::spawn(move || {
                    // Паника в обработчике соединения не должна ронять хост (Стабильность).
                    let stream2 = stream;
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        handle_conn(stream2, addr, c);
                    }));
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    eprintln!("[kypbacord] Хост остановлен.");
}

fn record_failure(core: &HostCore, ip: &str) -> bool {
    // true = слишком много попыток, соединение надо отклонить
    let now = crate::util::unix_secs();
    let mut f = core.failures.lock().unwrap();
    let e = f.entry(ip.to_string()).or_insert((0, now));
    if now - e.1 > 60 { *e = (0, now); }
    e.0 += 1;
    e.0 > 10
}

fn handle_conn(mut stream: TcpStream, addr: SocketAddr, core: Arc<HostCore>) {
    let ip = addr.ip().to_string();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);
    // 1) hello
    let hello = match read_json(&mut stream) { Some(v) => v, None => return };
    if hello.get("t").and_then(|x| x.as_str()) != Some("hello") || hello.get("v").and_then(|x| x.as_i64()) != Some(PROTOCOL_VERSION) {
        let _ = write_json(&mut stream, &Json::obj(vec![("t", s("error")), ("code", s("bad_proto"))]));
        return;
    }
    let login = hello.get("login").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let fp = hello.get("fp").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let name = hello.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let c_epk_b64 = hello.get("epk").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let c_nonce_b64 = hello.get("nonce").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut c_epk = [0u8; 32];
    let mut c_nonce = [0u8; 16];
    let ok_parse = crate::util::b64_decode(&c_epk_b64).map(|v| v.len() == 32).unwrap_or(false)
        && crate::util::b64_decode(&c_nonce_b64).map(|v| v.len() == 16).unwrap_or(false)
        && fp.len() == 32 && fp.chars().all(|c| c.is_ascii_hexdigit())
        && valid_name(&name);
    if !ok_parse {
        let _ = write_json(&mut stream, &Json::obj(vec![("t", s("error")), ("code", s("bad_hello"))]));
        return;
    }
    c_epk.copy_from_slice(&crate::util::b64_decode(&c_epk_b64).unwrap());
    c_nonce.copy_from_slice(&crate::util::b64_decode(&c_nonce_b64).unwrap());

    let (cfg_login, cfg_name, salt, pwk, iter) = {
        let c = core.cfg.lock().unwrap();
        (c.login.clone(), c.name.clone(), c.salt.clone(), c.pwk.clone(), c.iter)
    };
    let login_ok = login == cfg_login;
    // Если логин неверный — выдаём случайную соль и всё равно идём до auth (не раскрываем, что именно не так)
    let chal_salt = if login_ok { salt.clone() } else { crate::util::random_bytes(16) };
    let mut h_eph_priv = [0u8; 32];
    crate::platform::fill_random(&mut h_eph_priv);
    let h_epk = crate::x25519::basepoint(&h_eph_priv);
    let h_nonce = crate::util::random_bytes(16);
    let chal = Json::obj(vec![
        ("t", s("challenge")),
        ("epk", s(&crate::util::b64_encode(&h_epk))),
        ("nonce", s(&crate::util::b64_encode(&h_nonce))),
        ("salt", s(&crate::util::b64_encode(&chal_salt))),
        ("iter", crate::json::i(iter as i64)),
    ]);
    if write_json(&mut stream, &chal).is_err() { return; }

    // 2) auth
    let auth = match read_json(&mut stream) { Some(v) => v, None => return };
    if auth.get("t").and_then(|x| x.as_str()) != Some("auth") { return; }
    let paired_rec = core.paired.lock().unwrap().iter().find(|p| p.fp == fp).cloned();
    let mut auth_key: Option<Vec<u8>> = None;
    if login_ok {
        if let Some(proof_b64) = auth.get("pw").and_then(|x| x.as_str()) {
            if let Some(proof) = crate::util::b64_decode(proof_b64) {
                let expect = pw_proof(&pwk, &c_nonce, &h_nonce, &login);
                if crate::sha256::ct_eq(&expect, &proof) { auth_key = Some(pwk.clone()); }
            }
        }
        if auth_key.is_none() {
            if let (Some(proof_b64), Some(rec)) = (auth.get("tok").and_then(|x| x.as_str()), &paired_rec) {
                if let Some(proof) = crate::util::b64_decode(proof_b64) {
                    let expect = tok_proof(&rec.token_key, &c_nonce, &h_nonce, &fp);
                    if crate::sha256::ct_eq(&expect, &proof) { auth_key = Some(rec.token_key.clone()); }
                }
            }
        }
    }
    let auth_key = match auth_key {
        Some(k) => k,
        None => {
            let too_many = record_failure(&core, &ip);
            let _ = write_json(&mut stream, &Json::obj(vec![("t", s("error")), ("code", s("auth_failed"))]));
            if too_many { std::thread::sleep(Duration::from_secs(2)); }
            return;
        }
    };
    core.failures.lock().unwrap().remove(&ip);

    // имя не должно совпадать с именем хоста или уже подключённым участником (другой fp)
    {
        let dup = core.peers.lock().unwrap().iter().any(|(k, p)| k != &fp && p.name.eq_ignore_ascii_case(&name));
        if dup || name.eq_ignore_ascii_case(&cfg_name) {
            let _ = write_json(&mut stream, &Json::obj(vec![("t", s("error")), ("code", s("name_taken"))]));
            return;
        }
    }
    // переподключение того же устройства: старое соединение закрываем
    let online_count = core.peers.lock().unwrap().keys().filter(|k| *k != &fp).count();
    if online_count >= MAX_PARTICIPANTS - 1 {
        let _ = write_json(&mut stream, &Json::obj(vec![("t", s("error")), ("code", s("room_full"))]));
        return;
    }

    let shared = match crate::x25519::scalarmult_checked(&h_eph_priv, &c_epk) {
        Some(s) => s,
        None => {
            let _ = write_json(&mut stream, &Json::obj(vec![("t", s("error")), ("code", s("bad_key"))]));
            return;
        }
    };
    let (c2h_key, h2c_key) = derive_session_keys(&shared, &auth_key, &c_nonce, &h_nonce);
    let decode = DecSession::new(c2h_key);
    // писательский поток
    let (tx, rx) = mpsc::channel::<OutCmd>();
    let conn_id = crate::util::random_id(8);
    let write_stream = match stream.try_clone() { Ok(s) => s, Err(_) => return };
    let write_key = h2c_key;
    let mut w_iso = write_stream;
    std::thread::spawn(move || {
        let mut enc = EncSession::new(write_key);
        let mut w = w_iso;
        while let Ok(cmd) = rx.recv() {
            match cmd {
                OutCmd::Msg(v) => {
                    let data = crate::json::to_string(&v);
                    let encd = enc.encrypt(data.as_bytes());
                    if write_frame(&mut w, &encd).is_err() { break; }
                }
                OutCmd::Close => break,
            }
        }
        let _ = w.shutdown(std::net::Shutdown::Both);
    });

    let via_password = crate::sha256::ct_eq(&auth_key, &pwk);
    let is_new = paired_rec.is_none();
    let mut dec = decode;
    let mut enc_tx = tx.clone();

    let finish_welcome = |core: &Arc<HostCore>, tx: &CmdTx, name: &str, token_opt: Option<String>, paired_flag: bool| {
        let parts = core.build_participants();
        let hist = core.store.lock().unwrap().history_json();
        let mut welcome = Json::obj(vec![
            ("t", s(if paired_flag { "paired" } else { "welcome" })),
            ("participants", Json::Arr(parts.iter().map(|p| p.to_json()).collect())),
            ("history", hist),
            ("host_name", s(&core.cfg.lock().unwrap().name)),
        ]);
        if let Some(tok) = token_opt { welcome.set("token", s(&tok)); }
        let _ = tx.send(OutCmd::Msg(welcome));
        let _ = name;
    };

    if is_new {
        // Ожидаем подтверждения хоста (не более 180 секунд)
        let (decide_tx, decide_rx) = mpsc::channel::<bool>();
        core.pending_decide.lock().unwrap().insert(fp.clone(), decide_tx);
        core.pending_info.lock().unwrap().insert(fp.clone(), PendingInfo { fp: fp.clone(), name: name.clone(), addr: addr.to_string() });
        core.refresh_pending_state();
        let _ = enc_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("pending"))])));
        let decision = decide_rx.recv_timeout(Duration::from_secs(180)).unwrap_or(false);
        core.pending_decide.lock().unwrap().remove(&fp);
        core.pending_info.lock().unwrap().remove(&fp);
        core.refresh_pending_state();
        if !decision {
            let _ = enc_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("rejected"))])));
            std::thread::sleep(Duration::from_millis(150));
            let _ = enc_tx.send(OutCmd::Close);
            return;
        }
        // создаём сопряжение + токен устройства
        let token_raw = crate::util::random_bytes(32);
        let token_key = crate::sha256::sha256(&token_raw).to_vec();
        {
            let mut list = core.paired.lock().unwrap();
            list.push(Paired { fp: fp.clone(), name: name.clone(), token_key, added: crate::util::unix_secs(), last_seen: crate::util::unix_secs(), vip: None });
            let _ = crate::store::save_paired(&list);
        }
        core.register_peer(&fp, &name, tx.clone(), &conn_id);
        finish_welcome(&core, &tx, &name, Some(crate::util::b64_encode(&token_raw)), true);
    } else {
        // известное устройство: если вход по паролю — ротируем токен
        let new_token = if via_password {
            let token_raw = crate::util::random_bytes(32);
            let tk = crate::sha256::sha256(&token_raw).to_vec();
            let mut list = core.paired.lock().unwrap();
            if let Some(rec) = list.iter_mut().find(|p| p.fp == fp) {
                rec.token_key = tk;
                rec.name = name.clone();
                rec.last_seen = crate::util::unix_secs();
            }
            let _ = crate::store::save_paired(&list);
            Some(crate::util::b64_encode(&token_raw))
        } else {
            let mut list = core.paired.lock().unwrap();
            if let Some(rec) = list.iter_mut().find(|p| p.fp == fp) {
                rec.name = name.clone();
                rec.last_seen = crate::util::unix_secs();
            }
            let _ = crate::store::save_paired(&list);
            None
        };
        core.register_peer(&fp, &name, tx.clone(), &conn_id);
        finish_welcome(&core, &tx, &name, new_token, false);
    }

    core.system_message(&format!("{} присоединился к чату", name), Some(&fp));
    core.broadcast_presence();

    // 3) цикл чтения зашифрованных сообщений
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut last_rx = crate::util::unix_millis();
    let mut reader = stream;
    'outer: loop {
        if core.stop.load(Ordering::SeqCst) { break; }
        match read_frame_maybe(&mut reader) {
            FrameRead::Timeout => {
                if crate::util::unix_millis() - last_rx > 60_000 { break; }
                continue;
            }
            FrameRead::Eof => break,
            FrameRead::Frame(raw) => {
                last_rx = crate::util::unix_millis();
                let pt = match dec.decrypt(&raw) { Some(p) => p, None => break }; // подделка/реплей — разрыв
                let txt = match std::str::from_utf8(&pt) { Ok(t) => t.to_string(), Err(_) => break };
                let msg = match crate::json::parse(&txt) { Some(m) => m, None => continue };
                if core.handle_peer_msg(&fp, &name, &msg, &tx) == MsgFlow::Close { break 'outer; }
            }
        }
    }

    // очистка
    let removed = {
        let mut peers = core.peers.lock().unwrap();
        match peers.get(&fp) {
            Some(p) if p.conn_id == conn_id => { peers.remove(&fp); true }
            _ => false,
        }
    };
    core.call.lock().unwrap().remove(&fp);
    core.abort_uploads_of(&fp);
    if removed {
        core.system_message(&format!("{} отключился", name), None);
        core.broadcast_presence();
    }
    let _ = tx.send(OutCmd::Close);
}

#[derive(PartialEq)]
enum MsgFlow { Continue, Close }

impl HostCore {
    fn refresh_pending_state(&self) {
        let list: Vec<PendingInfo> = self.pending_info.lock().unwrap().values().cloned().collect();
        self.state.set_pending(list);
    }

    fn register_peer(&self, fp: &str, name: &str, tx: CmdTx, conn_id: &str) {
        let old = self.peers.lock().unwrap().insert(fp.to_string(), PeerConn { tx: tx.clone(), name: name.to_string(), conn_id: conn_id.to_string() });
        if let Some(old_conn) = old { let _ = old_conn.tx.send(OutCmd::Close); }
    }

    fn build_participants(&self) -> Vec<Participant> {
        let cfg = self.cfg.lock().unwrap();
        let paired = self.paired.lock().unwrap();
        let peers = self.peers.lock().unwrap();
        let call = self.call.lock().unwrap();
        let host_vip = self.state.overlay().and_then(|o| o.my_vip()).map(crate::vlan::vip_to_string).unwrap_or_default();
        let mut out = vec![Participant {
            fp: "host".to_string(), name: cfg.name.clone(), is_host: true, paired: true, online: true, vip: host_vip,
            audio: call.get("host").map(|c| c.audio).unwrap_or(false),
            video: call.get("host").map(|c| c.video).unwrap_or(false),
            screen: call.get("host").map(|c| c.screen).unwrap_or(false),
            screen_label: call.get("host").map(|c| c.label.clone()).unwrap_or_default(),
        }];
        for rec in paired.iter() {
            let online = peers.contains_key(&rec.fp);
            let cs = call.get(&rec.fp);
            out.push(Participant {
                fp: rec.fp.clone(),
                name: rec.name.clone(),
                is_host: false,
                paired: true,
                online,
                vip: rec.vip.clone().unwrap_or_default(),
                audio: cs.map(|c| c.audio).unwrap_or(false),
                video: cs.map(|c| c.video).unwrap_or(false),
                screen: cs.map(|c| c.screen).unwrap_or(false),
                screen_label: cs.map(|c| c.label.clone()).unwrap_or_default(),
            });
        }
        out
    }

    pub fn broadcast_presence(&self) {
        let parts = self.build_participants();
        let pj = Json::Arr(parts.iter().map(|p| p.to_json()).collect());
        let v = Json::obj(vec![("t", s("presence")), ("participants", pj)]);
        for p in self.peers.lock().unwrap().values() {
            let _ = p.tx.send(OutCmd::Msg(v.clone()));
        }
        self.state.set_participants(parts);
    }

    fn broadcast_peers(&self, v: &Json, except: Option<&str>) {
        for (fp, p) in self.peers.lock().unwrap().iter() {
            if Some(fp.as_str()) == except { continue; }
            let _ = p.tx.send(OutCmd::Msg(v.clone()));
        }
    }

    fn system_message(&self, text: &str, _from_fp: Option<&str>) {
        let msg = self.store.lock().unwrap().append(Json::obj(vec![
            ("kind", s("system")), ("text", s(text)), ("from", s("")), ("from_fp", s("")),
        ]));
        self.broadcast_peers(&Json::obj(vec![("t", s("chat")), ("msg", msg.clone())]), None);
        self.state.publish_chat(&msg);
    }

    fn abort_uploads_of(&self, fp: &str) {
        let mut ups = self.uploads.lock().unwrap();
        let fids: Vec<String> = ups.iter().filter(|(_, u)| u.from_fp == fp).map(|(k, _)| k.clone()).collect();
        for fid in fids {
            if let Some(u) = ups.remove(&fid) {
                drop(u.file);
                let _ = std::fs::remove_file(self.store.lock().unwrap().part_path(&fid));
            }
        }
    }

    fn handle_peer_msg(&self, fp: &str, name: &str, msg: &Json, my_tx: &CmdTx) -> MsgFlow {
        let t = msg.get("t").and_then(|x| x.as_str()).unwrap_or("");
        match t {
            "ping" => { let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("pong"))]))); }
            "resync" => {
                let hist = self.store.lock().unwrap().history_json();
                let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("history")), ("history", hist)])));
            }
            "chat" => {
                let text = msg.get("text").and_then(|x| x.as_str()).unwrap_or("").trim();
                if text.is_empty() || text.chars().count() > 4000 { return MsgFlow::Continue; }
                let rec = self.store.lock().unwrap().append(Json::obj(vec![
                    ("kind", s("chat")), ("from", s(name)), ("from_fp", s(fp)), ("text", s(text)),
                ]));
                self.broadcast_peers(&Json::obj(vec![("t", s("chat")), ("msg", rec.clone())]), None);
                self.state.publish_chat(&rec);
            }
            "rename" => {
                let new_name = msg.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if !valid_name(&new_name) { return MsgFlow::Continue; }
                let dup = self.peers.lock().unwrap().iter().any(|(k, p)| k != fp && p.name.eq_ignore_ascii_case(&new_name));
                let host_name = self.cfg.lock().unwrap().name.clone();
                if dup || new_name.eq_ignore_ascii_case(&host_name) { return MsgFlow::Continue; }
                {
                    let mut peers = self.peers.lock().unwrap();
                    if let Some(p) = peers.get_mut(fp) { p.name = new_name.clone(); }
                }
                {
                    let mut list = self.paired.lock().unwrap();
                    if let Some(rec) = list.iter_mut().find(|p| p.fp == fp) { rec.name = new_name.clone(); }
                    let _ = crate::store::save_paired(&list);
                }
                self.broadcast_presence();
            }
            "signal" => {
                let to = msg.get("to").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let kind = msg.get("kind").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let payload = msg.get("payload").cloned().unwrap_or(Json::Null);
                // Relay-кандидаты WebRTC направляем на виртуальный адрес отправителя:
                // тогда браузер собеседника пойдёт через его локальный TURN-шлюз и релей.
                let sender_vip = {
                    let nm = self.peers.lock().unwrap().get(fp).map(|p| p.name.clone()).unwrap_or_default();
                    self.vip_for_name(&nm)
                };
                let payload = rewrite_signal_payload(&payload, &sender_vip);
                if to == "host" {
                    self.state.publish_event(Json::obj(vec![
                        ("type", s("signal")), ("from_fp", s(fp)), ("kind", s(&kind)), ("payload", payload),
                    ]));
                } else if let Some(p) = self.peers.lock().unwrap().get(&to) {
                    let _ = p.tx.send(OutCmd::Msg(Json::obj(vec![
                        ("t", s("signal")), ("from", s(fp)), ("kind", s(&kind)), ("payload", payload),
                    ])));
                }
            }
            "call_state" => {
                let cs = CallState {
                    audio: msg.get("audio").and_then(|x| x.as_bool()).unwrap_or(false),
                    video: msg.get("video").and_then(|x| x.as_bool()).unwrap_or(false),
                    screen: msg.get("screen").and_then(|x| x.as_bool()).unwrap_or(false),
                    label: msg.get("label").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                };
                self.call.lock().unwrap().insert(fp.to_string(), cs);
                self.broadcast_presence();
            }
            "file_start" => {
                let fid = msg.get("fid").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let fname = crate::proto::safe_filename(msg.get("name").and_then(|x| x.as_str()).unwrap_or("файл"));
                let size = msg.get("size").and_then(|x| x.as_i64()).unwrap_or(-1);
                if !crate::store::valid_fid(&fid) || size < 0 || (size as u64) > MAX_FILE_SIZE {
                    let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_error")), ("fid", s(&fid)), ("error", s("bad_file_request"))])));
                    return MsgFlow::Continue;
                }
                match self.begin_upload(&fid, fp, name, &fname, size as u64) {
                    Ok(()) => { let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_ack")), ("fid", s(&fid)), ("received", crate::json::i(0))]))); }
                    Err(e) => { let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_error")), ("fid", s(&fid)), ("error", s(&e))]))); }
                }
            }
            "file_chunk" => {
                let fid = msg.get("fid").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let data_b64 = msg.get("data").and_then(|x| x.as_str()).unwrap_or("");
                match crate::util::b64_decode(data_b64) {
                    Some(data) => match self.append_upload(&fid, &data) {
                        Ok(received) => { let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_ack")), ("fid", s(&fid)), ("received", crate::json::i(received as i64))]))); }
                        Err(e) => { let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_error")), ("fid", s(&fid)), ("error", s(&e))]))); }
                    },
                    None => { let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_error")), ("fid", s(&fid)), ("error", s("bad_encoding"))]))); }
                }
            }
            "file_finish" => {
                let fid = msg.get("fid").and_then(|x| x.as_str()).unwrap_or("").to_string();
                match self.finalize_upload(&fid) {
                    Ok(meta) => { let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_done")), ("fid", s(&fid)), ("sha256", s(&meta.sha256))]))); }
                    Err(e) => { let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_error")), ("fid", s(&fid)), ("error", s(&e))]))); }
                }
            }
            "file_fetch" => {
                let fid = msg.get("fid").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let offset = msg.get("offset").and_then(|x| x.as_i64()).unwrap_or(0).max(0) as u64;
                self.spawn_download(fp, &fid, offset, my_tx.clone());
            }
            "file_part_ack" => {
                let offset = msg.get("offset").and_then(|x| x.as_i64()).unwrap_or(0) as u64;
                if let Some(tx) = self.download_ack.lock().unwrap().get(fp).cloned() {
                    let _ = tx.send(offset);
                }
            }
            "unpair" => {
                self.remove_pairing(fp);
                let _ = my_tx.send(OutCmd::Msg(Json::obj(vec![("t", s("unpaired"))])));
                return MsgFlow::Close;
            }
            _ => {}
        }
        MsgFlow::Continue
    }

    fn remove_pairing(&self, fp: &str) {
        {
            let mut list = self.paired.lock().unwrap();
            list.retain(|p| p.fp != fp);
            let _ = crate::store::save_paired(&list);
        }
        self.call.lock().unwrap().remove(fp);
    }

    fn spawn_download(&self, fp: &str, fid: &str, offset: u64, tx: CmdTx) {
        // Занимаемся в отдельном потоке, чтобы не блокировать чтение ack от этого пира.
        let meta = self.store.lock().unwrap().files.get(fid).cloned();
        let meta = match meta {
            Some(m) => m,
            None => {
                let _ = tx.send(OutCmd::Msg(Json::obj(vec![("t", s("file_error")), ("fid", s(fid)), ("error", s("not_found"))])));
                return;
            }
        };
        let (ack_tx, ack_rx) = mpsc::channel::<u64>();
        self.download_ack.lock().unwrap().insert(fp.to_string(), ack_tx);
        let blob = self.store.lock().unwrap().blob_path(fid);
        let fid_owned = fid.to_string();
        let core_stop = self.stop.clone();
        std::thread::spawn(move || {
            let mut f = match std::fs::File::open(&blob) { Ok(f) => f, Err(_) => return };
            if f.seek(SeekFrom::Start(offset)).is_err() { return; }
            let mut sent = offset;
            let mut in_window: u64 = 0;
            loop {
                if core_stop.load(Ordering::SeqCst) { break; }
                let mut buf = vec![0u8; FILE_CHUNK_SIZE];
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.truncate(n);
                        let _ = tx.send(OutCmd::Msg(Json::obj(vec![
                            ("t", s("file_part")), ("fid", s(&fid_owned)), ("offset", crate::json::i(sent as i64)),
                            ("data", s(&crate::util::b64_encode(&buf))),
                        ])));
                        sent += n as u64;
                        in_window += 1;
                        if sent >= meta.size { break; }
                        if in_window >= 8 {
                            in_window = 0;
                            // ждём, пока клиент подтвердит получение отправленного окна
                            let deadline = std::time::Instant::now() + Duration::from_secs(60);
                            loop {
                                match ack_rx.recv_timeout(Duration::from_secs(5)) {
                                    Ok(acked) if acked >= sent => break,
                                    Ok(_) => { if std::time::Instant::now() > deadline { break; } }
                                    Err(_) => {
                                        if std::time::Instant::now() > deadline { break; }
                                        // канал мог быть заменён новым запросом — не критично, продолжаем по таймауту
                                    }
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(OutCmd::Msg(Json::obj(vec![
                ("t", s("file_download_done")), ("fid", s(&fid_owned)), ("sha256", s(&meta.sha256)), ("size", crate::json::i(meta.size as i64)),
            ])));
        });
    }

    // ---------- локальные операции UI хоста ----------
    pub fn local_chat(&self, text: &str) -> Result<(), String> {
        let text = text.trim();
        if text.is_empty() || text.chars().count() > 4000 { return Err("Некорректное сообщение".into()); }
        let host_name = self.cfg.lock().unwrap().name.clone();
        let rec = self.store.lock().unwrap().append(Json::obj(vec![
            ("kind", s("chat")), ("from", s(&host_name)), ("from_fp", s("host")), ("text", s(text)),
        ]));
        self.broadcast_peers(&Json::obj(vec![("t", s("chat")), ("msg", rec.clone())]), None);
        self.state.publish_chat(&rec);
        Ok(())
    }

    pub fn set_local_call(&self, audio: bool, video: bool, screen: bool, label: &str) {
        self.call.lock().unwrap().insert("host".to_string(), CallState { audio, video, screen, label: label.to_string() });
        self.broadcast_presence();
    }

    /// Виртуальный IP участника по его отображаемому имени (пусто — виртуальная сеть не используется).
    fn vip_for_name(&self, name: &str) -> String {
        self.state.vlan_status().peers.iter().find(|p| p.name == name).map(|p| p.vip.clone()).unwrap_or_default()
    }

    fn host_vip(&self) -> String {
        self.state.overlay().and_then(|o| o.my_vip()).map(crate::vlan::vip_to_string).unwrap_or_default()
    }

    pub fn local_signal(&self, to_fp: &str, kind: &str, payload: Json) -> Result<(), String> {
        let payload = rewrite_signal_payload(&payload, &self.host_vip());
        match self.peers.lock().unwrap().get(to_fp) {
            Some(p) => {
                p.tx.send(OutCmd::Msg(Json::obj(vec![
                    ("t", s("signal")), ("from", s("host")), ("kind", s(&kind)), ("payload", payload),
                ]))).map_err(|_| "Соединение участника недоступно".to_string())
            }
            None => Err("Участник не в сети".into()),
        }
    }

    pub fn decide(&self, fp: &str, approve: bool) {
        if let Some(tx) = self.pending_decide.lock().unwrap().get(fp).cloned() {
            let _ = tx.send(approve);
        }
    }

    pub fn kick(&self, fp: &str) {
        self.remove_pairing(fp);
        let conn = self.peers.lock().unwrap().remove(fp);
        if let Some(p) = conn {
            let _ = p.tx.send(OutCmd::Msg(Json::obj(vec![("t", s("unpaired"))])));
            std::thread::sleep(Duration::from_millis(80));
            let _ = p.tx.send(OutCmd::Close);
        }
        self.abort_uploads_of(fp);
        self.broadcast_presence();
    }

    pub fn rename_host(&self, new_name: &str) -> Result<(), String> {
        let new_name = new_name.trim();
        if !valid_name(new_name) { return Err("Некорректное имя".into()); }
        {
            let mut cfg = self.cfg.lock().unwrap();
            cfg.name = new_name.to_string();
            crate::store::save_host_config(&cfg).map_err(|e| e.to_string())?;
        }
        let n = self.cfg.lock().unwrap().name.clone();
        self.state.set_mode(crate::state::Mode::Host, &n, "host");
        self.broadcast_presence();
        Ok(())
    }

    // ---------- загрузки файлов (общие для локального UI и пиров) ----------
    pub fn begin_upload(&self, fid: &str, from_fp: &str, from_name: &str, name: &str, size: u64) -> Result<(), String> {
        if !crate::store::valid_fid(fid) { return Err("bad fid".into()); }
        if size > MAX_FILE_SIZE { return Err("file_too_large".into()); }
        let part = self.store.lock().unwrap().part_path(fid);
        let file = std::fs::File::create(&part).map_err(|e| e.to_string())?;
        self.uploads.lock().unwrap().insert(fid.to_string(), Upload {
            from_fp: from_fp.to_string(), from_name: from_name.to_string(),
            name: name.to_string(), declared_size: size, received: 0, sha: Sha256::new(), file,
        });
        Ok(())
    }

    pub fn append_upload(&self, fid: &str, data: &[u8]) -> Result<u64, String> {
        let mut ups = self.uploads.lock().unwrap();
        let u = ups.get_mut(fid).ok_or("upload_not_found")?;
        if u.received + data.len() as u64 > MAX_FILE_SIZE { return Err("file_too_large".into()); }
        u.file.write_all(data).map_err(|e| e.to_string())?;
        u.sha.update(data);
        u.received += data.len() as u64;
        Ok(u.received)
    }

    pub fn upload_received(&self, fid: &str) -> Option<u64> {
        self.uploads.lock().unwrap().get(fid).map(|u| u.received)
    }

    pub fn finalize_upload(&self, fid: &str) -> Result<FileMeta, String> {
        let u = self.uploads.lock().unwrap().remove(fid).ok_or("upload_not_found")?;
        let Upload { from_fp, from_name, name, received, sha, file, .. } = u;
        drop(file);
        let sha_hex = crate::util::hex_encode(&sha.finalize());
        let (part, blob) = {
            let st = self.store.lock().unwrap();
            (st.part_path(fid), st.blob_path(fid))
        };
        if std::fs::rename(&part, &blob).is_err() {
            let _ = std::fs::copy(&part, &blob);
            let _ = std::fs::remove_file(&part);
        }
        let meta = FileMeta {
            fid: fid.to_string(), name: name.clone(), size: received, sha256: sha_hex.clone(),
            from: from_name.clone(), from_fp: from_fp.clone(), ts: crate::util::unix_secs(),
        };
        self.store.lock().unwrap().add_file(meta.clone()).map_err(|e| e.to_string())?;
        let msg = self.store.lock().unwrap().append(Json::obj(vec![
            ("kind", s("file")), ("from", s(&from_name)), ("from_fp", s(&from_fp)),
            ("fid", s(fid)), ("name", s(&name)), ("size", crate::json::i(received as i64)), ("sha256", s(&sha_hex)),
        ]));
        self.broadcast_peers(&Json::obj(vec![("t", s("chat")), ("msg", msg.clone())]), None);
        self.state.publish_chat(&msg);
        self.state.publish_event(Json::obj(vec![
            ("type", s("file_progress")), ("fid", s(fid)), ("received", crate::json::i(received as i64)),
            ("size", crate::json::i(received as i64)), ("done", crate::json::b(true)), ("error", s("")),
        ]));
        Ok(meta)
    }

    pub fn store(&self) -> std::sync::MutexGuard<'_, ChatStore> { self.store.lock().unwrap() }
    pub fn data_dir(&self) -> PathBuf { self.store.lock().unwrap().dir.clone() }
}


// --- Переписывание relay-кандидатов WebRTC на виртуальные адреса ---
// Браузер через локальный TURN объявляет relayed-адрес 127.0.0.1:3478. Для звонков через
// интернет такой адрес должен стать виртуальным IP устройства отправителя (10.77.0.x:3478),
// иначе пакеты собеседника уйдут на его собственный loopback. Переписываем только relay-строки.
fn rewrite_sdp_candidates(text: &str, vip: &str) -> String {
    if vip.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if line.contains(" typ relay") && line.contains(" 127.0.0.1 ") {
            out.push_str(&line.replace(" 127.0.0.1 ", &format!(" {} ", vip)));
        } else {
            out.push_str(line);
        }
    }
    out
}

fn rewrite_signal_payload(v: &Json, vip: &str) -> Json {
    if vip.is_empty() {
        return v.clone();
    }
    match v {
        Json::Str(s) => Json::Str(rewrite_sdp_candidates(s, vip)),
        Json::Arr(items) => Json::Arr(items.iter().map(|x| rewrite_signal_payload(x, vip)).collect()),
        Json::Obj(fields) => Json::Obj(fields.iter().map(|(k, x)| (k.clone(), rewrite_signal_payload(x, vip))).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_only_relay_loopback_candidates() {
        let sdp = "v=0\na=candidate:1 1 udp 2122260223 127.0.0.1 3478 typ relay raddr 127.0.0.1 rport 3478\na=candidate:2 1 udp 2122194687 192.168.1.5 54321 typ host\n";
        let out = rewrite_sdp_candidates(sdp, "10.77.0.1");
        assert!(out.contains(" 10.77.0.1 3478 typ relay"), "{}", out);
        assert!(out.contains("192.168.1.5 54321 typ host"), "{}", out);
        // без raddr-loopback relay-строка с уже виртуальным адресом не трогается
        let sdp2 = "a=candidate:1 1 udp 1 10.77.0.2 3478 typ relay";
        assert_eq!(rewrite_sdp_candidates(sdp2, "10.77.0.1"), sdp2);
        // пустой VIP — без изменений
        assert_eq!(rewrite_sdp_candidates(sdp, ""), sdp);
    }

    #[test]
    fn rewrites_nested_signal_payload() {
        let v = Json::obj(vec![
            ("sdp", s("a=candidate:1 1 udp 1 127.0.0.1 3478 typ relay")),
            ("n", crate::json::i(3)),
        ]);
        let out = rewrite_signal_payload(&v, "10.77.0.4");
        assert_eq!(out.get("sdp").and_then(|x| x.as_str()), Some("a=candidate:1 1 udp 1 10.77.0.4 3478 typ relay"));
        assert_eq!(out.get("n").and_then(|x| x.as_i64()), Some(3));
    }
}
