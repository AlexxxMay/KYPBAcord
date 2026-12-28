//! Клиентское ядро (режим подключения): рукопожатие, автоподключение по сохранённому сопряжению,
//! ретрансляция событий в локальный UI, скачивание файлов с хоста с проверкой SHA-256.

use crate::json::{Json, s};
use crate::proto::*;
use crate::sha256::Sha256;
use crate::state::{AppState, CmdTx, Mode, OutCmd, Participant, Uplink};
use std::io::{Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub struct ClientConfig {
    pub addr: String,
    pub login: String,
    pub salt_b64: String,
    pub iter: u32,
    pub my_name: String,
    pub device_priv_b64: String,
    pub device_pub_b64: String,
    pub fp: String,
    pub token_b64: Option<String>, // сырой токен устройства (только на этом устройстве, файл 0600)
}

pub fn client_config_path() -> PathBuf { crate::platform::config_dir().join("client.json") }

pub fn load_client_config() -> Option<ClientConfig> {
    let txt = std::fs::read_to_string(client_config_path()).ok()?;
    let v = crate::json::parse(&txt)?;
    Some(ClientConfig {
        addr: v.get("addr")?.as_str()?.to_string(),
        login: v.get("login")?.as_str()?.to_string(),
        salt_b64: v.get("salt").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        iter: v.get("iter").and_then(|x| x.as_i64()).unwrap_or(crate::proto::PBKDF2_ITER as i64) as u32,
        my_name: v.get("name")?.as_str()?.to_string(),
        device_priv_b64: v.get("device_priv")?.as_str()?.to_string(),
        device_pub_b64: v.get("device_pub")?.as_str()?.to_string(),
        fp: v.get("fp")?.as_str()?.to_string(),
        token_b64: v.get("token").and_then(|x| x.as_str()).map(|x| x.to_string()),
    })
}

pub fn save_client_config(cfg: &ClientConfig) -> std::io::Result<()> {
    let mut fields = vec![
        ("v", crate::json::i(1)),
        ("addr", s(&cfg.addr)),
        ("login", s(&cfg.login)),
        ("salt", s(&cfg.salt_b64)),
        ("iter", crate::json::i(cfg.iter as i64)),
        ("name", s(&cfg.my_name)),
        ("device_priv", s(&cfg.device_priv_b64)),
        ("device_pub", s(&cfg.device_pub_b64)),
        ("fp", s(&cfg.fp)),
    ];
    if let Some(t) = &cfg.token_b64 { fields.push(("token", s(t))); }
    let v = Json::obj(fields);
    crate::platform::atomic_write(&client_config_path(), crate::json::to_string(&v).as_bytes())
}

fn new_device() -> (Vec<u8>, Vec<u8>) {
    let mut privb = [0u8; 32];
    crate::platform::fill_random(&mut privb);
    let pubb = crate::x25519::basepoint(&privb);
    (privb.to_vec(), pubb.to_vec())
}

struct Download {
    file: std::fs::File,
    received: u64,
    sha: Sha256,
    expected_sha: String,
    name: String,
    size: u64,
}

pub struct ClientCore {
    state: Arc<AppState>,
    stop: Arc<AtomicBool>,
    session_pw: Mutex<Option<Vec<u8>>>,
    force_pw: AtomicBool,
    downloads: Mutex<std::collections::HashMap<String, Download>>,
    pub last_history: Mutex<Option<Json>>,
}

enum Outcome {
    Retryable(String),
    Terminal(String), // не переподключаться автоматически в этой сессии
    TokRejected,      // токен отклонён: есть смысл попробовать пароль из сессии
}

pub fn normalize_addr(addr: &str) -> Result<String, String> {
    let a = addr.trim();
    if a.is_empty() { return Err("Укажите адрес хоста".into()); }
    if a.contains(':') {
        let (h, p) = a.rsplit_once(':').unwrap();
        if h.is_empty() || p.parse::<u16>().is_err() { return Err("Некорректный адрес (нужен вид хост:порт)".into()); }
        Ok(a.to_string())
    } else {
        Ok(format!("{}:{}", a, DEFAULT_HOST_PORT))
    }
}

impl ClientCore {
    pub fn new(state: Arc<AppState>) -> Arc<ClientCore> {
        Arc::new(ClientCore {
            state,
            stop: Arc::new(AtomicBool::new(false)),
            session_pw: Mutex::new(None),
            force_pw: AtomicBool::new(false),
            downloads: Mutex::new(std::collections::HashMap::new()),
            last_history: Mutex::new(None),
        })
    }

    /// Запуск подключения (первое — с паролем, повторное — автоматически по токену).
    pub fn start(self: &Arc<Self>, addr: &str, login: &str, password: Option<&str>, name: &str) -> Result<(), String> {
        let addr = normalize_addr(addr)?;
        if !valid_login(login) { return Err("Некорректный логин хоста".into()); }
        if !valid_name(name) { return Err("Некорректное ваше имя".into()); }
        // конфиг устройства: создаём при необходимости, токен сбрасываем при смене хоста/логина
        let mut cfg = load_client_config().unwrap_or_else(|| {
            let (privb, pubb) = new_device();
            let mut fp_arr = [0u8; 32];
            fp_arr.copy_from_slice(&pubb);
            ClientConfig {
                addr: String::new(), login: String::new(), salt_b64: String::new(), iter: PBKDF2_ITER,
                my_name: String::new(), device_priv_b64: crate::util::b64_encode(&privb),
                device_pub_b64: crate::util::b64_encode(&pubb), fp: fingerprint(&fp_arr), token_b64: None,
            }
        });
        if cfg.addr != addr || cfg.login != login {
            cfg.token_b64 = None;
        }
        cfg.addr = addr.clone();
        cfg.login = login.to_string();
        if !name.trim().is_empty() { cfg.my_name = name.trim().to_string(); }
        save_client_config(&cfg).map_err(|e| format!("Не удалось сохранить настройки: {}", e))?;

        *self.session_pw.lock().unwrap() = password.map(|p| p.as_bytes().to_vec());
        self.stop.store(false, Ordering::SeqCst);
        // Явно введённый пароль проверяем именно паролем (и ротируем токен);
        // токеном входим только в автоматическом переподключении без пароля.
        self.force_pw.store(password.map_or(false, |p| !p.is_empty()), Ordering::SeqCst);
        let st = self.state.clone();
        st.set_client_core(Some(self.clone()));
        st.set_mode(Mode::Client, &cfg.my_name.clone(), &cfg.fp.clone());
        st.set_status("connecting");
        st.clear_error();
        st.set_saved_pairing(&addr, login, cfg.token_b64.is_some());
        let core = self.clone();
        std::thread::spawn(move || core.run_loop(cfg));
        Ok(())
    }

    pub fn reconnect_saved(self: &Arc<Self>) -> Result<(), String> {
        let cfg = load_client_config().ok_or("Нет сохранённого сопряжения. Подключитесь с паролем хоста.")?;
        if cfg.token_b64.is_none() {
            return Err("Сопряжение не завершено: сначала подключитесь, указав пароль хоста.".into());
        }
        *self.session_pw.lock().unwrap() = None;
        self.start(&cfg.addr.clone(), &cfg.login.clone(), None, &cfg.my_name.clone())
    }

    /// Ручное отключение. unpair=true — разорвать сопряжение (токен удаляется и на этом устройстве).
    pub fn disconnect(&self, unpair: bool) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(tx) = self.state.uplink_peer_tx() {
            if unpair {
                let _ = tx.send(OutCmd::Msg(Json::obj(vec![("t", s("unpair"))])));
            } else {
                let _ = tx.send(OutCmd::Msg(Json::obj(vec![("t", s("bye"))])));
            }
            std::thread::sleep(Duration::from_millis(120));
            let _ = tx.send(OutCmd::Close);
        }
        if unpair {
            if let Some(mut cfg) = load_client_config() {
                cfg.token_b64 = None;
                let _ = save_client_config(&cfg);
            }
            self.state.set_saved_pairing(
                &load_client_config().map(|c| c.addr).unwrap_or_default(),
                &load_client_config().map(|c| c.login).unwrap_or_default(),
                false,
            );
        }
        *self.session_pw.lock().unwrap() = None;
        self.state.set_uplink(None);
        self.state.mark_stopped();
    }

    pub fn downloads_dir() -> PathBuf {
        let d = crate::platform::config_dir().join("downloads");
        let _ = std::fs::create_dir_all(&d);
        d
    }

    pub fn cached_file(fid: &str) -> Option<(PathBuf, String)> {
        if !crate::store::valid_fid(fid) { return None; }
        let dir = Self::downloads_dir();
        let meta_txt = std::fs::read_to_string(dir.join(format!("{}.json", fid))).ok()?;
        let v = crate::json::parse(&meta_txt)?;
        let name = v.get("name")?.as_str()?.to_string();
        let blob = dir.join(format!("{}.blob", fid));
        if blob.exists() { Some((blob, name)) } else { None }
    }

    pub fn fetch_file(&self, fid: &str, name: &str, size: u64, sha256: &str) -> Result<(), String> {
        if !crate::store::valid_fid(fid) { return Err("Некорректный идентификатор файла".into()); }
        if size > MAX_FILE_SIZE { return Err("Файл слишком большой (максимум 500 МБ)".into()); }
        if Self::cached_file(fid).is_some() {
            self.state.publish_event(Json::obj(vec![("type", s("file_ready")), ("fid", s(fid))]));
            return Ok(());
        }
        let dir = Self::downloads_dir();
        let blob = dir.join(format!("{}.blob", fid));
        let file = std::fs::File::create(&blob).map_err(|e| format!("Не удалось создать файл: {}", e))?;
        self.downloads.lock().unwrap().insert(fid.to_string(), Download {
            file, received: 0, sha: Sha256::new(), expected_sha: sha256.to_string(), name: name.to_string(), size,
        });
        if !self.state.send_to_host(Json::obj(vec![
            ("t", s("file_fetch")), ("fid", s(fid)), ("offset", crate::json::i(0)),
        ])) {
            self.downloads.lock().unwrap().remove(fid);
            let _ = std::fs::remove_file(&blob);
            return Err("Нет соединения с хостом".into());
        }
        Ok(())
    }

    fn run_loop(self: &Arc<Self>, mut cfg: ClientConfig) {
        let mut backoff: u64 = 1;
        loop {
            if self.stop.load(Ordering::SeqCst) { break; }
            // перечитываем конфиг (токен мог обновиться)
            if let Some(c) = load_client_config() { cfg = c; }
            match self.connect_once(&cfg) {
                Outcome::Retryable(msg) => {
                    if self.stop.load(Ordering::SeqCst) { break; }
                    self.state.set_status("connecting");
                    self.state.set_error(&msg);
                    std::thread::sleep(Duration::from_secs(backoff));
                    backoff = (backoff * 2).min(30);
                }
                Outcome::Terminal(msg) => {
                    self.state.set_status("error");
                    self.state.set_error(&msg);
                    break;
                }
                Outcome::TokRejected => {
                    if self.session_pw.lock().unwrap().is_some() {
                        self.force_pw.store(true, Ordering::SeqCst);
                        continue;
                    }
                    self.state.set_status("error");
                    self.state.set_error("Хост отклонил сохранённое сопряжение. Подключитесь заново с паролем хоста.");
                    break;
                }
            }
            if self.stop.load(Ordering::SeqCst) { break; }
            backoff = 1;
        }
        self.state.set_uplink(None);
    }

}

/// Подключение к хосту: если адрес — виртуальный IP сети (10.77.0.x) или слово "host",
/// соединение идёт через оверлей виртуальной сети; иначе — обычное TCP-подключение.
fn dial_cfg_addr(state: &AppState, addr: &str) -> std::io::Result<TcpStream> {
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse::<u16>().unwrap()),
        _ => (addr.to_string(), crate::proto::DEFAULT_HOST_PORT),
    };
    let is_vip = crate::vlan::vip_from_string(&host).is_some();
    if is_vip || host == "host" {
        if let Some(ov) = state.overlay() {
            if let Some(s) = ov.dial(&host, port) {
                return Ok(s);
            }
        }
        return Err(std::io::Error::new(std::io::ErrorKind::NotConnected,
            "Виртуальная сеть недоступна: включите её в настройках и дождитесь адреса 10.77.0.x"));
    }
    TcpStream::connect(addr)
}

impl ClientCore {
    fn connect_once(&self, cfg: &ClientConfig) -> Outcome {
        let state = self.state.clone();
        let mut stream = match dial_cfg_addr(&state, &cfg.addr) {
            Ok(s) => s,
            Err(e) => return Outcome::Retryable(format!("Хост недоступен ({}): {}", cfg.addr, e)),
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));

        let mut _dev_priv = [0u8; 32];
        match crate::util::b64_decode(&cfg.device_priv_b64) {
            Some(v) if v.len() == 32 => _dev_priv.copy_from_slice(&v),
            _ => return Outcome::Terminal("Повреждён ключ устройства. Удалите client.json и подключитесь заново.".into()),
        }
        let mut c_eph_priv = [0u8; 32];
        crate::platform::fill_random(&mut c_eph_priv);
        let c_epk = crate::x25519::basepoint(&c_eph_priv);
        let c_nonce = crate::util::random_bytes(16);
        let hello = Json::obj(vec![
            ("t", s("hello")), ("v", crate::json::i(PROTOCOL_VERSION)),
            ("epk", s(&crate::util::b64_encode(&c_epk))),
            ("nonce", s(&crate::util::b64_encode(&c_nonce))),
            ("login", s(&cfg.login)), ("fp", s(&cfg.fp)), ("name", s(&cfg.my_name)),
        ]);
        if write_json(&mut stream, &hello).is_err() { return Outcome::Retryable("Соединение прервано при приветствии".into()); }
        let chal = match read_json(&mut stream) {
            Some(v) => v,
            None => return Outcome::Retryable("Хост не ответил".into()),
        };
        if chal.get("t").and_then(|x| x.as_str()) == Some("error") {
            return Outcome::Terminal(server_error_text(&chal));
        }
        if chal.get("t").and_then(|x| x.as_str()) != Some("challenge") {
            return Outcome::Retryable("Некорректный ответ хоста".into());
        }
        let h_epk_b64 = chal.get("epk").and_then(|x| x.as_str()).unwrap_or("");
        let h_nonce_b64 = chal.get("nonce").and_then(|x| x.as_str()).unwrap_or("");
        let salt_b64 = chal.get("salt").and_then(|x| x.as_str()).unwrap_or("");
        let iter = chal.get("iter").and_then(|x| x.as_i64()).unwrap_or(PBKDF2_ITER as i64) as u32;
        let (h_epk_vec, h_nonce_vec, salt_vec) = match (
            crate::util::b64_decode(h_epk_b64),
            crate::util::b64_decode(h_nonce_b64),
            crate::util::b64_decode(salt_b64),
        ) {
            (Some(a), Some(b), Some(c)) if a.len() == 32 && b.len() == 16 => (a, b, c),
            _ => return Outcome::Retryable("Некорректный challenge хоста".into()),
        };
        let mut h_epk = [0u8; 32];
        h_epk.copy_from_slice(&h_epk_vec);
        // сохраняем соль/iter хоста для справки (пароль не сохраняем никогда)
        {
            let mut c2 = cfg.clone();
            c2.salt_b64 = salt_b64.to_string();
            c2.iter = iter;
            let _ = save_client_config(&c2);
        }
        // выбор единственного доказательства: токен (автоподключение) или пароль
        let use_token = !self.force_pw.load(Ordering::SeqCst) && cfg.token_b64.is_some();
        let session_pw = self.session_pw.lock().unwrap().clone();
        let (auth_msg, auth_key): (Json, Vec<u8>) = if use_token {
            let token_raw = crate::util::b64_decode(cfg.token_b64.as_deref().unwrap()).unwrap_or_default();
            let tok_key = crate::sha256::sha256(&token_raw).to_vec();
            let proof = tok_proof(&tok_key, &c_nonce, &h_nonce_vec, &cfg.fp);
            (Json::obj(vec![("t", s("auth")), ("tok", s(&crate::util::b64_encode(&proof)))]), tok_key)
        } else if let Some(pw) = &session_pw {
            let pwk = password_key(pw, &salt_vec, iter);
            let proof = pw_proof(&pwk, &c_nonce, &h_nonce_vec, &cfg.login);
            (Json::obj(vec![("t", s("auth")), ("pw", s(&crate::util::b64_encode(&proof)))]), pwk)
        } else {
            return Outcome::Terminal("Для подключения нужен пароль хоста или сохранённое сопряжение.".into());
        };
        if write_json(&mut stream, &auth_msg).is_err() { return Outcome::Retryable("Соединение прервано при авторизации".into()); }

        let shared = match crate::x25519::scalarmult_checked(&c_eph_priv, &h_epk) {
            Some(v) => v,
            None => return Outcome::Retryable("Подозрительный ключ хоста".into()),
        };
        let (c2h_key, h2c_key) = derive_session_keys(&shared, &auth_key, &c_nonce, &h_nonce_vec);

        // писательский поток
        let (tx, rx) = mpsc::channel::<OutCmd>();
        let write_stream = match stream.try_clone() { Ok(s) => s, Err(_) => return Outcome::Retryable("Ошибка сокета".into()) };
        let conn_alive = Arc::new(AtomicBool::new(true));
        {
            let mut w = write_stream;
            let alive = conn_alive.clone();
            std::thread::spawn(move || {
                let mut enc = EncSession::new(c2h_key);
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
                alive.store(false, Ordering::SeqCst);
                let _ = w.shutdown(std::net::Shutdown::Both);
            });
        }
        // heartbeat
        {
            let tx2 = tx.clone();
            let alive = conn_alive.clone();
            std::thread::spawn(move || {
                let mut waited = 0u64;
                while alive.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_secs(5));
                    waited += 5;
                    if waited >= 15 {
                        waited = 0;
                        if tx2.send(OutCmd::Msg(Json::obj(vec![("t", s("ping"))]))).is_err() { break; }
                    }
                }
            });
        }
        state.set_uplink(Some(Uplink::Peer(tx.clone())));

        // Первый кадр после auth: либо зашифрованный (успех), либо открытый JSON-ошибка хоста
        // (auth_failed при отклонённом токене и т.п. приходят до установки сессии).
        let mut first_frame: Option<Vec<u8>> = None;
        {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            loop {
                if self.stop.load(Ordering::SeqCst) {
                    state.set_uplink(None);
                    return Outcome::Retryable("Остановлено".into());
                }
                match read_frame_maybe(&mut stream) {
                    FrameRead::Timeout => continue,
                    FrameRead::Eof => {
                        state.set_uplink(None);
                        return if use_token && session_pw.is_some() {
                            Outcome::TokRejected
                        } else {
                            Outcome::Retryable("Хост закрыл соединение при авторизации".into())
                        };
                    }
                    FrameRead::Frame(raw) => {
                        if let Ok(txt) = std::str::from_utf8(&raw) {
                            if let Some(j) = crate::json::parse(txt) {
                                if j.get("t").and_then(|x| x.as_str()) == Some("error") {
                                    state.set_uplink(None);
                                    let code = j.get("code").and_then(|x| x.as_str()).unwrap_or("");
                                    return if code == "auth_failed" && use_token {
                                        Outcome::TokRejected
                                    } else {
                                        Outcome::Terminal(server_error_text(&j))
                                    };
                                }
                            }
                        }
                        first_frame = Some(raw);
                        break;
                    }
                }
            }
        }

        let mut dec = DecSession::new(h2c_key);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut last_rx = crate::util::unix_millis();
        let mut reader = stream;
        let mut outcome = Outcome::Retryable("Соединение с хостом прервано".into());
        let started = std::time::Instant::now();
        let mut ever_online = false;
        'read: loop {
            if self.stop.load(Ordering::SeqCst) { break; }
            let frame_res = if let Some(raw) = first_frame.take() {
                FrameRead::Frame(raw)
            } else {
                read_frame_maybe(&mut reader)
            };
            match frame_res {
                FrameRead::Timeout => {
                    if crate::util::unix_millis() - last_rx > 60_000 { break; }
                    continue;
                }
                FrameRead::Eof => break,
                FrameRead::Frame(raw) => {
                    last_rx = crate::util::unix_millis();
                    let pt = match dec.decrypt(&raw) { Some(p) => p, None => break };
                    let txt = match std::str::from_utf8(&pt) { Ok(t) => t.to_string(), Err(_) => break };
                    let msg = match crate::json::parse(&txt) { Some(m) => m, None => continue };
                    let t = msg.get("t").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    match t.as_str() {
                        "pending" => {
                            state.set_status("pending");
                            state.set_error("Ожидаем подтверждения хоста…");
                        }
                        "welcome" | "paired" => {
                            ever_online = true;
                            state.set_status("online");
                            state.clear_error();
                            if let Some(tok) = msg.get("token").and_then(|x| x.as_str()) {
                                let mut c2 = load_client_config().unwrap_or_else(|| cfg.clone());
                                c2.token_b64 = Some(tok.to_string());
                                c2.my_name = cfg.my_name.clone();
                                let _ = save_client_config(&c2);
                                state.set_saved_pairing(&cfg.addr, &cfg.login, true);
                            }
                            if let Some(parts) = msg.get("participants").and_then(|x| x.as_arr()) {
                                state.set_participants(parse_participants(parts));
                            }
                            if let Some(hist) = msg.get("history") {
                                *self.last_history.lock().unwrap() = Some(hist.clone());
                                state.publish_event(Json::obj(vec![
                                    ("type", s("history")),
                                    ("messages", hist.get("messages").cloned().unwrap_or(Json::Arr(vec![]))),
                                    ("files", hist.get("files").cloned().unwrap_or(Json::Arr(vec![]))),
                                ]));
                            }
                            state.hub.publish_state();
                        }
                        "presence" => {
                            if let Some(parts) = msg.get("participants").and_then(|x| x.as_arr()) {
                                state.set_participants(parse_participants(parts));
                            }
                        }
                        "chat" => {
                            if let Some(m) = msg.get("msg") { state.publish_chat(m); }
                        }
                        "signal" => {
                            state.publish_event(Json::obj(vec![
                                ("type", s("signal")),
                                ("from_fp", s(msg.get("from").and_then(|x| x.as_str()).unwrap_or(""))),
                                ("kind", s(msg.get("kind").and_then(|x| x.as_str()).unwrap_or(""))),
                                ("payload", msg.get("payload").cloned().unwrap_or(Json::Null)),
                            ]));
                        }
                        "file_ack" => {
                            self.publish_progress(&msg, false);
                        }
                        "file_done" => { self.publish_progress(&msg, true); }
                        "file_error" => {
                            let fid = msg.get("fid").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let err = msg.get("error").and_then(|x| x.as_str()).unwrap_or("ошибка передачи файла").to_string();
                            state.publish_event(Json::obj(vec![
                                ("type", s("file_error")), ("fid", s(&fid)), ("error", s(&err)),
                            ]));
                            self.downloads.lock().unwrap().remove(&fid);
                        }
                        "file_part" => {
                            let fid = msg.get("fid").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let offset = msg.get("offset").and_then(|x| x.as_i64()).unwrap_or(0) as u64;
                            let data = crate::util::b64_decode(msg.get("data").and_then(|x| x.as_str()).unwrap_or("")).unwrap_or_default();
                            let ack = self.handle_part(&fid, offset, &data);
                            if let Some(recv) = ack {
                                let _ = tx.send(OutCmd::Msg(Json::obj(vec![
                                    ("t", s("file_part_ack")), ("fid", s(&fid)), ("offset", crate::json::i(recv as i64)),
                                ])));
                            }
                        }
                        "file_download_done" => {
                            self.finish_download(&msg);
                        }
                        "history" => {
                            if let Some(hist) = msg.get("history") {
                                *self.last_history.lock().unwrap() = Some(hist.clone());
                                state.publish_event(Json::obj(vec![
                                    ("type", s("history")),
                                    ("messages", hist.get("messages").cloned().unwrap_or(Json::Arr(vec![]))),
                                    ("files", hist.get("files").cloned().unwrap_or(Json::Arr(vec![]))),
                                ]));
                            }
                        }
                        "pong" => {}
                        "unpaired" => {
                            if let Some(mut c2) = load_client_config() {
                                c2.token_b64 = None;
                                let _ = save_client_config(&c2);
                            }
                            state.set_saved_pairing(&cfg.addr, &cfg.login, false);
                            outcome = Outcome::Terminal("Хост разорвал сопряжение с этим устройством.".into());
                            break 'read;
                        }
                        "rejected" => {
                            outcome = Outcome::Terminal("Хост отклонил подключение.".into());
                            break 'read;
                        }
                        "error" => {
                            let code = msg.get("code").and_then(|x| x.as_str()).unwrap_or("");
                            if code == "auth_failed" && use_token {
                                outcome = Outcome::TokRejected;
                            } else {
                                outcome = Outcome::Terminal(server_error_text(&msg));
                            }
                            break 'read;
                        }
                        _ => {}
                    }
                }
            }
        }
        let _ = tx.send(OutCmd::Close);
        state.set_uplink(None);
        if ever_online && started.elapsed() < Duration::from_secs(2) && !self.stop.load(Ordering::SeqCst) {
            // короткая сессия без явной причины — обычный разрыв, переподключаемся с задержкой
            return Outcome::Retryable("Соединение с хостом прервано".into());
        }
        outcome
    }

    fn publish_progress(&self, msg: &Json, done: bool) {
        let fid = msg.get("fid").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let received = msg.get("received").and_then(|x| x.as_i64()).unwrap_or(0);
        self.state.publish_event(Json::obj(vec![
            ("type", s("file_progress")), ("fid", s(&fid)),
            ("received", crate::json::i(received)), ("done", crate::json::b(done)), ("error", s("")),
        ]));
    }

    fn handle_part(&self, fid: &str, offset: u64, data: &[u8]) -> Option<u64> {
        let mut dls = self.downloads.lock().unwrap();
        let dl = dls.get_mut(fid)?;
        if dl.file.seek(SeekFrom::Start(offset)).is_err() { return None; }
        if dl.file.write_all(data).is_err() { return None; }
        let _ = dl.file.flush();
        dl.sha.update(data);
        dl.received = offset + data.len() as u64;
        let received = dl.received;
        let size = dl.size;
        drop(dls);
        self.state.publish_event(Json::obj(vec![
            ("type", s("download_progress")), ("fid", s(fid)),
            ("received", crate::json::i(received as i64)), ("size", crate::json::i(size as i64)),
        ]));
        Some(received)
    }

    fn finish_download(&self, msg: &Json) {
        let fid = msg.get("fid").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let sha = msg.get("sha256").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let dl = self.downloads.lock().unwrap().remove(&fid);
        let dir = Self::downloads_dir();
        let blob = dir.join(format!("{}.blob", fid));
        match dl {
            Some(dl) => {
                drop(dl.file);
                let got = crate::util::hex_encode(&dl.sha.finalize());
                if !dl.expected_sha.is_empty() && dl.expected_sha != sha && dl.expected_sha != got {
                    let _ = std::fs::remove_file(&blob);
                    self.state.publish_event(Json::obj(vec![
                        ("type", s("file_error")), ("fid", s(&fid)), ("error", s("Контрольная сумма не совпала")),
                    ]));
                    return;
                }
                if got != sha {
                    let _ = std::fs::remove_file(&blob);
                    self.state.publish_event(Json::obj(vec![
                        ("type", s("file_error")), ("fid", s(&fid)), ("error", s("Файл повреждён при передаче (SHA-256)")),
                    ]));
                    return;
                }
                let meta = Json::obj(vec![
                    ("fid", s(&fid)), ("name", s(&dl.name)), ("size", crate::json::i(dl.size as i64)), ("sha256", s(&sha)),
                ]);
                let _ = crate::platform::atomic_write(&dir.join(format!("{}.json", fid)), crate::json::to_string(&meta).as_bytes());
                self.state.publish_event(Json::obj(vec![("type", s("file_ready")), ("fid", s(&fid))]));
            }
            None => {}
        }
    }
}

fn parse_participants(arr: &[Json]) -> Vec<Participant> {
    arr.iter().filter_map(|p| {
        Some(Participant {
            fp: p.get("fp")?.as_str()?.to_string(),
            name: p.get("name")?.as_str()?.to_string(),
            is_host: p.get("is_host").and_then(|x| x.as_bool()).unwrap_or(false),
            paired: p.get("paired").and_then(|x| x.as_bool()).unwrap_or(false),
            online: p.get("online").and_then(|x| x.as_bool()).unwrap_or(false),
            audio: p.get("audio").and_then(|x| x.as_bool()).unwrap_or(false),
            video: p.get("video").and_then(|x| x.as_bool()).unwrap_or(false),
            screen: p.get("screen").and_then(|x| x.as_bool()).unwrap_or(false),
            screen_label: p.get("screen_label").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            vip: p.get("vip").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        })
    }).collect()
}

fn server_error_text(v: &Json) -> String {
    match v.get("code").and_then(|x| x.as_str()).unwrap_or("") {
        "auth_failed" => "Неверный логин или пароль хоста".into(),
        "room_full" => "В чате уже 4 участника (максимум)".into(),
        "name_taken" => "Это имя уже занято в чате. Выберите другое".into(),
        "bad_proto" => "Несовместимая версия протокола хоста".into(),
        "bad_key" => "Хост отклонил ключ устройства".into(),
        "bad_hello" => "Хост отклонил запрос подключения".into(),
        _ => "Хост отклонил подключение".into(),
    }
}
