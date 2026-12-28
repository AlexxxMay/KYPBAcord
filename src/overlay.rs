//! Оверлей виртуальной локальной сети на устройстве участника/хоста.
//!
//! Устройство ИСХОДЯЩИМ соединением подключается к релею, получает виртуальный IP 10.77.0.x,
//! и дальше: исходящие соединения к пирам идут через релей (loopback-bridge даёт обычный TcpStream
//! существующему коду), входящие — пробрасываются на 127.0.0.1:<порт> этого устройства.
//! Так хост KYPBAcord слушает свой обычный порт и принимает сопряжения «из интернета» как локальные.

use crate::json::{Json, s};
use crate::state::{AppState, VlanMappingInfo, VlanPeerInfo, VlanStatus};
use crate::vlan::*;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub struct MappingCfg {
    pub local_port: u16,
    pub peer_vip: String,
    pub peer_port: u16,
    pub proto: String, // "tcp" | "udp"
}

impl MappingCfg {
    pub fn id(&self) -> String {
        format!("{}:{}->{}:{}", self.proto, self.local_port, self.peer_vip, self.peer_port)
    }
    pub fn to_info(&self) -> VlanMappingInfo {
        VlanMappingInfo { id: self.id(), local_port: self.local_port, peer_vip: self.peer_vip.clone(), peer_port: self.peer_port, proto: self.proto.clone() }
    }
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("local_port", crate::json::i(self.local_port as i64)),
            ("peer_vip", s(&self.peer_vip)),
            ("peer_port", crate::json::i(self.peer_port as i64)),
            ("proto", s(&self.proto)),
        ])
    }
}

#[derive(Clone)]
pub struct VlanConfig {
    pub enabled: bool,
    pub relay_addr: String,
    pub net: String,
    pub token_key: Vec<u8>, // SHA256-вывод из токена сети; сырой токен не храним
    pub role: String,       // "host" | "peer" (пусто = определить по текущему режиму)
    pub mappings: Vec<MappingCfg>,
}

pub fn vlan_config_path() -> PathBuf { crate::platform::config_dir().join("vlan.json") }

pub fn load_vlan_config() -> Option<VlanConfig> {
    let txt = std::fs::read_to_string(vlan_config_path()).ok()?;
    let v = crate::json::parse(&txt)?;
    let mut mappings = Vec::new();
    if let Some(arr) = v.get("mappings").and_then(|x| x.as_arr()) {
        for m in arr {
            if let (Some(lp), Some(pv), Some(pp)) = (
                m.get("local_port").and_then(|x| x.as_i64()),
                m.get("peer_vip").and_then(|x| x.as_str()),
                m.get("peer_port").and_then(|x| x.as_i64()),
            ) {
                mappings.push(MappingCfg {
                    local_port: lp as u16,
                    peer_vip: pv.to_string(),
                    peer_port: pp as u16,
                    proto: m.get("proto").and_then(|x| x.as_str()).unwrap_or("tcp").to_string(),
                });
            }
        }
    }
    Some(VlanConfig {
        enabled: v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false),
        relay_addr: v.get("relay_addr").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        net: v.get("net").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        token_key: v.get("token_key").and_then(|x| x.as_str()).and_then(crate::util::b64_decode).unwrap_or_default(),
        role: v.get("role").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        mappings,
    })
}

pub fn save_vlan_config(cfg: &VlanConfig) -> std::io::Result<()> {
    let v = Json::obj(vec![
        ("v", crate::json::i(1)),
        ("enabled", crate::json::b(cfg.enabled)),
        ("relay_addr", s(&cfg.relay_addr)),
        ("net", s(&cfg.net)),
        ("token_key", s(&crate::util::b64_encode(&cfg.token_key))),
        ("role", s(&cfg.role)),
        ("mappings", Json::Arr(cfg.mappings.iter().map(|m| m.to_json()).collect())),
    ]);
    crate::platform::atomic_write(&vlan_config_path(), crate::json::to_string(&v).as_bytes())
}

#[derive(Clone)]
pub struct OverlayConfig {
    pub relay_addr: String,
    pub net: String,
    pub token_key: Vec<u8>,
    pub role: String, // "host" | "peer"
    pub display_name: String,
    pub vip_req: Option<String>,
}

enum StreamEvent {
    Data(Vec<u8>),
    Close,
}

type FrameTx = mpsc::Sender<(u8, Vec<u8>)>;

struct MappingRec {
    info: VlanMappingInfo,
    stop: Arc<AtomicBool>,
}

pub struct Overlay {
    cfg: OverlayConfig,
    state: Arc<AppState>,
    stop: Arc<AtomicBool>,
    conn_tx: Mutex<Option<FrameTx>>,
    conn_sock: Mutex<Option<TcpStream>>,
    my_vip: Mutex<Option<u32>>,
    peers: Mutex<HashMap<u32, VlanPeerInfo>>,
    streams: Mutex<HashMap<(u32, u32), mpsc::Sender<StreamEvent>>>,
    rx_map: Mutex<HashMap<(u32, u32), mpsc::Receiver<StreamEvent>>>,
    next_stream: AtomicU32,
    next_alias: AtomicU32,
    mappings: Mutex<Vec<MappingRec>>,
    udp_in: Mutex<HashMap<(u32, u16), (Arc<UdpSocket>, u16)>>, // (src_vip, вх. alias) -> (сокет к сервису, порт сервиса)
    udp_alias: Mutex<HashMap<u16, (Arc<UdpSocket>, SocketAddr)>>, // alias -> (сокет слушателя, адрес локального клиента)
    udp_handlers: Mutex<HashMap<u16, Arc<dyn Fn(u32, u16, &[u8]) + Send + Sync>>>, // порт -> обработчик (локальный TURN)
    turn: Mutex<Option<Arc<crate::turn_local::LocalTurn>>>,
}

impl Overlay {
    pub fn start(state: Arc<AppState>, cfg: OverlayConfig, mappings: Vec<MappingCfg>) -> Arc<Overlay> {
        let ov = Arc::new(Overlay {
            cfg,
            state,
            stop: Arc::new(AtomicBool::new(false)),
            conn_tx: Mutex::new(None),
            conn_sock: Mutex::new(None),
            my_vip: Mutex::new(None),
            peers: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            rx_map: Mutex::new(HashMap::new()),
            next_stream: AtomicU32::new(crate::util::random_bytes(2).first().copied().unwrap_or(7) as u32 * 256 + 65),
            next_alias: AtomicU32::new(40000),
            mappings: Mutex::new(Vec::new()),
            udp_in: Mutex::new(HashMap::new()),
            udp_alias: Mutex::new(HashMap::new()),
            udp_handlers: Mutex::new(HashMap::new()),
            turn: Mutex::new(None),
        });
        for m in &mappings {
            if let Err(e) = ov.add_mapping_inner(m.clone()) {
                ov.state.set_error(&format!("Проброс {}: {}", m.id(), e));
            }
        }
        // Локальный TURN-шлюз для звонков через интернет (пакеты медиа идут через оверлей).
        if let Some(turn) = crate::turn_local::LocalTurn::start(ov.clone()) {
            *ov.turn.lock().unwrap() = Some(turn);
        }
        let ov2 = ov.clone();
        std::thread::spawn(move || ov2.supervise());
        ov.publish_status();
        ov
    }

    pub fn stop(&self) {
        if let Some(turn) = self.turn.lock().unwrap().take() {
            turn.stop();
        }
        self.stop.store(true, Ordering::SeqCst);
        if let Some(s) = self.conn_sock.lock().unwrap().take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        *self.conn_tx.lock().unwrap() = None;
        self.streams.lock().unwrap().clear();
        self.rx_map.lock().unwrap().clear();
        for m in self.mappings.lock().unwrap().iter() {
            m.stop.store(true, Ordering::SeqCst);
        }
        self.state.reset_vlan_status();
    }

    pub fn my_vip(&self) -> Option<u32> { *self.my_vip.lock().unwrap() }
    pub fn my_vip_string(&self) -> String {
        self.my_vip().map(vip_to_string).unwrap_or_default()
    }
    pub fn is_connected(&self) -> bool {
        self.conn_tx.lock().unwrap().is_some() && self.my_vip().is_some()
    }

    pub fn host_vip(&self) -> Option<u32> {
        for (vip, p) in self.peers.lock().unwrap().iter() {
            if p.role == "host" { return Some(*vip); }
        }
        let one = vip_from_last(1);
        if self.peers.lock().unwrap().contains_key(&one) { Some(one) } else { None }
    }

    /// Регистрация обработчика входящих UDP-датаграмм для порта этого устройства
    /// (использует локальный TURN-шлюз звонков). None — снять обработчик.
    pub fn set_udp_handler(&self, port: u16, handler: Option<Arc<dyn Fn(u32, u16, &[u8]) + Send + Sync>>) {
        let mut map = self.udp_handlers.lock().unwrap();
        match handler {
            Some(h) => { map.insert(port, h); }
            None => { map.remove(&port); }
        }
    }

    /// Отправить датаграмму пиру через релей: заголовок [dst_vip][dst_port][src_alias][данные].
    pub fn send_udp(&self, dst_vip: u32, dst_port: u16, src_alias: u16, data: &[u8]) -> bool {
        let mut payload = Vec::with_capacity(8 + data.len());
        wr_u32(&mut payload, dst_vip);
        wr_u16(&mut payload, dst_port);
        wr_u16(&mut payload, src_alias);
        payload.extend_from_slice(data);
        self.send_frame(KIND_UDP, payload)
    }

    fn resolve_vip(&self, s: &str) -> Option<u32> {
        let s = s.trim();
        if s == "host" { return self.host_vip(); }
        vip_from_string(s)
    }

    fn publish_status(&self) {
        let mut peers: Vec<VlanPeerInfo> = self.peers.lock().unwrap().values().cloned().collect();
        peers.sort_by_key(|p| p.vip.clone());
        let mappings: Vec<VlanMappingInfo> = self.mappings.lock().unwrap().iter().map(|m| m.info.clone()).collect();
        let st = VlanStatus {
            enabled: true,
            connected: self.is_connected(),
            relay_addr: self.cfg.relay_addr.clone(),
            net: self.cfg.net.clone(),
            my_vip: self.my_vip_string(),
            peers,
            mappings,
        };
        self.state.set_vlan_status(st);
    }

    fn send_frame(&self, kind: u8, payload: Vec<u8>) -> bool {
        match self.conn_tx.lock().unwrap().clone() {
            Some(tx) => tx.send((kind, payload)).is_ok(),
            None => false,
        }
    }

    fn wait_ready(&self, timeout: Duration) -> Option<u32> {
        let t0 = std::time::Instant::now();
        loop {
            if self.stop.load(Ordering::SeqCst) { return None; }
            if let Some(v) = self.my_vip() {
                if self.conn_tx.lock().unwrap().is_some() { return Some(v); }
            }
            if t0.elapsed() > timeout { return None; }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Открывает поток к пиру. Возвращает ключ стрима; сокет подкачивает pump_socket.
    fn open_stream(&self, dst_vip: u32, dst_port: u16) -> Option<(u32, u32)> {
        self.wait_ready(Duration::from_secs(6))?;
        let sid = self.next_stream.fetch_add(1, Ordering::SeqCst);
        // ключ — по УДАЛЁННОМУ пиру: релей помечает возвращаемые DATA/CLOSE его виртуальным IP
        let key = (dst_vip, sid);
        let rx = self.register_stream(key);
        self.rx_map.lock().unwrap().insert(key, rx);
        let mut payload = Vec::with_capacity(10);
        wr_u32(&mut payload, sid);
        wr_u32(&mut payload, dst_vip);
        wr_u16(&mut payload, dst_port);
        if !self.send_frame(KIND_OPEN, payload) {
            self.streams.lock().unwrap().remove(&key);
            self.rx_map.lock().unwrap().remove(&key);
            return None;
        }
        Some(key)
    }

    /// Создаёт локальную пару сокетов: возвращает клиентскую половину для вызывающего кода,
    /// а принятую половину подкачивает к оверлей-стриму.
    pub fn dial(self: &Arc<Self>, dst_vip_str: &str, dst_port: u16) -> Option<TcpStream> {
        let dst_vip = self.resolve_vip(dst_vip_str)?;
        self.dial_vip(dst_vip, dst_port)
    }

    pub fn dial_vip(self: &Arc<Self>, dst_vip: u32, dst_port: u16) -> Option<TcpStream> {
        let key = self.open_stream(dst_vip, dst_port)?;
        let listener = TcpListener::bind("127.0.0.1:0").ok()?;
        let addr = listener.local_addr().ok()?;
        let ov = self.clone_arc();
        std::thread::spawn(move || {
            if let Ok((accepted, _)) = listener.accept() {
                ov.pump_socket(key, accepted);
            }
        });
        TcpStream::connect(addr).ok()
    }

    fn clone_arc(self: &Arc<Self>) -> Arc<Overlay> { self.clone() }

    fn pump_socket(self: &Arc<Self>, key: (u32, u32), sock: TcpStream) {
        let rx = {
            // receiver мы не хранили в карте (там sender) — берём из отдельной регистрации ниже через take_rx
            match self.take_rx(key) {
                Some(r) => r,
                None => return,
            }
        };
        let _ = sock.set_nodelay(true);
        // поток A: события стрима -> сокет
        let mut wa = match sock.try_clone() { Ok(s) => s, Err(_) => return };
        std::thread::spawn(move || {
            while let Ok(ev) = rx.recv() {
                match ev {
                    StreamEvent::Data(d) => {
                        if wa.write_all(&d).is_err() { break; }
                    }
                    StreamEvent::Close => break,
                }
            }
            let _ = wa.shutdown(std::net::Shutdown::Both);
        });
        // поток B: сокет -> кадры релея
        let ov = self.clone();
        std::thread::spawn(move || {
            let mut rb = sock;
            let mut buf = [0u8; 16384];
            loop {
                match rb.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut payload = Vec::with_capacity(4 + n);
                        wr_u32(&mut payload, key.1);
                        payload.extend_from_slice(&buf[..n]);
                        if !ov.send_frame(KIND_DATA, payload) { break; }
                    }
                    Err(_) => break,
                }
            }
            let mut payload = Vec::with_capacity(4);
            wr_u32(&mut payload, key.1);
            ov.send_frame(KIND_CLOSE, payload);
            ov.streams.lock().unwrap().remove(&key);
        });
    }

    fn take_rx(&self, key: (u32, u32)) -> Option<mpsc::Receiver<StreamEvent>> {
        let mut rxmap = self.rx_map.lock().unwrap();
        rxmap.remove(&key)
    }

    fn register_stream(&self, key: (u32, u32)) -> mpsc::Receiver<StreamEvent> {
        let (tx, rx) = mpsc::channel::<StreamEvent>();
        self.streams.lock().unwrap().insert(key, tx);
        rx
    }

    pub fn add_mapping(self: &Arc<Self>, m: MappingCfg) -> Result<(), String> {
        self.add_mapping_inner(m)
    }

    pub fn remove_mapping(&self, id: &str) -> bool {
        let mut maps = self.mappings.lock().unwrap();
        if let Some(pos) = maps.iter().position(|m| m.info.id == id) {
            maps[pos].stop.store(true, Ordering::SeqCst);
            maps.remove(pos);
            drop(maps);
            self.publish_status();
            true
        } else { false }
    }

    pub fn role(&self) -> String { self.cfg.role.clone() }

    /// Текущая сохранённая конфигурация оверлея (для записи в vlan.json).
    pub fn config(&self) -> VlanConfig {
        VlanConfig {
            enabled: true,
            relay_addr: self.cfg.relay_addr.clone(),
            net: self.cfg.net.clone(),
            token_key: self.cfg.token_key.clone(),
            role: self.cfg.role.clone(),
            mappings: self.mappings(),
        }
    }

    pub fn mappings(&self) -> Vec<MappingCfg> {
        self.mappings.lock().unwrap().iter().map(|m| MappingCfg {
            local_port: m.info.local_port, peer_vip: m.info.peer_vip.clone(),
            peer_port: m.info.peer_port, proto: m.info.proto.clone(),
        }).collect()
    }

    fn add_mapping_inner(self: &Arc<Self>, m: MappingCfg) -> Result<(), String> {
        if m.proto == "udp" {
            self.start_udp_mapping(m)
        } else {
            self.start_tcp_mapping(m)
        }
    }

    fn start_tcp_mapping(self: &Arc<Self>, m: MappingCfg) -> Result<(), String> {
        let listener = TcpListener::bind(("127.0.0.1", m.local_port))
            .map_err(|e| format!("Локальный порт {} занят: {}", m.local_port, e))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        self.mappings.lock().unwrap().push(MappingRec { info: m.to_info(), stop: stop.clone() });
        let ov = self.clone();
        let mm = m.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let dst = ov.resolve_vip(&mm.peer_vip);
                        match dst.and_then(|v| ov.open_stream(v, mm.peer_port)) {
                            Some(key) => {
                                let ov2 = ov.clone();
                                std::thread::spawn(move || ov2.pump_socket(key, sock));
                            }
                            None => {
                                let _ = sock.shutdown(std::net::Shutdown::Both);
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(60));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(120)),
                }
            }
        });
        self.publish_status();
        Ok(())
    }

    fn start_udp_mapping(self: &Arc<Self>, m: MappingCfg) -> Result<(), String> {
        let sock = UdpSocket::bind(("127.0.0.1", m.local_port))
            .map_err(|e| format!("Локальный UDP-порт {} недоступен: {}", m.local_port, e))?;
        sock.set_read_timeout(Some(Duration::from_millis(500))).ok();
        let sock = Arc::new(sock);
        let stop = Arc::new(AtomicBool::new(false));
        self.mappings.lock().unwrap().push(MappingRec { info: m.to_info(), stop: stop.clone() });
        let ov = self.clone();
        let mm = m.clone();
        std::thread::spawn(move || {
            let mut by_client: HashMap<SocketAddr, u16> = HashMap::new();
            let mut buf = [0u8; 65536];
            while !stop.load(Ordering::SeqCst) {
                match sock.recv_from(&mut buf) {
                    Ok((n, client)) => {
                        let alias = *by_client.entry(client).or_insert_with(|| {
                            let a = ov.next_alias.fetch_add(1, Ordering::SeqCst) as u16;
                            ov.udp_alias.lock().unwrap().insert(a, (sock.clone(), client));
                            a
                        });
                        if let Some(dst_vip) = ov.resolve_vip(&mm.peer_vip) {
                            let mut payload = Vec::with_capacity(8 + n);
                            wr_u32(&mut payload, dst_vip);
                            wr_u16(&mut payload, mm.peer_port);
                            wr_u16(&mut payload, alias);
                            payload.extend_from_slice(&buf[..n]);
                            ov.send_frame(KIND_UDP, payload);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => continue,
                }
            }
        });
        self.publish_status();
        Ok(())
    }

    fn handle_inbound_udp(self: &Arc<Self>, payload: &[u8]) {
        // заголовок от релея: [src_vip u32][A u16][B u16], дальше данные
        if payload.len() < 8 { return; }
        let src_vip = rd_u32(payload, 0);
        let dst_port = rd_u16(payload, 4);
        let src_alias = rd_u16(payload, 6);
        let data = &payload[8..];
        // зарегистрированный обработчик порта (локальный TURN звонков) — в приоритете
        if let Some(handler) = self.udp_handlers.lock().unwrap().get(&dst_port).cloned() {
            handler(src_vip, src_alias, data);
            return;
        }
        // ответ на наш исходящий UDP-маппинг?
        if let Some((sock, client)) = self.udp_alias.lock().unwrap().get(&dst_port).cloned() {
            let _ = sock.send_to(data, client);
            return;
        }
        // входящий датаграм для локального сервиса
        let key = (src_vip, src_alias);
        let sock = {
            let mut map = self.udp_in.lock().unwrap();
            match map.get(&key) {
                Some((s, _)) => s.clone(),
                None => {
                    let s = match UdpSocket::bind("127.0.0.1:0") { Ok(s) => Arc::new(s), Err(_) => return };
                    map.insert(key, (s.clone(), dst_port));
                    drop(map);
                    let ov = self.clone_arc();
                    let s2 = s.clone();
                    let dst_entry_port = dst_port;
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 65536];
                        loop {
                            if ov.stop.load(Ordering::SeqCst) { break; }
                            match s2.recv_from(&mut buf) {
                                Ok((n, _)) => {
                                    let mut pl = Vec::with_capacity(8 + n);
                                    wr_u32(&mut pl, src_vip);
                                    wr_u16(&mut pl, src_alias);
                                    wr_u16(&mut pl, dst_entry_port);
                                    pl.extend_from_slice(&buf[..n]);
                                    ov.send_frame(KIND_UDP, pl);
                                }
                                Err(_) => {
                                    if ov.udp_in.lock().unwrap().contains_key(&key) {
                                        std::thread::sleep(Duration::from_millis(100));
                                        continue;
                                    }
                                    break;
                                }
                            }
                        }
                    });
                    s
                }
            }
        };
        let _ = sock.send_to(data, ("127.0.0.1", dst_port));
    }

    fn supervise(self: &Arc<Self>) {
        let mut backoff = 1u64;
        while !self.stop.load(Ordering::SeqCst) {
            match self.connect_once() {
                ConnectOutcome::Stopped => break,
                ConnectOutcome::Retryable(msg) => {
                    if self.stop.load(Ordering::SeqCst) { break; }
                    self.state.set_error(&msg);
                    self.publish_status();
                    std::thread::sleep(Duration::from_secs(backoff));
                    backoff = (backoff * 2).min(30);
                }
                ConnectOutcome::SessionEnded => {
                    backoff = 1;
                }
            }
        }
    }

    fn connect_once(self: &Arc<Self>) -> ConnectOutcome {
        let addrs: Vec<SocketAddr> = match std::net::ToSocketAddrs::to_socket_addrs(&self.cfg.relay_addr.as_str()) {
            Ok(a) => a.collect(),
            Err(e) => return ConnectOutcome::Retryable(format!("Неверный адрес релея {}: {}", self.cfg.relay_addr, e)),
        };
        let addr = match addrs.first() {
            Some(a) => *a,
            None => return ConnectOutcome::Retryable("Релей не найден по адресу".into()),
        };
        let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(6)) {
            Ok(s) => s,
            Err(e) => return ConnectOutcome::Retryable(format!("Релей {} недоступен: {}", self.cfg.relay_addr, e)),
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        // вызов от релея
        let nonce = loop {
            match read_bin_frame(&mut stream) {
                BinFrameRead::Frame(KIND_CHALLENGE, p) if p.len() == 16 => break p,
                BinFrameRead::Timeout => {
                    if self.stop.load(Ordering::SeqCst) { return ConnectOutcome::Stopped; }
                    continue;
                }
                _ => return ConnectOutcome::Retryable("Релей не ответил вызовом".into()),
            }
        };
        let proof = relay_proof(&self.cfg.token_key, &nonce, &self.cfg.net);
        let reg = Json::obj(vec![
            ("net", s(&self.cfg.net)),
            ("name", s(&self.cfg.display_name)),
            ("role", s(&self.cfg.role)),
            ("vip_req", s(self.my_vip().map(vip_to_string).or_else(|| self.cfg.vip_req.clone()).unwrap_or_default().as_str())),
            ("proof", s(&crate::util::b64_encode(&proof))),
        ]);
        let mut w = match stream.try_clone() { Ok(s) => s, Err(_) => return ConnectOutcome::Retryable("Ошибка сокета релея".into()) };
        if write_bin_frame(&mut w, KIND_REGISTER, crate::json::to_string(&reg).as_bytes()).is_err() {
            return ConnectOutcome::Retryable("Релей оборвал регистрацию".into());
        }
        // писательский поток
        let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
        {
            let mut ws = w;
            std::thread::spawn(move || {
                while let Ok((kind, payload)) = rx.recv() {
                    if write_bin_frame(&mut ws, kind, &payload).is_err() { break; }
                }
                let _ = ws.shutdown(std::net::Shutdown::Both);
            });
        }
        let keep = match stream.try_clone() { Ok(s) => s, Err(_) => return ConnectOutcome::Retryable("Ошибка сокета".into()) };
        let reader0 = match stream.try_clone() { Ok(s) => s, Err(_) => return ConnectOutcome::Retryable("Ошибка сокета".into()) };
        *self.conn_tx.lock().unwrap() = Some(tx.clone());
        *self.conn_sock.lock().unwrap() = Some(keep);

        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut reader = reader0;
        let mut last_rx = crate::util::unix_millis();
        let mut registered = false;
        loop {
            if self.stop.load(Ordering::SeqCst) { return ConnectOutcome::Stopped; }
            match read_bin_frame(&mut reader) {
                BinFrameRead::Timeout => {
                    if crate::util::unix_millis() - last_rx > 45_000 {
                        break;
                    }
                    continue;
                }
                BinFrameRead::Eof => break,
                BinFrameRead::Frame(kind, payload) => {
                    last_rx = crate::util::unix_millis();
                    match kind {
                        KIND_REGISTERED => {
                            if let Ok(txt) = std::str::from_utf8(&payload) {
                                if let Some(j) = crate::json::parse(txt) {
                                    if let Some(vip_s) = j.get("vip").and_then(|x| x.as_str()) {
                                        if let Some(v) = vip_from_string(vip_s) {
                                            *self.my_vip.lock().unwrap() = Some(v);
                                            registered = true;
                                        }
                                    }
                                    if let Some(arr) = j.get("peers").and_then(|x| x.as_arr()) {
                                        self.update_peers(arr);
                                    }
                                }
                            }
                            self.publish_status();
                        }
                        KIND_PEERS => {
                            if let Ok(txt) = std::str::from_utf8(&payload) {
                                if let Some(j) = crate::json::parse(txt) {
                                    if let Some(arr) = j.get("peers").and_then(|x| x.as_arr()) {
                                        self.update_peers(arr);
                                    }
                                }
                            }
                            self.publish_status();
                        }
                        KIND_PING => { let _ = tx.send((KIND_PONG, Vec::new())); }
                        KIND_ERROR => {
                            let txt = String::from_utf8_lossy(&payload).to_string();
                            if let Some(j) = crate::json::parse(&txt) {
                                let msg = j.get("message").and_then(|x| x.as_str()).unwrap_or("ошибка релея").to_string();
                                self.state.set_error(&format!("Виртуальная сеть: {}", msg));
                            }
                            break;
                        }
                        KIND_OPEN => self.handle_inbound_open(&payload),
                        KIND_DATA => {
                            if payload.len() >= 8 {
                                let src = rd_u32(&payload, 0);
                                let sid = rd_u32(&payload, 4);
                                let data = payload[8..].to_vec();
                                if let Some(sender) = self.streams.lock().unwrap().get(&(src, sid)).cloned() {
                                    let _ = sender.send(StreamEvent::Data(data));
                                }
                            }
                        }
                        KIND_CLOSE => {
                            if payload.len() >= 8 {
                                let src = rd_u32(&payload, 0);
                                let sid = rd_u32(&payload, 4);
                                if let Some(sender) = self.streams.lock().unwrap().remove(&(src, sid)) {
                                    let _ = sender.send(StreamEvent::Close);
                                }
                            }
                        }
                        KIND_UDP => self.handle_inbound_udp(&payload),
                        _ => {}
                    }
                }
            }
        }
        *self.conn_tx.lock().unwrap() = None;
        *self.conn_sock.lock().unwrap() = None;
        self.streams.lock().unwrap().clear();
        self.rx_map.lock().unwrap().clear();
        self.publish_status();
        if registered { ConnectOutcome::SessionEnded } else { ConnectOutcome::Retryable("Не удалось зарегистрироваться в виртуальной сети".into()) }
    }

    fn update_peers(&self, arr: &[Json]) {
        let mut map = HashMap::new();
        for p in arr {
            if let (Some(vip_s), Some(name)) = (p.get("vip").and_then(|x| x.as_str()), p.get("name").and_then(|x| x.as_str())) {
                if let Some(v) = vip_from_string(vip_s) {
                    map.insert(v, VlanPeerInfo {
                        vip: vip_s.to_string(),
                        name: name.to_string(),
                        role: p.get("role").and_then(|x| x.as_str()).unwrap_or("peer").to_string(),
                    });
                }
            }
        }
        *self.peers.lock().unwrap() = map;
    }

    fn handle_inbound_open(self: &Arc<Self>, payload: &[u8]) {
        if payload.len() < 10 { return; }
        let src_vip = rd_u32(payload, 0);
        let sid = rd_u32(payload, 4);
        let dst_port = rd_u16(payload, 8);
        let key = (src_vip, sid);
        let rx = self.register_stream(key);
        let target = SocketAddr::from(([127, 0, 0, 1], dst_port));
        match TcpStream::connect_timeout(&target, Duration::from_secs(4)) {
            Ok(sock) => {
                let ov = self.clone();
                std::thread::spawn(move || ov.pump_socket_with_rx(key, sock, rx));
            }
            Err(_) => {
                self.streams.lock().unwrap().remove(&key);
                let mut p = Vec::with_capacity(4);
                wr_u32(&mut p, sid);
                self.send_frame(KIND_CLOSE, p);
            }
        }
    }

    fn pump_socket_with_rx(self: &Arc<Self>, key: (u32, u32), sock: TcpStream, rx: mpsc::Receiver<StreamEvent>) {
        let _ = sock.set_nodelay(true);
        let mut wa = match sock.try_clone() { Ok(s) => s, Err(_) => return };
        std::thread::spawn(move || {
            while let Ok(ev) = rx.recv() {
                match ev {
                    StreamEvent::Data(d) => { if wa.write_all(&d).is_err() { break; } }
                    StreamEvent::Close => break,
                }
            }
            let _ = wa.shutdown(std::net::Shutdown::Both);
        });
        let ov = self.clone();
        std::thread::spawn(move || {
            let mut rb = sock;
            let mut buf = [0u8; 16384];
            loop {
                match rb.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut payload = Vec::with_capacity(4 + n);
                        wr_u32(&mut payload, key.1);
                        payload.extend_from_slice(&buf[..n]);
                        if !ov.send_frame(KIND_DATA, payload) { break; }
                    }
                    Err(_) => break,
                }
            }
            let mut payload = Vec::with_capacity(4);
            wr_u32(&mut payload, key.1);
            ov.send_frame(KIND_CLOSE, payload);
            ov.streams.lock().unwrap().remove(&key);
            ov.rx_map.lock().unwrap().remove(&key);
        });
    }
}

enum ConnectOutcome {
    Stopped,
    Retryable(String),
    SessionEnded,
}
