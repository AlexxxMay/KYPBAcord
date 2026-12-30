//! Общее состояние приложения: участники, события для локального UI, «аплинк» к ядру хоста/клиента.

use crate::json::{Json, s};
use std::collections::HashMap;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub enum OutCmd {
    Msg(Json),
    Close,
}

pub type CmdTx = Sender<OutCmd>;

#[derive(Clone, Debug)]
pub struct Participant {
    pub fp: String,
    pub name: String,
    pub is_host: bool,
    pub paired: bool,
    pub online: bool,
    pub audio: bool,
    pub video: bool,
    pub screen: bool,
    pub screen_label: String,
    pub vip: String, // виртуальный IP в виртуальной сети (10.77.0.x), пусто если виртуальная сеть не используется
}

impl Participant {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("fp", s(&self.fp)),
            ("name", s(&self.name)),
            ("is_host", crate::json::b(self.is_host)),
            ("paired", crate::json::b(self.paired)),
            ("online", crate::json::b(self.online)),
            ("audio", crate::json::b(self.audio)),
            ("video", crate::json::b(self.video)),
            ("screen", crate::json::b(self.screen)),
            ("screen_label", s(&self.screen_label)),
            ("vip", s(&self.vip)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct PendingInfo {
    pub fp: String,
    pub name: String,
    pub addr: String,
}

#[derive(Clone, PartialEq)]
pub enum Mode { Off, Host, Client }

#[derive(Clone, Debug)]
pub struct VlanPeerInfo {
    pub vip: String,
    pub name: String,
    pub role: String,
}

#[derive(Clone, Debug)]
pub struct VlanMappingInfo {
    pub id: String,
    pub local_port: u16,
    pub peer_vip: String,
    pub peer_port: u16,
    pub proto: String,
}

/// Статус виртуальной локальной сети (оверлей через релей) для UI.
#[derive(Clone, Debug)]
pub struct VlanStatus {
    pub enabled: bool,
    pub connected: bool,
    pub relay_addr: String,
    pub net: String,
    pub my_vip: String,
    pub peers: Vec<VlanPeerInfo>,
    pub mappings: Vec<VlanMappingInfo>,
}

impl Default for VlanStatus {
    fn default() -> Self {
        VlanStatus { enabled: false, connected: false, relay_addr: String::new(), net: String::new(), my_vip: String::new(), peers: Vec::new(), mappings: Vec::new() }
    }
}

impl VlanStatus {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("enabled", crate::json::b(self.enabled)),
            ("connected", crate::json::b(self.connected)),
            ("relay_addr", s(&self.relay_addr)),
            ("net", s(&self.net)),
            ("my_vip", s(&self.my_vip)),
            ("peers", Json::Arr(self.peers.iter().map(|p| Json::obj(vec![
                ("vip", s(&p.vip)), ("name", s(&p.name)), ("role", s(&p.role)),
            ])).collect())),
            ("mappings", Json::Arr(self.mappings.iter().map(|m| Json::obj(vec![
                ("id", s(&m.id)), ("local_port", crate::json::i(m.local_port as i64)),
                ("peer_vip", s(&m.peer_vip)), ("peer_port", crate::json::i(m.peer_port as i64)), ("proto", s(&m.proto)),
            ])).collect())),
        ])
    }
}

pub enum Uplink {
    Host(Arc<crate::host::HostCore>),
    Peer(CmdTx), // клиент: канал писателю соединения с хостом
}

/// Хост, найденный маяком автопоиска в локальной сети.
#[derive(Clone)]
pub struct DiscoveredInfo {
    pub name: String,
    pub login: String,
    pub addr: String, // IP:порт хоста
    pub seen_ms: u64,
}

struct Inner {
    mode: Mode,
    me_name: String,
    me_fp: String,
    participants: Vec<Participant>,
    pending: Vec<PendingInfo>,
    status: String,
    last_error: String,
    data_dir: String,
    port: u16,
    vlan: VlanStatus,
    saved_host: String,   // адрес хоста из сохранённого сопряжения (для экрана «автоподключение»)
    saved_login: String,
    has_saved_pairing: bool,
    has_host_config: bool,
    stopped: bool,        // ручная остановка: не переподключаться
    discovered: Vec<DiscoveredInfo>,
    lan_addr: String,     // локальный IP этого устройства (для приглашений)
}

/// Рассылка событий браузерному UI этого устройства (SSE).
pub struct Hub {
    subs: Mutex<Vec<Sender<Json>>>,
}

impl Hub {
    fn new() -> Self { Hub { subs: Mutex::new(Vec::new()) } }
    pub fn subscribe(&self) -> Receiver<Json> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.subs.lock().unwrap().push(tx);
        rx
    }
    pub fn publish(&self, ev: &Json) {
        let mut subs = self.subs.lock().unwrap();
        subs.retain(|tx| tx.send(ev.clone()).is_ok());
    }
    pub fn publish_state(&self) {
        self.publish(&Json::obj(vec![("type", s("state"))]));
    }
}

pub struct AppState {
    inner: Mutex<Inner>,
    pub hub: Hub,
    uplink: Mutex<Option<Uplink>>,
    client_core: Mutex<Option<Arc<crate::client::ClientCore>>>,
    overlay: Mutex<Option<Arc<crate::overlay::Overlay>>>,
    pub ui_token: String,
}

impl AppState {
    pub fn new() -> Arc<AppState> {
        let cfg = crate::store::load_host_config();
        let has_host_config = cfg.is_some();
        let saved = crate::client::load_client_config();
        let (saved_host, saved_login, has_saved_pairing) = match &saved {
            Some(c) => (c.addr.clone(), c.login.clone(), c.token_b64.is_some()),
            None => (String::new(), String::new(), false),
        };
        let state = Arc::new(AppState {
            inner: Mutex::new(Inner {
                mode: Mode::Off,
                me_name: String::new(),
                me_fp: String::new(),
                participants: Vec::new(),
                pending: Vec::new(),
                status: "off".to_string(),
                last_error: String::new(),
                vlan: VlanStatus::default(),
                data_dir: String::new(),
                port: cfg.map(|c| c.port).unwrap_or(crate::proto::DEFAULT_HOST_PORT),
                saved_host,
                saved_login,
                has_saved_pairing,
                has_host_config,
                stopped: false,
                discovered: Vec::new(),
                lan_addr: crate::platform::lan_ip(),
            }),
            hub: Hub::new(),
            uplink: Mutex::new(None),
            client_core: Mutex::new(None),
            overlay: Mutex::new(None),
            ui_token: crate::util::hex_encode(&crate::util::random_bytes(32)),
        });
        // Автопоиск хостов рядом — на протяжении всего жизненного цикла процесса.
        crate::discovery::spawn_listener(state.clone());
        state
    }

    pub fn lan_addr(&self) -> String {
        self.inner.lock().unwrap().lan_addr.clone()
    }

    /// Запомнить хост, услышанный по маяку локальной сети (дедуп по адресу).
    pub fn note_discovered(&self, name: &str, login: &str, addr: &str) {
        let mut changed = false;
        {
            let mut g = self.inner.lock().unwrap();
            let now = crate::util::unix_millis();
            // Один хост = пара (логин, порт): маяк приходит и с адреса интерфейса,
            // и с loopback — не показываем дубликаты, предпочитаем не-loopback адрес.
            fn port_of(a: &str) -> &str { a.rsplit(':').next().unwrap_or("") }
            let same_host = |d: &DiscoveredInfo| d.login == login && port_of(&d.addr) == port_of(addr);
            let is_loop = |a: &str| a.starts_with("127.0.0.1:") || a.starts_with("[::1]:");
            if let Some(d) = g.discovered.iter_mut().find(|d| same_host(d)) {
                if is_loop(addr) && !is_loop(&d.addr) {
                    d.seen_ms = now; // настоящий адрес уже есть — только освежаем
                } else {
                    if d.addr != addr || d.name != name {
                        changed = true;
                    }
                    d.name = name.to_string();
                    d.addr = addr.to_string();
                    d.seen_ms = now;
                }
            } else {
                g.discovered.push(DiscoveredInfo {
                    name: name.to_string(),
                    login: login.to_string(),
                    addr: addr.to_string(),
                    seen_ms: now,
                });
                changed = true;
            }
            g.discovered.retain(|d| now.saturating_sub(d.seen_ms) < 15_000);
        }
        if changed {
            self.hub.publish_state();
        }
    }

    pub fn mode(&self) -> Mode { self.inner.lock().unwrap().mode.clone() }
    pub fn is_off(&self) -> bool { self.mode() == Mode::Off }
    pub fn stopped(&self) -> bool { self.inner.lock().unwrap().stopped }
    pub fn me_fp(&self) -> String { self.inner.lock().unwrap().me_fp.clone() }
    pub fn me_name(&self) -> String { self.inner.lock().unwrap().me_name.clone() }
    pub fn has_saved_pairing(&self) -> bool { self.inner.lock().unwrap().has_saved_pairing }

    pub fn set_mode(&self, mode: Mode, me_name: &str, me_fp: &str) {
        let mut g = self.inner.lock().unwrap();
        g.mode = mode;
        g.me_name = me_name.to_string();
        g.me_fp = me_fp.to_string();
        g.stopped = false;
        drop(g);
        self.hub.publish_state();
    }
    pub fn set_status(&self, status: &str) {
        self.inner.lock().unwrap().status = status.to_string();
        self.hub.publish_state();
    }
    pub fn set_error(&self, err: &str) {
        self.inner.lock().unwrap().last_error = err.to_string();
        self.hub.publish_state();
    }
    pub fn clear_error(&self) { self.inner.lock().unwrap().last_error.clear(); }
    pub fn set_participants(&self, parts: Vec<Participant>) {
        self.inner.lock().unwrap().participants = parts;
        self.hub.publish_state();
    }
    pub fn set_pending(&self, pending: Vec<PendingInfo>) {
        self.inner.lock().unwrap().pending = pending;
        self.hub.publish_state();
    }
    pub fn set_me_name(&self, name: &str) {
        self.inner.lock().unwrap().me_name = name.to_string();
        self.hub.publish_state();
    }
    pub fn set_data_dir(&self, dir: &str) { self.inner.lock().unwrap().data_dir = dir.to_string(); }
    pub fn set_vlan_status(&self, st: VlanStatus) {
        self.inner.lock().unwrap().vlan = st;
        self.hub.publish_state();
    }
    pub fn vlan_status(&self) -> VlanStatus { self.inner.lock().unwrap().vlan.clone() }
    pub fn reset_vlan_status(&self) {
        self.inner.lock().unwrap().vlan = VlanStatus::default();
        self.hub.publish_state();
    }
    pub fn set_port(&self, port: u16) { self.inner.lock().unwrap().port = port; }
    pub fn mark_stopped(&self) {
        let mut g = self.inner.lock().unwrap();
        g.mode = Mode::Off;
        g.status = "off".to_string();
        g.stopped = true;
        g.participants.clear();
        g.pending.clear();
        drop(g);
        self.hub.publish_state();
    }
    pub fn set_saved_pairing(&self, addr: &str, login: &str, has: bool) {
        let mut g = self.inner.lock().unwrap();
        g.saved_host = addr.to_string();
        g.saved_login = login.to_string();
        g.has_saved_pairing = has;
        drop(g);
        self.hub.publish_state();
    }
    pub fn set_has_host_config(&self, has: bool) {
        self.inner.lock().unwrap().has_host_config = has;
    }

    pub fn set_uplink(&self, up: Option<Uplink>) {
        *self.uplink.lock().unwrap() = up;
    }
    pub fn uplink_peer_tx(&self) -> Option<CmdTx> {
        match &*self.uplink.lock().unwrap() {
            Some(Uplink::Peer(tx)) => Some(tx.clone()),
            _ => None,
        }
    }
    pub fn set_client_core(&self, c: Option<Arc<crate::client::ClientCore>>) {
        *self.client_core.lock().unwrap() = c;
    }
    pub fn client_core(&self) -> Option<Arc<crate::client::ClientCore>> {
        self.client_core.lock().unwrap().clone()
    }

    pub fn overlay(&self) -> Option<Arc<crate::overlay::Overlay>> {
        self.overlay.lock().unwrap().clone()
    }

    /// Запустить оверлей виртуальной сети (предыдущий останавливается).
    pub fn start_overlay(self: &Arc<Self>, cfg: crate::overlay::OverlayConfig, mappings: Vec<crate::overlay::MappingCfg>) {
        if let Some(old) = self.overlay.lock().unwrap().take() { old.stop(); }
        let ov = crate::overlay::Overlay::start(self.clone(), cfg, mappings);
        *self.overlay.lock().unwrap() = Some(ov);
    }

    pub fn stop_overlay(&self) {
        if let Some(old) = self.overlay.lock().unwrap().take() {
            old.stop();
        } else {
            self.reset_vlan_status();
        }
    }

    pub fn host_core(&self) -> Option<Arc<crate::host::HostCore>> {
        match &*self.uplink.lock().unwrap() {
            Some(Uplink::Host(h)) => Some(h.clone()),
            _ => None,
        }
    }

    /// Отправить JSON хосту (клиентский режим).
    pub fn send_to_host(&self, v: Json) -> bool {
        match self.uplink_peer_tx() {
            Some(tx) => tx.send(OutCmd::Msg(v)).is_ok(),
            None => false,
        }
    }

    pub fn snapshot(&self) -> Json {
        let g = self.inner.lock().unwrap();
        let is_host = g.mode == Mode::Host;
        Json::obj(vec![
            ("version", s(crate::VERSION)),
            ("mode", s(match g.mode { Mode::Off => "off", Mode::Host => "host", Mode::Client => "client" })),
            ("status", s(&g.status)),
            ("last_error", s(&g.last_error)),
            ("me", Json::obj(vec![
                ("name", s(&g.me_name)),
                ("fp", s(&g.me_fp)),
                ("is_host", crate::json::b(is_host)),
            ])),
            ("participants", Json::Arr(g.participants.iter().map(|p| p.to_json()).collect())),
            ("pending", Json::Arr(g.pending.iter().map(|p| Json::obj(vec![
                ("fp", s(&p.fp)), ("name", s(&p.name)), ("addr", s(&p.addr)),
            ])).collect())),
            ("data_dir", s(&g.data_dir)),
            ("port", crate::json::i(g.port as i64)),
            ("has_host_config", crate::json::b(g.has_host_config)),
            ("has_saved_pairing", crate::json::b(g.has_saved_pairing)),
            ("saved_host", s(&g.saved_host)),
            ("saved_login", s(&g.saved_login)),
            ("virtual_lan", g.vlan.to_json()),
            ("lan_addr", s(&g.lan_addr)),
            ("discovered_hosts", {
                let now = crate::util::unix_millis();
                let mut fresh: Vec<&DiscoveredInfo> = g.discovered.iter().filter(|d| now.saturating_sub(d.seen_ms) < 7_000).collect();
                fresh.sort_by(|a, b| a.name.cmp(&b.name));
                Json::Arr(fresh.iter().map(|d| Json::obj(vec![
                    ("name", s(&d.name)), ("login", s(&d.login)), ("addr", s(&d.addr)),
                ])).collect())
            }),
            ("max_participants", crate::json::i(crate::proto::MAX_PARTICIPANTS as i64)),
            ("max_file_size", crate::json::i(crate::proto::MAX_FILE_SIZE as i64)),
        ])
    }

    pub fn publish_chat(&self, msg: &Json) {
        self.hub.publish(&Json::obj(vec![("type", s("chat")), ("msg", msg.clone())]));
    }
    pub fn publish_event(&self, ev: Json) { self.hub.publish(&ev); }

    /// Карта прогресса загрузок браузера (для UI): fid → (получено, всего)
    pub fn progress_map_new() -> HashMap<String, (u64, u64)> { HashMap::new() }
}
