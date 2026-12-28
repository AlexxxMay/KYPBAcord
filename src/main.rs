//! KYPBAcord 0.0.1 — приватные аудио/видеозвонки, демонстрация экрана и чат без сторонних серверов.
//!
//! Режимы:
//!  * Хост: создаёт чат (логин+пароль задаются при создании), хранит историю и файлы в выбранной папке,
//!    подтверждает первое сопряжение новых устройств. До 4 участников.
//!  * Подключение: вход по адресу/паролю хоста; после первого успешного сопряжения — автоподключение.
//!
//! Ядро — только std (без внешних крейтов): ChaCha20-Poly1305, X25519, SHA-256/PBKDF2/HKDF реализованы в src/.

mod chacha;
mod client;
mod host;
mod json;
mod overlay;
mod platform;
mod relay;
mod proto;
mod sha256;
mod state;
mod store;
mod ui_server;
mod util;
mod vlan;
mod x25519;

pub const VERSION: &str = "0.0.1";

const USAGE: &str = r#"KYPBAcord 0.0.1 — аудио/видеозвонки, демонстрация экрана и чат (без сторонних серверов)

Запуск без параметров откроет интерфейс в браузере, где можно:
  1) «Создать хост» — придумать логин и пароль хоста и папку для данных, затем нажать запуск;
  2) «Подключиться» на другом устройстве — ввести адрес, логин и пароль хоста.
После первого успешного подключения сопряжение автоматическое.

Режимы командной строки:
  --host-create  --login L --password P --name N [--data-dir D] [--port 4777]
  --host-start   [--password P] [--data-dir D]
  --connect      --addr HOST[:4777] --login L --password P --name N
  --reconnect    (автоподключение по сохранённому сопряжению)
Общее:
  --ui-port 4778        порт локального веб-интерфейса (127.0.0.1)
  --ui-bind 127.0.0.1   адрес интерфейса (--lan-ui = 0.0.0.0, только доверенная сеть!)
  --config-dir D        каталог настроек этого устройства
  --no-browser          не открывать браузер автоматически

Виртуальная локальная сеть (сопряжение через интернет):
  --relay [--relay-port 4780] [--relay-token T]
                        запустить релей виртуальной сети (коммутатор) на этой машине
  --vlan-relay АДРЕС    адрес релея, напр. 203.0.113.10:4780
  --vlan-net ИМЯ        имя виртуальной сети (одинаковое на всех устройствах)
  --vlan-token T        токен сети (одинаковый на всех устройствах; хранится только его хэш)
  --vlan "4777:host:4777"  проброс порта: локальный:пир:порт_пира (можно через запятую)
  --check               самопроверка криптографии и выход
  --version, --help

Пароль также можно передать через переменную окружения KYPBACORD_PASSWORD (для автоматизации).
"#;

struct Args {
    map: std::collections::HashMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    fn get(&self, k: &str) -> Option<&str> { self.map.get(k).map(|s| s.as_str()) }
    fn has(&self, k: &str) -> bool { self.flags.iter().any(|f| f == k) }
}

fn parse_args() -> Args {
    let mut map = std::collections::HashMap::new();
    let mut flags = Vec::new();
    let mut it = std::env::args().skip(1).peekable();
    while let Some(a) = it.next() {
        if a.starts_with("--") {
            let name = a[2..].to_string();
            // значение может быть --key=value или --key value (если следующее не флаг)
            if let Some(eq) = name.find('=') {
                let (k, v) = name.split_at(eq);
                map.insert(k.to_string(), v[1..].to_string());
            } else if matches!(it.peek(), Some(n) if !n.starts_with("--")) {
                map.insert(name, it.next().unwrap());
            } else {
                flags.push(name);
            }
        }
    }
    Args { map, flags }
}

fn prompt_line(label: &str) -> String {
    use std::io::Write;
    eprint!("{}: ", label);
    let _ = std::io::stderr().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    s.trim().to_string()
}

fn password_from(args: &Args) -> Option<String> {
    if let Some(p) = args.get("password") { return Some(p.to_string()); }
    if let Ok(p) = std::env::var("KYPBACORD_PASSWORD") { if !p.is_empty() { return Some(p); } }
    None
}

fn self_test() -> i32 {
    // Быстрая проверка криптоядра: алгоритмы и инварианты.
    let checks: Vec<(&str, bool)> = vec![
        ("SHA-256('abc')", util::hex_encode(&sha256::sha256(b"abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ];
    let mut all = checks.iter().all(|(_, ok)| *ok);
    // X25519: обе стороны получают общий секрет
    let mut a = [0u8; 32]; let mut b = [0u8; 32];
    platform::fill_random(&mut a);
    platform::fill_random(&mut b);
    let ap = x25519::basepoint(&a);
    let bp = x25519::basepoint(&b);
    let agree = x25519::scalarmult_checked(&a, &bp) == x25519::scalarmult_checked(&b, &ap);
    println!("X25519 ECDH agreement: {}", if agree { "OK" } else { "FAIL" });
    all &= agree;
    // AEAD: roundtrip и отказ при подделке
    let key = [9u8; 32];
    let nonce = [1u8; 12];
    let ct = chacha::aead_encrypt(&key, &nonce, b"aad", b"kypbacord self-test");
    let rt = chacha::aead_decrypt(&key, &nonce, b"aad", &ct).as_deref() == Some(b"kypbacord self-test".as_ref());
    let mut bad = ct.clone();
    if !bad.is_empty() { let n = bad.len() - 1; bad[n] ^= 1; }
    let tamper_rejected = chacha::aead_decrypt(&key, &nonce, b"aad", &bad).is_none();
    println!("ChaCha20-Poly1305 roundtrip: {}", if rt { "OK" } else { "FAIL" });
    println!("ChaCha20-Poly1305 tamper rejected: {}", if tamper_rejected { "OK" } else { "FAIL" });
    all &= rt && tamper_rejected;
    // малый порядок отвергается
    let small = x25519::scalarmult_checked(&a, &[0u8; 32]).is_none();
    println!("X25519 small-order rejected: {}", if small { "OK" } else { "FAIL" });
    all &= small;
    println!("KYPBAcord {} self-test: {}", VERSION, if all { "OK" } else { "FAILED" });
    if all { 0 } else { 1 }
}

fn main() {
    let args = parse_args();
    if args.has("help") || args.has("h") {
        print!("{}", USAGE);
        return;
    }
    if args.has("version") || args.has("v") {
        println!("KYPBAcord {}", VERSION);
        return;
    }
    if let Some(dir) = args.get("config-dir") {
        std::env::set_var("KYPBACORD_CONFIG_DIR", dir);
    }
    if args.has("check") {
        std::process::exit(self_test());
    }

    // Режим релея виртуальной сети: отдельный процесс-коммутатор, интерфейс не нужен.
    if args.has("relay") {
        let port: u16 = args.get("relay-port").and_then(|p| p.parse().ok()).unwrap_or(vlan::RELAY_PORT);
        let token = args.get("relay-token").map(|s| s.to_string())
            .or_else(|| std::env::var("KYPBACORD_RELAY_TOKEN").ok())
            .filter(|s| !s.is_empty());
        let cfg = relay::RelayConfig { port, token_key: token.as_deref().map(vlan::relay_token_key) };
        if token.is_none() {
            eprintln!("ВНИМАНИЕ: релей без токена открыт для всех. Рекомендуется --relay-token.");
        }
        match relay::serve_relay(cfg) {
            Ok(()) => std::process::exit(0),
            Err(e) => { eprintln!("{}", e); std::process::exit(1); }
        }
    }

    let state = state::AppState::new();
    let data_dir = args.get("data-dir").map(|s| std::path::PathBuf::from(s));

    if args.has("host-create") {
        let login = args.get("login").unwrap_or("").to_string();
        let name = args.get("name").unwrap_or("").to_string();
        let port = args.get("port").and_then(|p| p.parse().ok()).unwrap_or(proto::DEFAULT_HOST_PORT);
        let password = password_from(&args).unwrap_or_default();
        if !proto::valid_login(&login) || !proto::valid_name(&name) {
            eprintln!("Задайте корректные --login и --name");
            std::process::exit(2);
        }
        if password.chars().count() < 8 {
            eprintln!("Пароль (аргумент --password или KYPBACORD_PASSWORD) должен быть не короче 8 символов");
            std::process::exit(2);
        }
        if store::load_host_config().is_none() {
            let salt = util::random_bytes(16);
            let pwk = proto::password_key(password.as_bytes(), &salt, proto::PBKDF2_ITER);
            let cfg = store::HostConfig { login, name, salt, pwk, iter: proto::PBKDF2_ITER, port };
            if let Err(e) = store::save_host_config(&cfg) {
                eprintln!("Не удалось сохранить конфигурацию хоста: {}", e);
                std::process::exit(1);
            }
            state.set_has_host_config(true);
        }
        match store::load_host_config() {
            Some(cfg) => {
                let pwk = proto::password_key(password.as_bytes(), &cfg.salt, cfg.iter);
                if !sha256::ct_eq(&pwk, &cfg.pwk) {
                    eprintln!("Неверный пароль хоста");
                    std::process::exit(2);
                }
                let mut cfg2 = cfg;
                if args.get("port").is_some() { cfg2.port = port; let _ = store::save_host_config(&cfg2); }
                let dir = data_dir.unwrap_or_else(platform::default_data_dir);
                if let Err(e) = host::start_host(state.clone(), cfg2, dir) {
                    eprintln!("{}", e);
                    state.set_error(&e);
                }
            }
            None => std::process::exit(1),
        }
    } else if args.has("host-start") {
        match store::load_host_config() {
            Some(cfg) => {
                let password = password_from(&args).unwrap_or_else(|| prompt_line("Пароль хоста"));
                let pwk = proto::password_key(password.as_bytes(), &cfg.salt, cfg.iter);
                if !sha256::ct_eq(&pwk, &cfg.pwk) {
                    eprintln!("Неверный пароль хоста");
                    std::process::exit(2);
                }
                let dir = data_dir.unwrap_or_else(platform::default_data_dir);
                if let Err(e) = host::start_host(state.clone(), cfg, dir) {
                    eprintln!("{}", e);
                    state.set_error(&e);
                }
            }
            None => {
                eprintln!("Хост ещё не создан. Сначала выполните --host-create или создайте хост в интерфейсе.");
                std::process::exit(2);
            }
        }
    } else if args.has("connect") {
        let addr = args.get("addr").unwrap_or("");
        let login = args.get("login").unwrap_or("");
        let name = args.get("name").unwrap_or("");
        let password = password_from(&args);
        let core = client::ClientCore::new(state.clone());
        match core.start(addr, login, password.as_deref(), name) {
            Ok(()) => {}
            Err(e) => {
                eprintln!("{}", e);
                state.set_error(&e);
            }
        }
    } else if args.has("reconnect") {
        let core = client::ClientCore::new(state.clone());
        if let Err(e) = core.reconnect_saved() {
            eprintln!("{}", e);
            state.set_error(&e);
        }
    }

    // Виртуальная локальная сеть: CLI-флаги имеют приоритет, иначе — сохранённая конфигурация.
    apply_vlan_cli(&args, &state);
    if state.overlay().is_none() {
        if let Some(vc) = overlay::load_vlan_config() {
            if vc.enabled && !vc.relay_addr.is_empty() && !vc.net.is_empty() {
                let role = if state.mode() == state::Mode::Host || vc.role == "host" { "host" } else { "peer" };
                start_overlay_from(&state, &vc, role);
            }
        }
    }

    let ui_port: u16 = args.get("ui-port").and_then(|p| p.parse().ok()).unwrap_or(proto::DEFAULT_UI_PORT);
    let bind = if args.has("lan-ui") {
        "0.0.0.0".to_string()
    } else if let Some(b) = args.get("ui-bind") {
        b.to_string()
    } else if let Ok(b) = std::env::var("KYPBACORD_UI_BIND") {
        if b.is_empty() { "127.0.0.1".to_string() } else { b }
    } else {
        "127.0.0.1".to_string()
    };
    let open_browser = !args.has("no-browser");
    if let Err(e) = ui_server::serve_ui(state, &bind, ui_port, open_browser) {
        eprintln!("Не удалось запустить интерфейс: {}", e);
        std::process::exit(1);
    }
}


/// Имя устройства для регистрации в виртуальной сети.
fn vlan_display_name(state: &state::AppState) -> String {
    let mn = state.me_name();
    if !mn.trim().is_empty() { return mn; }
    if let Some(c) = store::load_host_config() { if !c.name.trim().is_empty() { return c.name; } }
    if let Some(c) = client::load_client_config() { if !c.my_name.trim().is_empty() { return c.my_name; } }
    "KYPBAcord".to_string()
}

/// Запуск оверлея по сохранённой конфигурации виртуальной сети.
fn start_overlay_from(state: &std::sync::Arc<state::AppState>, vc: &overlay::VlanConfig, role: &str) {
    let cfg = overlay::OverlayConfig {
        relay_addr: vc.relay_addr.clone(),
        net: vc.net.clone(),
        token_key: vc.token_key.clone(),
        role: role.to_string(),
        display_name: vlan_display_name(state),
        vip_req: None,
    };
    state.start_overlay(cfg, vc.mappings.clone());
}

/// CLI: --vlan-relay/--vlan-net/--vlan-token/--vlan "local:peer:port[,..]" — сохранить и запустить оверлей.
fn apply_vlan_cli(args: &Args, state: &std::sync::Arc<state::AppState>) {
    let relay = args.get("vlan-relay");
    let net = args.get("vlan-net");
    let token = args.get("vlan-token");
    let mapping_s = args.get("vlan");
    if relay.is_none() && net.is_none() && token.is_none() && mapping_s.is_none() {
        return;
    }
    let mut vc = overlay::load_vlan_config().unwrap_or(overlay::VlanConfig {
        enabled: false, relay_addr: String::new(), net: String::new(), token_key: Vec::new(), role: String::new(), mappings: Vec::new(),
    });
    if let Some(r) = relay { vc.relay_addr = r.to_string(); }
    if let Some(n) = net { vc.net = n.to_string(); }
    if let Some(tok) = token { if !tok.is_empty() { vc.token_key = vlan::relay_token_key(tok).to_vec(); } }
    if let Some(ms) = mapping_s {
        let mut maps = Vec::new();
        for part in ms.split(',') {
            let p: Vec<&str> = part.trim().split(':').collect();
            if p.len() == 3 {
                if let (Ok(lp), Ok(pp)) = (p[0].parse::<u16>(), p[2].parse::<u16>()) {
                    maps.push(overlay::MappingCfg { local_port: lp, peer_vip: p[1].to_string(), peer_port: pp, proto: "tcp".to_string() });
                }
            }
        }
        if !maps.is_empty() { vc.mappings = maps; }
    }
    vc.enabled = true;
    let role = if state.mode() == state::Mode::Host { "host" } else { "peer" };
    vc.role = role.to_string();
    if let Err(e) = overlay::save_vlan_config(&vc) {
        eprintln!("Не удалось сохранить настройки виртуальной сети: {}", e);
        return;
    }
    start_overlay_from(state, &vc, role);
}
