//! Локальный веб-интерфейс устройства.
//! Сервер слушает ТОЛЬКО 127.0.0.1 (токен на запуск вшит в отдаваемую страницу).
//! Исключение — явный флаг --lan-ui / KYPBACORD_UI_BIND для Android-клиента в локальной сети (с предупреждением).

use crate::json::{Json, s};
use crate::state::{AppState, Mode};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

struct Req {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

pub fn serve_ui(state: Arc<AppState>, bind_host: &str, port: u16, open_browser: bool) -> Result<(), String> {
    let (listener, actual_port) = bind_ui(bind_host, port)?;
    serve_ui_listener(state, listener, actual_port, bind_host, open_browser)
}

/// Занимает порт интерфейса (при занятости пробует следующие, до 4799).
/// Выделено отдельно, чтобы вызывающий код (Android) знал итоговый порт.
pub fn bind_ui(bind_host: &str, mut port: u16) -> Result<(TcpListener, u16), String> {
    let mut last_err = String::new();
    loop {
        match TcpListener::bind((bind_host, port)) {
            Ok(l) => return Ok((l, port)),
            Err(e) => {
                last_err = format!("порт {} занят ({})", port, e);
                port += 1;
                if port > 4799 { return Err(last_err); }
            }
        }
    }
}

/// Принимает HTTP-соединения на уже занятом слушателе до завершения процесса/потока.
pub fn serve_ui_listener(state: Arc<AppState>, listener: TcpListener, port: u16, bind_host: &str, open_browser: bool) -> Result<(), String> {
    let url = format!("http://127.0.0.1:{}/", port);
    if bind_host != "127.0.0.1" && bind_host != "localhost" {
        eprintln!("[kypbacord] ВНИМАНИЕ: интерфейс опубликован на {} — доступен из локальной сети по токену. Не используйте вне доверенной сети!", bind_host);
    }
    eprintln!("[kypbacord] Интерфейс: {}", url);
    if open_browser {
        let u = url.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            crate::platform::open_browser(&u);
        });
    }
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let st = state.clone();
                std::thread::spawn(move || {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        handle_conn(s, st);
                    }));
                });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    Ok(())
}

fn handle_conn(mut stream: TcpStream, state: Arc<AppState>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let req = match read_req(&mut stream) { Some(r) => r, None => return };
    let _ = stream.set_read_timeout(None);
    route(&mut stream, &req, &state);
}

fn read_req(stream: &mut TcpStream) -> Option<Req> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
        if buf.len() > 256 * 1024 { return None; }
        if let Some(pos) = find(&buf, b"\r\n\r\n") { break pos + 4; }
        if let Some(pos) = find(&buf, b"\n\n") { break pos + 2; }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let raw_path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (raw_path.clone(), HashMap::new()),
    };
    let clen: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if clen > 3 * 1024 * 1024 { return None; }
    let mut body = buf[header_end..].to_vec();
    while body.len() < clen {
        let mut c2 = [0u8; 16384];
        match stream.read(&mut c2) {
            Ok(0) => return None,
            Ok(n) => body.extend_from_slice(&c2[..n]),
            Err(_) => return None,
        }
    }
    body.truncate(clen);
    Some(Req { method, path, query, headers, body })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for part in q.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            m.insert(k.to_string(), v.to_string());
        }
    }
    m
}

fn token_ok(req: &Req, state: &AppState) -> bool {
    if req.headers.get("x-kypbacord-token").map(|v| v.as_str()) == Some(state.ui_token.as_str()) { return true; }
    if req.query.get("token").map(|v| v.as_str()) == Some(state.ui_token.as_str()) { return true; }
    false
}

fn respond(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let status_text = match status { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", 413 => "Too Large", _ => "Error" };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        status, status_text, content_type, body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn respond_json(stream: &mut TcpStream, status: u16, v: &Json) {
    respond(stream, status, "application/json; charset=utf-8", crate::json::to_string(v).as_bytes());
}

fn ok() -> Json { Json::obj(vec![("ok", crate::json::b(true))]) }
fn err(m: &str) -> Json { Json::obj(vec![("ok", crate::json::b(false)), ("error", s(m))]) }

fn route(stream: &mut TcpStream, req: &Req, state: &Arc<AppState>) {
    let path = req.path.as_str();
    if req.method == "GET" && (path == "/" || path == "/index.html") {
        let html = include_str!("../web/ui.html").replace("__KYPBAcord_TOKEN__", &state.ui_token);
        respond(stream, 200, "text/html; charset=utf-8", html.as_bytes());
        return;
    }
    if !path.starts_with("/api/") {
        respond(stream, 404, "text/plain", b"not found");
        return;
    }
    if !token_ok(req, state) {
        respond_json(stream, 401, &err("Требуется токен интерфейса"));
        return;
    }
    if req.method == "GET" && path == "/api/state" {
        respond_json(stream, 200, &state.snapshot());
        return;
    }
    if req.method == "GET" && path == "/api/history" {
        let hist = match state.mode() {
            Mode::Host => match state.host_core() {
                Some(core) => core.store().history_json(),
                None => Json::obj(vec![("messages", Json::Arr(vec![])), ("files", Json::Arr(vec![]))]),
            },
            Mode::Client => {
                // просим хост переприслать историю и отдаём кэш (событие history придёт по SSE)
                let _ = state.send_to_host(Json::obj(vec![("t", s("resync"))]));
                match state.client_core().and_then(|c| c.last_history.lock().unwrap().clone()) {
                    Some(h) => h,
                    None => Json::obj(vec![("messages", Json::Arr(vec![])), ("files", Json::Arr(vec![]))]),
                }
            }
            Mode::Off => Json::obj(vec![("messages", Json::Arr(vec![])), ("files", Json::Arr(vec![]))]),
        };
        respond_json(stream, 200, &hist);
        return;
    }
    if req.method == "GET" && path == "/api/invite" {
        respond_json(stream, 200, &invite_json(req, state));
        return;
    }
    if req.method == "GET" && path == "/api/vlan/state" {
        respond_json(stream, 200, &vlan_public(state));
        return;
    }
    if req.method == "GET" && path == "/api/events" {
        handle_sse(stream, state);
        return;
    }
    if req.method == "GET" && path.starts_with("/api/file/") {
        handle_download(stream, &path["/api/file/".len()..], state);
        return;
    }
    if req.method == "POST" {
        let body_txt = String::from_utf8_lossy(&req.body).to_string();
        let v = crate::json::parse(&body_txt);
        let v = match v {
            Some(v) => v,
            None => { respond_json(stream, 400, &err("Некорректный JSON")); return; }
        };
        let (status, resp) = dispatch_post(path, &v, state);
        respond_json(stream, status, &resp);
        return;
    }
    respond(stream, 404, "text/plain", b"not found");
}

fn handle_sse(stream: &mut TcpStream, state: &Arc<AppState>) {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() { return; }
    let _ = stream.write_all(b": kypbacord\n\n");
    let _ = stream.flush();
    let rx = state.hub.subscribe();
    loop {
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(ev) => {
                let line = format!("data: {}\n\n", crate::json::to_string(&ev));
                if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() { break; }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if stream.write_all(b": ping\n\n").is_err() || stream.flush().is_err() { break; }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn handle_download(stream: &mut TcpStream, fid: &str, state: &Arc<AppState>) {
    let fid = fid.trim();
    if !crate::store::valid_fid(fid) {
        respond_json(stream, 404, &err("Файл не найден"));
        return;
    }
    let (path, name) = match state.mode() {
        Mode::Host => {
            match state.host_core() {
                Some(core) => {
                    let st = core.store();
                    match st.files.get(fid) {
                        Some(m) => (st.blob_path(fid), m.name.clone()),
                        None => { respond_json(stream, 404, &err("Файл не найден на хосте")); return; }
                    }
                }
                None => { respond_json(stream, 409, &err("Хост не запущен")); return; }
            }
        }
        Mode::Client => match crate::client::ClientCore::cached_file(fid) {
            Some(x) => x,
            None => { respond_json(stream, 404, &err("Файл ещё не скачан. Нажмите «Скачать»")); return; }
        },
        Mode::Off => { respond_json(stream, 409, &err("Приложение не подключено")); return; }
    };
    let mut f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => { respond_json(stream, 404, &err("Файл недоступен")); return; }
    };
    let size = f.metadata().map(|m| m.len()).unwrap_or(0);
    let safe_ascii: String = name.chars().map(|c| if c.is_ascii() && c != '"' { c } else { '_' }).collect();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"{}\"; filename*=UTF-8''{}\r\nConnection: close\r\n\r\n",
        size, safe_ascii, percent_encode(&name)
    );
    if stream.write_all(head.as_bytes()).is_err() { return; }
    let mut buf = [0u8; 65536];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => { if stream.write_all(&buf[..n]).is_err() { break; } }
            Err(_) => break,
        }
    }
    let _ = stream.flush();
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn gs(v: &Json, k: &str) -> String { v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string() }
fn gi(v: &Json, k: &str) -> i64 { v.get(k).and_then(|x| x.as_i64()).unwrap_or(0) }

fn dispatch_post(path: &str, v: &Json, state: &Arc<AppState>) -> (u16, Json) {
    match path {
        "/api/host/create" => {
            if !state.is_off() { return (409, err("Приложение уже запущено в режиме хоста/клиента")); }
            let login = gs(v, "login");
            let name = gs(v, "name");
            let password = gs(v, "password");
            let port = gi(v, "port");
            let port = if port == 0 { crate::proto::DEFAULT_HOST_PORT } else { port as u16 };
            if !crate::proto::valid_login(&login) { return (400, err("Некорректный логин (до 40 символов, без пробелов)")); }
            if !crate::proto::valid_name(&name) { return (400, err("Некорректное отображаемое имя")); }
            if password.chars().count() < 8 { return (400, err("Пароль должен быть не короче 8 символов")); }
            if crate::store::load_host_config().is_some() {
                return (409, err("Хост уже создан. Используйте «Войти как хост»"));
            }
            let salt = crate::util::random_bytes(16);
            let pwk = crate::proto::password_key(password.as_bytes(), &salt, crate::proto::PBKDF2_ITER);
            let cfg = crate::store::HostConfig { login, name, salt, pwk, iter: crate::proto::PBKDF2_ITER, port };
            if let Err(e) = crate::store::save_host_config(&cfg) { return (500, err(&format!("Не удалось сохранить настройки хоста: {}", e))); }
            state.set_has_host_config(true);
            let dir = data_dir_from(v);
            match crate::host::start_host(state.clone(), cfg, dir) {
                Ok(_) => { ensure_overlay_role(state); (200, ok()) }
                Err(e) => (500, err(&e)),
            }
        }
        "/api/host/login" => {
            if !state.is_off() { return (409, err("Приложение уже запущено")); }
            let cfg = match crate::store::load_host_config() {
                Some(c) => c,
                None => return (404, err("Хост ещё не создан")),
            };
            let password = gs(v, "password");
            let pwk = crate::proto::password_key(password.as_bytes(), &cfg.salt, cfg.iter);
            if !crate::sha256::ct_eq(&pwk, &cfg.pwk) { return (401, err("Неверный пароль хоста")); }
            let dir = data_dir_from(v);
            match crate::host::start_host(state.clone(), cfg, dir) {
                Ok(_) => { ensure_overlay_role(state); (200, ok()) }
                Err(e) => (500, err(&e)),
            }
        }
        "/api/host/stop" => {
            if let Some(core) = state.host_core() {
                crate::host::stop_host(&core);
                state.set_uplink(None);
                state.mark_stopped();
                (200, ok())
            } else { (409, err("Хост не запущен")) }
        }
        "/api/connect" => {
            if state.mode() == Mode::Host { return (409, err("Остановите хост перед подключением")); }
            if let Some(old) = state.client_core() { old.disconnect(false); }
            std::thread::sleep(Duration::from_millis(150));
            let core = crate::client::ClientCore::new(state.clone());
            match core.start(&gs(v, "addr"), &gs(v, "login"), Some(&gs(v, "password")), &gs(v, "name")) {
                Ok(()) => (200, ok()),
                Err(e) => (400, err(&e)),
            }
        }
        "/api/reconnect" => {
            if state.mode() == Mode::Host { return (409, err("Остановите хост перед подключением")); }
            let core = state.client_core().unwrap_or_else(|| crate::client::ClientCore::new(state.clone()));
            match core.reconnect_saved() {
                Ok(()) => (200, ok()),
                Err(e) => (400, err(&e)),
            }
        }
        "/api/disconnect" => {
            if let Some(core) = state.client_core() { core.disconnect(false); (200, ok()) }
            else if let Some(core) = state.host_core() {
                crate::host::stop_host(&core);
                state.set_uplink(None);
                state.mark_stopped();
                (200, ok())
            } else { (409, err("Не подключено")) }
        }
        "/api/unpair_self" => {
            match state.client_core() {
                Some(core) => { core.disconnect(true); (200, ok()) }
                None => (409, err("Вы не в клиентском режиме")),
            }
        }
        "/api/kick" => {
            match state.host_core() {
                Some(core) => { core.kick(&gs(v, "fp")); state.hub.publish_state(); (200, ok()) }
                None => (409, err("Вы не хост")),
            }
        }
        "/api/approve" => {
            match state.host_core() {
                Some(core) => { core.decide(&gs(v, "fp"), true); (200, ok()) }
                None => (409, err("Вы не хост")),
            }
        }
        "/api/reject" => {
            match state.host_core() {
                Some(core) => { core.decide(&gs(v, "fp"), false); (200, ok()) }
                None => (409, err("Вы не хост")),
            }
        }
        "/api/chat" => {
            let text = gs(v, "text");
            match state.mode() {
                Mode::Host => match state.host_core() {
                    Some(core) => match core.local_chat(&text) { Ok(()) => (200, ok()), Err(e) => (400, err(&e)) },
                    None => (409, err("Хост не запущен")),
                },
                Mode::Client => {
                    if text.trim().is_empty() { return (400, err("Пустое сообщение")); }
                    if state.send_to_host(Json::obj(vec![("t", s("chat")), ("text", s(&text))])) { (200, ok()) }
                    else { (409, err("Нет соединения с хостом")) }
                }
                Mode::Off => (409, err("Сначала запустите хост или подключитесь")),
            }
        }
        "/api/rename" => {
            let name = gs(v, "name");
            if !crate::proto::valid_name(&name) { return (400, err("Некорректное имя")); }
            match state.mode() {
                Mode::Host => match state.host_core() {
                    Some(core) => match core.rename_host(&name) { Ok(()) => (200, ok()), Err(e) => (400, err(&e)) },
                    None => (409, err("Хост не запущен")),
                },
                Mode::Client => {
                    if state.send_to_host(Json::obj(vec![("t", s("rename")), ("name", s(&name))])) {
                        if let Some(mut cfg) = crate::client::load_client_config() {
                            cfg.my_name = name.clone();
                            let _ = crate::client::save_client_config(&cfg);
                        }
                        state.set_me_name(&name);
                        (200, ok())
                    } else { (409, err("Нет соединения с хостом")) }
                }
                Mode::Off => (409, err("Не подключено")),
            }
        }
        "/api/settings" => {
            match state.host_core() {
                Some(core) => {
                    let dir = data_dir_from(v);
                    let new_port = gi(v, "port");
                    let new_port = if new_port == 0 { core_current_port(state) } else { new_port as u16 };
                    let mut cfg = crate::store::load_host_config().unwrap_or(crate::store::HostConfig {
                        login: String::new(), name: state.me_name(), salt: vec![], pwk: vec![], iter: crate::proto::PBKDF2_ITER, port: new_port,
                    });
                    cfg.port = new_port;
                    let _ = crate::store::save_host_config(&cfg);
                    crate::host::stop_host(&core);
                    state.set_uplink(None);
                    std::thread::sleep(Duration::from_millis(250));
                    match crate::host::start_host(state.clone(), cfg, dir) {
                        Ok(_) => (200, ok()),
                        Err(e) => (500, err(&e)),
                    }
                }
                None => (409, err("Настройки папки данных доступны хосту")),
            }
        }
        "/api/file/start" => {
            let name = crate::proto::safe_filename(&gs(v, "name"));
            let size = gi(v, "size");
            if size < 0 { return (400, err("Некорректный размер файла")); }
            if (size as u64) > crate::proto::MAX_FILE_SIZE { return (413, err("Файл больше 500 МБ")); }
            let fid = crate::util::random_id(16);
            match state.mode() {
                Mode::Host => match state.host_core() {
                    Some(core) => match core.begin_upload(&fid, "host", &state.me_name(), &name, size as u64) {
                        Ok(()) => (200, Json::obj(vec![("ok", crate::json::b(true)), ("fid", s(&fid))])),
                        Err(e) => (400, err(&e)),
                    },
                    None => (409, err("Хост не запущен")),
                },
                Mode::Client => {
                    if state.send_to_host(Json::obj(vec![
                        ("t", s("file_start")), ("fid", s(&fid)), ("name", s(&name)), ("size", crate::json::i(size)),
                    ])) { (200, Json::obj(vec![("ok", crate::json::b(true)), ("fid", s(&fid))])) }
                    else { (409, err("Нет соединения с хостом")) }
                }
                Mode::Off => (409, err("Не подключено")),
            }
        }
        "/api/file/chunk" => {
            let fid = gs(v, "fid");
            let data_b64 = gs(v, "data");
            if !crate::store::valid_fid(&fid) { return (400, err("Некорректный id файла")); }
            let data = match crate::util::b64_decode(&data_b64) {
                Some(d) => d,
                None => return (400, err("Некорректные данные чанка")),
            };
            match state.mode() {
                Mode::Host => match state.host_core() {
                    Some(core) => match core.append_upload(&fid, &data) {
                        Ok(received) => {
                            state.publish_event(Json::obj(vec![
                                ("type", s("file_progress")), ("fid", s(&fid)),
                                ("received", crate::json::i(received as i64)), ("done", crate::json::b(false)), ("error", s("")),
                            ]));
                            (200, Json::obj(vec![("ok", crate::json::b(true)), ("received", crate::json::i(received as i64))]))
                        }
                        Err(e) => (400, err(&e)),
                    },
                    None => (409, err("Хост не запущен")),
                },
                Mode::Client => {
                    if state.send_to_host(Json::obj(vec![
                        ("t", s("file_chunk")), ("fid", s(&fid)), ("data", s(&data_b64)),
                    ])) { (200, ok()) } else { (409, err("Нет соединения с хостом")) }
                }
                Mode::Off => (409, err("Не подключено")),
            }
        }
        "/api/file/finish" => {
            let fid = gs(v, "fid");
            match state.mode() {
                Mode::Host => match state.host_core() {
                    Some(core) => match core.finalize_upload(&fid) {
                        Ok(_) => (200, ok()),
                        Err(e) => (400, err(&e)),
                    },
                    None => (409, err("Хост не запущен")),
                },
                Mode::Client => {
                    if state.send_to_host(Json::obj(vec![("t", s("file_finish")), ("fid", s(&fid))])) { (200, ok()) }
                    else { (409, err("Нет соединения с хостом")) }
                }
                Mode::Off => (409, err("Не подключено")),
            }
        }
        "/api/file/fetch" => {
            let fid = gs(v, "fid");
            let name = gs(v, "name");
            let size = gi(v, "size") as u64;
            let sha = gs(v, "sha256");
            match state.mode() {
                Mode::Client => match state.client_core() {
                    Some(core) => match core.fetch_file(&fid, &name, size, &sha) {
                        Ok(()) => (200, ok()),
                        Err(e) => (400, err(&e)),
                    },
                    None => (409, err("Нет клиентского соединения")),
                },
                Mode::Host => (200, ok()), // хост отдаёт скачивание напрямую через /api/file/<fid>
                Mode::Off => (409, err("Не подключено")),
            }
        }
        "/api/signal" => {
            let to = gs(v, "to");
            let kind = gs(v, "kind");
            let payload = v.get("payload").cloned().unwrap_or(Json::Null);
            match state.mode() {
                Mode::Host => match state.host_core() {
                    Some(core) => match core.local_signal(&to, &kind, payload) { Ok(()) => (200, ok()), Err(e) => (400, err(&e)) },
                    None => (409, err("Хост не запущен")),
                },
                Mode::Client => {
                    if state.send_to_host(Json::obj(vec![
                        ("t", s("signal")), ("to", s(&to)), ("kind", s(&kind)), ("payload", payload),
                    ])) { (200, ok()) } else { (409, err("Нет соединения с хостом")) }
                }
                Mode::Off => (409, err("Не подключено")),
            }
        }
        "/api/call_state" => {
            let audio = v.get("audio").and_then(|x| x.as_bool()).unwrap_or(false);
            let video = v.get("video").and_then(|x| x.as_bool()).unwrap_or(false);
            let screen = v.get("screen").and_then(|x| x.as_bool()).unwrap_or(false);
            let label = gs(v, "label");
            match state.mode() {
                Mode::Host => match state.host_core() {
                    Some(core) => { core.set_local_call(audio, video, screen, &label); (200, ok()) }
                    None => (409, err("Хост не запущен")),
                },
                Mode::Client => {
                    if state.send_to_host(Json::obj(vec![
                        ("t", s("call_state")), ("audio", crate::json::b(audio)),
                        ("video", crate::json::b(video)), ("screen", crate::json::b(screen)), ("label", s(&label)),
                    ])) { (200, ok()) } else { (409, err("Нет соединения с хостом")) }
                }
                Mode::Off => (409, err("Не подключено")),
            }
        }
        "/api/vlan/enable" => vlan_enable(v, state),
        "/api/vlan/disable" => {
            state.stop_overlay();
            if let Some(mut vc) = crate::overlay::load_vlan_config() {
                vc.enabled = false;
                let _ = crate::overlay::save_vlan_config(&vc);
            }
            (200, ok())
        }
        "/api/vlan/mapping/add" => {
            let ov = match state.overlay() {
                Some(o) => o,
                None => return (409, err("Сначала включите виртуальную сеть")),
            };
            match parse_mapping(v) {
                Ok(m) => match ov.add_mapping(m) {
                    Ok(()) => { let _ = crate::overlay::save_vlan_config(&ov.config()); (200, ok()) }
                    Err(e) => (400, err(&e)),
                },
                Err(e) => (400, err(&e)),
            }
        }
        "/api/vlan/mapping/remove" => {
            let ov = match state.overlay() {
                Some(o) => o,
                None => return (409, err("Виртуальная сеть не включена")),
            };
            if ov.remove_mapping(&gs(v, "id")) {
                let _ = crate::overlay::save_vlan_config(&ov.config());
                (200, ok())
            } else { (404, err("Проброс не найден")) }
        }
        _ => (404, err("Неизвестная команда")),
    }
}

fn core_current_port(state: &Arc<AppState>) -> u16 {
    state.snapshot().get("port").and_then(|x| x.as_i64()).unwrap_or(crate::proto::DEFAULT_HOST_PORT as i64) as u16
}

fn data_dir_from(v: &Json) -> std::path::PathBuf {
    let d = gs(v, "data_dir");
    if d.trim().is_empty() {
        crate::platform::default_data_dir()
    } else {
        std::path::PathBuf::from(d.trim())
    }
}


fn vlan_role_for(state: &AppState) -> &'static str {
    if state.mode() == Mode::Host { "host" } else { "peer" }
}

fn vlan_display_name(state: &AppState) -> String {
    let mn = state.me_name();
    if !mn.trim().is_empty() { return mn; }
    if let Some(c) = crate::store::load_host_config() { if !c.name.trim().is_empty() { return c.name; } }
    if let Some(c) = crate::client::load_client_config() { if !c.my_name.trim().is_empty() { return c.my_name; } }
    "KYPBAcord".to_string()
}

/// Если оверлей запущен не в той роли (устройство стало хостом) — перезапустить с ролью хоста.
fn ensure_overlay_role(state: &Arc<AppState>) {
    if state.mode() != Mode::Host { return; }
    if let Some(ov) = state.overlay() {
        if ov.role() != "host" {
            let mut vc = ov.config();
            vc.role = "host".to_string();
            let _ = crate::overlay::save_vlan_config(&vc);
            state.start_overlay(crate::overlay::OverlayConfig {
                relay_addr: vc.relay_addr.clone(), net: vc.net.clone(), token_key: vc.token_key.clone(),
                role: "host".to_string(), display_name: vlan_display_name(state), vip_req: None,
            }, vc.mappings.clone());
        }
    }
}

fn vlan_public(state: &AppState) -> Json {
    let saved = crate::overlay::load_vlan_config();
    let ov = state.overlay();
    let (relay_addr, net, role, has_token, enabled) = match &saved {
        Some(c) => (c.relay_addr.clone(), c.net.clone(), c.role.clone(), !c.token_key.is_empty(), c.enabled),
        None => (String::new(), String::new(), String::new(), false, false),
    };
    Json::obj(vec![
        ("enabled", crate::json::b(enabled || ov.is_some())),
        ("relay_addr", s(&relay_addr)),
        ("net", s(&net)),
        ("role", s(&role)),
        ("has_token", crate::json::b(has_token)),
        ("status", state.vlan_status().to_json()),
    ])
}

fn parse_mapping(v: &Json) -> Result<crate::overlay::MappingCfg, String> {
    let local_port = gi(v, "local_port");
    let peer_port = gi(v, "peer_port");
    let peer_vip = gs(v, "peer_vip").trim().to_string();
    let proto = gs(v, "proto").trim().to_lowercase();
    let proto = if proto.is_empty() { "tcp".to_string() } else { proto };
    if !(1..=65535).contains(&local_port) { return Err("Некорректный локальный порт".into()); }
    if !(1..=65535).contains(&peer_port) { return Err("Некорректный порт пира".into()); }
    if peer_vip != "host" && crate::vlan::vip_from_string(&peer_vip).is_none() {
        return Err("Пир должен быть виртуальным IP (10.77.0.x) или словом host".into());
    }
    if proto != "tcp" && proto != "udp" { return Err("Протокол должен быть tcp или udp".into()); }
    Ok(crate::overlay::MappingCfg { local_port: local_port as u16, peer_vip, peer_port: peer_port as u16, proto })
}

fn vlan_enable(v: &Json, state: &Arc<AppState>) -> (u16, Json) {
    let mut relay_addr = gs(v, "relay_addr").trim().to_string();
    let net = gs(v, "net").trim().to_string();
    let token = gs(v, "token");
    if relay_addr.is_empty() { return (400, err("Укажите адрес релея (хост:порт)")); }
    if !relay_addr.contains(':') { relay_addr = format!("{}:{}", relay_addr, crate::vlan::RELAY_PORT); }
    if !crate::vlan::valid_net_name(&net) { return (400, err("Имя сети: до 32 символов, только буквы, цифры, '-' и '_'")); }
    let saved = crate::overlay::load_vlan_config();
    let token_key: Vec<u8> = if !token.trim().is_empty() {
        crate::vlan::relay_token_key(token.trim()).to_vec()
    } else if let Some(c) = &saved {
        if c.relay_addr == relay_addr && c.net == net { c.token_key.clone() } else { Vec::new() }
    } else { Vec::new() };
    let role = vlan_role_for(state).to_string();
    let mut mappings: Vec<crate::overlay::MappingCfg> = Vec::new();
    if let Some(arr) = v.get("mappings").and_then(|x| x.as_arr()) {
        for m in arr {
            match parse_mapping(m) {
                Ok(cfg) => mappings.push(cfg),
                Err(e) => return (400, err(&e)),
            }
        }
    } else if let Some(c) = &saved {
        mappings = c.mappings.clone();
    }
    if role == "peer" && !mappings.iter().any(|m| m.local_port == crate::proto::DEFAULT_HOST_PORT && m.peer_vip == "host") {
        // чтобы подключение к хосту работало по обычному адресу 127.0.0.1:4777
        mappings.push(crate::overlay::MappingCfg {
            local_port: crate::proto::DEFAULT_HOST_PORT, peer_vip: "host".to_string(),
            peer_port: crate::proto::DEFAULT_HOST_PORT, proto: "tcp".to_string(),
        });
    }
    let vc = crate::overlay::VlanConfig {
        enabled: true, relay_addr: relay_addr.clone(), net: net.clone(),
        token_key: token_key.clone(), role: role.clone(), mappings: mappings.clone(),
    };
    if let Err(e) = crate::overlay::save_vlan_config(&vc) {
        return (500, err(&format!("Не удалось сохранить настройки виртуальной сети: {}", e)));
    }
    state.start_overlay(crate::overlay::OverlayConfig {
        relay_addr, net, token_key, role, display_name: vlan_display_name(state), vip_req: None,
    }, mappings);
    (200, ok())
}


fn uri_encode(v: &str) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Код-приглашение для участника: один копируемый текст вместо ручного ввода адреса,
/// логина и (при включённой виртуальной сети) её настроек.
/// Пароль сети добавляется только если хост ввёл его в диалог приглашения (?net_token=...).
fn invite_json(req: &Req, state: &AppState) -> Json {
    if state.mode() != Mode::Host {
        return err("Код приглашения доступен, когда приложение работает хостом");
    }
    let login = crate::store::load_host_config().map(|c| c.login).unwrap_or_default();
    let port = state.snapshot().get("port").and_then(|x| x.as_i64()).unwrap_or(crate::proto::DEFAULT_HOST_PORT as i64);
    let vl = state.vlan_status();
    let has_vlan = vl.connected && !vl.my_vip.is_empty();
    let addr = if has_vlan {
        format!("{}:{}", vl.my_vip, port)
    } else {
        format!("{}:{}", state.lan_addr(), port)
    };
    let mut params: Vec<(String, String)> = vec![
        ("addr".to_string(), addr.clone()),
        ("login".to_string(), login.clone()),
    ];
    if has_vlan {
        if let Some(vc) = crate::overlay::load_vlan_config() {
            if !vc.relay_addr.is_empty() {
                params.push(("relay".to_string(), vc.relay_addr.clone()));
            }
            if !vc.net.is_empty() {
                params.push(("net".to_string(), vc.net.clone()));
            }
        }
        if let Some(tok) = req.query.get("net_token") {
            if !tok.trim().is_empty() {
                params.push(("token".to_string(), tok.trim().to_string()));
            }
        }
    }
    let query: Vec<String> = params.iter().map(|(k, v)| format!("{}={}", k, uri_encode(v))).collect();
    let code = format!("kypbacord://join?{}", query.join("&"));
    Json::obj(vec![
        ("ok", crate::json::b(true)),
        ("code", s(&code)),
        ("addr", s(&addr)),
        ("login", s(&login)),
        ("has_vlan", crate::json::b(has_vlan)),
    ])
}
