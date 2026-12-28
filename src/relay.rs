//! Релей виртуальной локальной сети: «коммутатор» виртуальных IP поверх интернета.
//!
//! Отдельный режим бинаря: `kypbacord --relay --relay-token T [--relay-port 4780]`.
//! Поднимается на любой машине с публичным IP (VPS, домашний ПК с пробросом порта и т.п.).
//! Устройства подключаются к релею ИСХОДЯЩИМИ соединениями (работает за NAT),
//! релей только коммутирует зашифрованные кадры между виртуальными IP 10.77.0.x
//! и не видит содержимого: поверх оверлея работают те же AEAD-сессии KYPBAcord.

use crate::json::{Json, s};
use crate::vlan::*;
use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

pub struct RelayConfig {
    pub port: u16,
    pub token_key: Option<[u8; 32]>, // None = открытый релей (не рекомендуется)
}

type FrameTx = mpsc::Sender<(u8, Vec<u8>)>;

struct Member {
    name: String,
    role: String,
    tx: FrameTx,
    conn_id: String,
}

struct NetState {
    members: HashMap<u32, Member>,
    routes: HashMap<(u32, u32), u32>, // (src_vip, stream_id) -> dst_vip
}

struct RelayState {
    nets: Mutex<HashMap<String, NetState>>,
    token_key: Option<[u8; 32]>,
}

pub fn serve_relay(cfg: RelayConfig) -> Result<(), String> {
    let listener = TcpListener::bind(("0.0.0.0", cfg.port))
        .map_err(|e| format!("Релей не смог занять порт {}: {}", cfg.port, e))?;
    let state = Arc::new(RelayState { nets: Mutex::new(HashMap::new()), token_key: cfg.token_key });
    if cfg.token_key.is_none() {
        eprintln!("[kypbacord-relay] ВНИМАНИЕ: релей ОТКРЫТ (без токена) — не рекомендуется для интернета");
    }
    eprintln!("[kypbacord-relay] Виртуальная сеть: слушаю TCP {}", cfg.port);
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let st = state.clone();
                std::thread::spawn(move || {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        handle_relay_conn(s, st);
                    }));
                });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    Ok(())
}

fn peers_json(net: &NetState) -> Json {
    let mut list: Vec<Json> = net.members.iter().map(|(vip, m)| Json::obj(vec![
        ("vip", s(&vip_to_string(*vip))), ("name", s(&m.name)), ("role", s(&m.role)),
    ])).collect();
    list.sort_by_key(|j| j.get("vip").and_then(|v| v.as_str()).unwrap_or("").to_string());
    Json::Arr(list)
}

fn broadcast_peers(state: &RelayState, net_name: &str) {
    let nets = state.nets.lock().unwrap();
    if let Some(net) = nets.get(net_name) {
        let payload = crate::json::to_string(&Json::obj(vec![("peers", peers_json(net))])).into_bytes();
        for m in net.members.values() {
            let _ = m.tx.send((KIND_PEERS, payload.clone()));
        }
    }
}

fn send_frame(tx: &FrameTx, kind: u8, payload: Vec<u8>) {
    let _ = tx.send((kind, payload));
}

fn error_frame(code: &str, message: &str) -> Vec<u8> {
    crate::json::to_string(&Json::obj(vec![("code", s(code)), ("message", s(message))])).into_bytes()
}

fn handle_relay_conn(mut stream: TcpStream, state: Arc<RelayState>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    // вызов: сервер шлёт nonce, клиент отвечает REGISTER с доказательством
    let nonce = crate::util::random_bytes(16);
    let mut w = match stream.try_clone() { Ok(s) => s, Err(_) => return };
    if write_bin_frame(&mut w, KIND_CHALLENGE, &nonce).is_err() { return; }
    let reg = match read_bin_frame(&mut stream) {
        BinFrameRead::Frame(KIND_REGISTER, payload) => payload,
        _ => return,
    };
    let reg_txt = match std::str::from_utf8(&reg) { Ok(t) => t.to_string(), Err(_) => return };
    let reg = match crate::json::parse(&reg_txt) { Some(v) => v, None => return };
    let net_name = reg.get("net").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let name = reg.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let mut role = reg.get("role").and_then(|x| x.as_str()).unwrap_or("peer").to_string();
    let vip_req = reg.get("vip_req").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if !valid_net_name(&net_name) || name.is_empty() || name.chars().count() > 40 {
        let _ = write_bin_frame(&mut w, KIND_ERROR, &error_frame("bad_register", "Некорректная регистрация"));
        return;
    }
    if let Some(tk) = &state.token_key {
        let proof_b64 = reg.get("proof").and_then(|x| x.as_str()).unwrap_or("");
        let expect = relay_proof(tk, &nonce, &net_name);
        let ok = crate::util::b64_decode(proof_b64).map(|p| crate::sha256::ct_eq(&expect, &p)).unwrap_or(false);
        if !ok {
            let _ = write_bin_frame(&mut w, KIND_ERROR, &error_frame("auth_failed", "Неверный токен виртуальной сети"));
            std::thread::sleep(Duration::from_millis(300));
            return;
        }
    }

    // писательский поток соединения
    let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
    let conn_id = crate::util::random_id(8);
    std::thread::spawn(move || {
        let mut ws = w;
        while let Ok((kind, payload)) = rx.recv() {
            if write_bin_frame(&mut ws, kind, &payload).is_err() { break; }
        }
        let _ = ws.shutdown(std::net::Shutdown::Both);
    });

    // выделяем виртуальный IP
    let my_vip: u32;
    {
        let mut nets = state.nets.lock().unwrap();
        let net = nets.entry(net_name.clone()).or_insert_with(|| NetState { members: HashMap::new(), routes: HashMap::new() });
        let host_taken = net.members.values().any(|m| m.role == "host");
        if role == "host" && host_taken { role = "peer".to_string(); }
        let mut chosen: Option<u32> = None;
        if let Some(want) = vip_from_string(&vip_req) {
            if !net.members.contains_key(&want) { chosen = Some(want); }
        }
        if chosen.is_none() && role == "host" && !net.members.contains_key(&vip_from_last(1)) {
            chosen = Some(vip_from_last(1));
        }
        if chosen.is_none() {
            for n in 2..=254u32 {
                let v = vip_from_last(n);
                if !net.members.contains_key(&v) { chosen = Some(v); break; }
            }
        }
        let vip = match chosen {
            Some(v) => v,
            None => {
                drop(nets);
                send_frame(&tx, KIND_ERROR, error_frame("net_full", "В виртуальной сети не осталось адресов"));
                std::thread::sleep(Duration::from_millis(150));
                return;
            }
        };
        my_vip = vip;
        net.members.insert(vip, Member { name: name.clone(), role: role.clone(), tx: tx.clone(), conn_id: conn_id.clone() });
        let peers = peers_json(net);
        let ack = Json::obj(vec![("vip", s(&vip_to_string(vip))), ("peers", peers)]);
        send_frame(&tx, KIND_REGISTERED, crate::json::to_string(&ack).into_bytes());
    }
    eprintln!("[kypbacord-relay] {} зарегистрировался в сети «{}» как {} ({})", name, net_name, vip_to_string(my_vip), role);
    broadcast_peers(&state, &net_name);

    let alive = Arc::new(AtomicBool::new(true));
    {
        let tx2 = tx.clone();
        let alive2 = alive.clone();
        std::thread::spawn(move || {
            while alive2.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(20));
                if tx2.send((KIND_PING, Vec::new())).is_err() { break; }
            }
        });
    }

    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut last_rx = crate::util::unix_millis();
    let mut reader = stream;
    'outer: loop {
        match read_bin_frame(&mut reader) {
            BinFrameRead::Timeout => {
                if crate::util::unix_millis() - last_rx > 90_000 { break; }
                continue;
            }
            BinFrameRead::Eof => break,
            BinFrameRead::Frame(kind, payload) => {
                last_rx = crate::util::unix_millis();
                match kind {
                    KIND_PING => send_frame(&tx, KIND_PONG, Vec::new()),
                    KIND_PONG => {}
                    KIND_OPEN => {
                        if payload.len() < 10 { continue; }
                        let stream_id = rd_u32(&payload, 0);
                        let dst_vip = rd_u32(&payload, 4);
                        let dst_port = rd_u16(&payload, 8);
                        let mut fwd: Option<(FrameTx, Vec<u8>)> = None;
                        {
                            let mut nets = state.nets.lock().unwrap();
                            if let Some(net) = nets.get_mut(&net_name) {
                                if let Some(dst) = net.members.get(&dst_vip) {
                                    net.routes.insert((my_vip, stream_id), dst_vip);
                                    net.routes.insert((dst_vip, stream_id), my_vip); // обратный путь
                                    let mut out = Vec::with_capacity(10);
                                    wr_u32(&mut out, my_vip);
                                    wr_u32(&mut out, stream_id);
                                    wr_u16(&mut out, dst_port);
                                    fwd = Some((dst.tx.clone(), out));
                                }
                            }
                        }
                        match fwd {
                            Some((dtx, out)) => send_frame(&dtx, KIND_OPEN, out),
                            None => {
                                let mut p = Vec::with_capacity(8);
                                wr_u32(&mut p, dst_vip);
                                wr_u32(&mut p, stream_id);
                                send_frame(&tx, KIND_CLOSE, p);
                            }
                        }
                    }
                    KIND_DATA => {
                        if payload.len() < 4 { continue; }
                        let stream_id = rd_u32(&payload, 0);
                        let dtx = {
                            let nets = state.nets.lock().unwrap();
                            nets.get(&net_name)
                                .and_then(|net| net.routes.get(&(my_vip, stream_id)))
                                .and_then(|dst| nets.get(&net_name).and_then(|n| n.members.get(dst)))
                                .map(|m| m.tx.clone())
                        };
                        match dtx {
                            Some(dtx) => {
                                // dst должен знать src: дополняем заголовок src_vip + stream
                                let mut out = Vec::with_capacity(4 + payload.len());
                                wr_u32(&mut out, my_vip);
                                out.extend_from_slice(&payload);
                                send_frame(&dtx, KIND_DATA, out);
                            }
                            None => continue,
                        }
                    }
                    KIND_CLOSE => {
                        if payload.len() < 4 { continue; }
                        let stream_id = rd_u32(&payload, 0);
                        let mut fwd: Option<FrameTx> = None;
                        {
                            let mut nets = state.nets.lock().unwrap();
                            if let Some(net) = nets.get_mut(&net_name) {
                                if let Some(dst_vip) = net.routes.remove(&(my_vip, stream_id)) {
                                    net.routes.remove(&(dst_vip, stream_id));
                                    if let Some(dst) = net.members.get(&dst_vip) {
                                        fwd = Some(dst.tx.clone());
                                    }
                                }
                            }
                        }
                        if let Some(dtx) = fwd {
                            let mut out = Vec::with_capacity(8);
                            wr_u32(&mut out, my_vip);
                            wr_u32(&mut out, stream_id);
                            send_frame(&dtx, KIND_CLOSE, out);
                        }
                    }
                    KIND_UDP => {
                        // клиент→релей: [dst_vip][A u16][B u16][данные]; релей→получатель: [src_vip][A][B][данные]
                        if payload.len() < 8 { continue; }
                        let dst_vip = rd_u32(&payload, 0);
                        let fa = rd_u16(&payload, 4);
                        let fb = rd_u16(&payload, 6);
                        let dst = {
                            let nets = state.nets.lock().unwrap();
                            nets.get(&net_name).and_then(|n| n.members.get(&dst_vip)).map(|m| m.tx.clone())
                        };
                        if let Some(dtx) = dst {
                            let mut out = Vec::with_capacity(8 + (payload.len() - 8));
                            wr_u32(&mut out, my_vip);
                            wr_u16(&mut out, fa);
                            wr_u16(&mut out, fb);
                            out.extend_from_slice(&payload[8..]);
                            send_frame(&dtx, KIND_UDP, out);
                        }
                    }
                    _ => {}
                }
            }
        }
        let _ = &mut last_rx;
        if !alive.load(Ordering::SeqCst) { break 'outer; }
    }
    alive.store(false, Ordering::SeqCst);

    // выход участника
    let removed = {
        let mut nets = state.nets.lock().unwrap();
        match nets.get_mut(&net_name) {
            Some(net) => {
                let was = matches!(net.members.get(&my_vip), Some(m) if m.conn_id == conn_id);
                if was {
                    net.members.remove(&my_vip);
                    net.routes.retain(|(src, _), dst| *src != my_vip && *dst != my_vip);
                }
                was
            }
            None => false,
        }
    };
    if removed {
        eprintln!("[kypbacord-relay] {} ({}) вышел из сети «{}»", name, vip_to_string(my_vip), net_name);
        broadcast_peers(&state, &net_name);
    }
}
