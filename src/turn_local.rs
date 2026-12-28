//! Локальный TURN-шлюз на 127.0.0.1 — путь медиа WebRTC через интернет.
//!
//! Браузеры не могут сами ходить на виртуальные адреса 10.77.0.x (нет ОС-интерфейса TUN),
//! но умеют пользоваться TURN-сервером. Поэтому на каждом устройстве ядро поднимает крошечный
//! TURN-сервер только на loopback, а его «внешнюю» сторону оверлей виртуальной сети
//! переносит через релей на устройство собеседника, где такой же шлюз отдаёт пакеты браузеру.
//! Медиа при этом остаётся сквозным DTLS-SRTP между браузерами: релей и шлюзы видят лишь шифр.
//!
//! Реализовано минимальное подмножество TURN/STUN, нужное браузерам: Binding, Allocate,
//! Refresh, CreatePermission, ChannelBind, Send/Data indications и ChannelData.
//! Авторизация не требуется: сервер слушает только 127.0.0.1.

use crate::overlay::Overlay;
use crate::vlan::{vip_from_string, vip_to_string};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const TURN_PORT: u16 = 3478;
const STUN_MAGIC: u32 = 0x2112_A442;

pub fn turn_port() -> u16 {
    std::env::var("KYPBACORD_TURN_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|p| *p > 0)
        .unwrap_or(TURN_PORT)
}

fn vip_to_ip(vip: u32) -> Ipv4Addr {
    Ipv4Addr::new(
        ((vip >> 24) & 0xff) as u8,
        ((vip >> 16) & 0xff) as u8,
        ((vip >> 8) & 0xff) as u8,
        (vip & 0xff) as u8,
    )
}

fn ip_to_vip(ip: Ipv4Addr) -> Option<u32> {
    vip_from_string(&ip.to_string())
}

#[derive(Default)]
struct Alloc {
    perms: Vec<Ipv4Addr>,
    channels: HashMap<u16, (Ipv4Addr, u16)>, // канал -> (виртуальный IP пира, его TURN-порт)
}

pub struct LocalTurn {
    stop: Arc<AtomicBool>,
    sock: Arc<UdpSocket>,
    overlay: Arc<Overlay>,
    port: u16,
    allocs: Mutex<HashMap<SocketAddr, Alloc>>,
}

impl LocalTurn {
    /// Поднимает шлюз на 127.0.0.1:<порт> и регистрирует приём пакетов оверлея.
    /// None — порт занят (например, на этой машине уже работает другой экземпляр приложения).
    pub fn start(overlay: Arc<Overlay>) -> Option<Arc<LocalTurn>> {
        let port = turn_port();
        let sock = match UdpSocket::bind(("127.0.0.1", port)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[kypbacord-turn] Локальный TURN-порт {} недоступен ({}): звонки через интернет могут не работать", port, e);
                return None;
            }
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
        let turn = Arc::new(LocalTurn {
            stop: Arc::new(AtomicBool::new(false)),
            sock: Arc::new(sock),
            overlay: overlay.clone(),
            port,
            allocs: Mutex::new(HashMap::new()),
        });
        let t2 = turn.clone();
        overlay.set_udp_handler(port, Some(Arc::new(move |src_vip: u32, src_alias: u16, data: &[u8]| {
            t2.on_overlay_data(src_vip, src_alias, data);
        })));
        let t3 = turn.clone();
        std::thread::spawn(move || t3.serve_loop());
        eprintln!("[kypbacord-turn] Локальный TURN-шлюз для звонков: 127.0.0.1:{}", port);
        Some(turn)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.overlay.set_udp_handler(self.port, None);
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    fn own_ip(&self) -> Ipv4Addr {
        self.overlay
            .my_vip()
            .map(vip_to_ip)
            .unwrap_or(Ipv4Addr::new(127, 0, 0, 1))
    }

    fn serve_loop(&self) {
        let mut buf = [0u8; 65536];
        while !self.stop.load(Ordering::SeqCst) {
            match self.sock.recv_from(&mut buf) {
                Ok((n, src)) => self.handle_local(&buf[..n], src),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => continue,
                Err(_) => continue,
            }
        }
    }

    fn handle_local(&self, data: &[u8], src: SocketAddr) {
        // ChannelData: верхний бит 0..=1 = 01
        if data.len() >= 4 && (data[0] & 0xC0) == 0x40 {
            let channel = rd_u16(data, 0);
            let len = rd_u16(data, 2) as usize;
            if data.len() < 4 + len {
                return;
            }
            let payload = &data[4..4 + len];
            let peer = self.allocs.lock().unwrap().get(&src).and_then(|a| a.channels.get(&channel).copied());
            if let Some((ip, peer_port)) = peer {
                if let Some(vip) = ip_to_vip(ip) {
                    self.overlay.send_udp(vip, peer_port, src.port(), payload);
                }
            }
            return;
        }
        // STUN-сообщение
        if data.len() < 20 {
            return;
        }
        let mtype = rd_u16(data, 0);
        let mlen = rd_u16(data, 2) as usize;
        let magic = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if magic != STUN_MAGIC {
            return;
        }
        let avail = mlen.min(data.len().saturating_sub(20));
        let attrs = parse_attrs(&data[20..20 + avail]);
        let txn = &data[8..20];
        match mtype {
            0x0001 => {
                // Binding Request → успех с mapped-адресом
                let resp = build_stun(0x0101, txn, &[(0x0020, xor_addr(src))]);
                let _ = self.sock.send_to(&resp, src);
            }
            0x0003 => {
                // Allocate Request → аллокация на loopback; relayed = наш виртуальный IP
                self.allocs.lock().unwrap().insert(src, Alloc::default());
                let relayed = xor_addr((self.own_ip(), self.port).into());
                let mapped = xor_addr(src);
                let resp = build_stun(0x0103, txn, &[
                    (0x0016, relayed),
                    (0x0020, mapped),
                    (0x0013, 600u32.to_be_bytes().to_vec()),
                ]);
                let _ = self.sock.send_to(&resp, src);
            }
            0x0004 => {
                // Refresh
                let lifetime = find_attr(&attrs, 0x000D).and_then(|v| if v.len() >= 4 { Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])) } else { None }).unwrap_or(600);
                if lifetime == 0 {
                    self.allocs.lock().unwrap().remove(&src);
                }
                let resp = build_stun(0x0104, txn, &[(0x000D, lifetime.to_be_bytes().to_vec())]);
                let _ = self.sock.send_to(&resp, src);
            }
            0x0008 => {
                // CreatePermission
                {
                    let mut map = self.allocs.lock().unwrap();
                    let alloc = map.entry(src).or_default();
                    for v in find_attrs(&attrs, 0x001C) {
                        if let Some((ip, _p)) = decode_xor_addr(v) {
                            if !alloc.perms.contains(&ip) {
                                alloc.perms.push(ip);
                            }
                        }
                    }
                }
                let resp = build_stun(0x0108, txn, &[]);
                let _ = self.sock.send_to(&resp, src);
            }
            0x0009 => {
                // ChannelBind
                let channel = find_attr(&attrs, 0x000C).and_then(|v| if v.len() >= 2 { Some(rd_u16(v, 0)) } else { None });
                let peer = find_attr(&attrs, 0x001C).and_then(decode_xor_addr);
                if let (Some(ch), Some((ip, peer_port))) = (channel, peer) {
                    let mut map = self.allocs.lock().unwrap();
                    let alloc = map.entry(src).or_default();
                    alloc.channels.insert(ch, (ip, peer_port));
                    if !alloc.perms.contains(&ip) {
                        alloc.perms.push(ip);
                    }
                }
                let resp = build_stun(0x0109, txn, &[]);
                let _ = self.sock.send_to(&resp, src);
            }
            0x0016 => {
                // Send Indication → через оверлей на устройство пира
                let peer = find_attr(&attrs, 0x001C).and_then(decode_xor_addr);
                let payload = find_attr(&attrs, 0x0019);
                if let (Some((ip, peer_port)), Some(payload)) = (peer, payload) {
                    if let Some(vip) = ip_to_vip(ip) {
                        self.overlay.send_udp(vip, peer_port, src.port(), &payload.to_vec());
                    }
                }
            }
            _ => {}
        }
    }

    /// Пакет от собеседника пришёл через релей: отдать браузеру этого устройства.
    fn on_overlay_data(&self, src_vip: u32, _src_alias: u16, data: &[u8]) {
        let src_ip = vip_to_ip(src_vip);
        // Цель: сначала аллокация с каналом на отправителя, иначе — с разрешением на него.
        let mut target: Option<(SocketAddr, Option<u16>)> = None;
        {
            let map = self.allocs.lock().unwrap();
            for (client, alloc) in map.iter() {
                if let Some((ch, _)) = alloc.channels.iter().find(|(_, (ip, _))| *ip == src_ip) {
                    target = Some((*client, Some(*ch)));
                    break;
                }
            }
            if target.is_none() {
                for (client, alloc) in map.iter() {
                    if alloc.perms.contains(&src_ip) {
                        target = Some((*client, None));
                        break;
                    }
                }
            }
        }
        if let Some((client, channel)) = target {
            match channel {
                Some(ch) => {
                    let mut pkt = Vec::with_capacity(4 + data.len());
                    pkt.extend_from_slice(&ch.to_be_bytes());
                    pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    pkt.extend_from_slice(data);
                    let _ = self.sock.send_to(&pkt, client);
                }
                None => {
                    let txn = crate::util::random_bytes(12);
                    let peer = xor_addr((src_ip, self.port).into());
                    let resp = build_stun(0x0017, &txn, &[
                        (0x001C, peer),
                        (0x0019, data.to_vec()),
                    ]);
                    let _ = self.sock.send_to(&resp, client);
                }
            }
        }
    }
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn xor_addr(addr: SocketAddr) -> Vec<u8> {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            let port = addr.port() ^ ((STUN_MAGIC >> 16) as u16);
            let oct = ip.octets();
            let magic = STUN_MAGIC.to_be_bytes();
            let mut v = Vec::with_capacity(8);
            v.push(0);
            v.push(1);
            v.extend_from_slice(&port.to_be_bytes());
            for i in 0..4 {
                v.push(oct[i] ^ magic[i]);
            }
            v
        }
        _ => Vec::new(),
    }
}

fn decode_xor_addr(v: &[u8]) -> Option<(Ipv4Addr, u16)> {
    if v.len() < 8 || v[1] != 1 {
        return None;
    }
    let port = rd_u16(v, 2) ^ ((STUN_MAGIC >> 16) as u16);
    let magic = STUN_MAGIC.to_be_bytes();
    let ip = Ipv4Addr::new(v[4] ^ magic[0], v[5] ^ magic[1], v[6] ^ magic[2], v[7] ^ magic[3]);
    Some((ip, port))
}

fn parse_attrs(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 4 <= body.len() {
        let t = rd_u16(body, i);
        let l = rd_u16(body, i + 2) as usize;
        let start = i + 4;
        if start + l > body.len() {
            break;
        }
        out.push((t, body[start..start + l].to_vec()));
        i = start + ((l + 3) & !3);
    }
    out
}

fn find_attr<'a>(attrs: &'a [(u16, Vec<u8>)], t: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(x, _)| *x == t).map(|(_, v)| v.as_slice())
}

fn find_attrs<'a>(attrs: &'a [(u16, Vec<u8>)], t: u16) -> Vec<&'a [u8]> {
    attrs.iter().filter(|(x, _)| *x == t).map(|(_, v)| v.as_slice()).collect()
}

fn build_stun(msg_type: u16, txn: &[u8], attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (t, v) in attrs {
        body.extend_from_slice(&t.to_be_bytes());
        body.extend_from_slice(&(v.len() as u16).to_be_bytes());
        body.extend_from_slice(v);
        while body.len() % 4 != 0 {
            body.push(0);
        }
    }
    let total = body.len() + 8; // + FINGERPRINT
    let mut msg = Vec::with_capacity(20 + total);
    msg.extend_from_slice(&msg_type.to_be_bytes());
    msg.extend_from_slice(&(total as u16).to_be_bytes());
    msg.extend_from_slice(&STUN_MAGIC.to_be_bytes());
    let mut txn12 = [0u8; 12];
    txn12[..txn.len().min(12)].copy_from_slice(&txn[..txn.len().min(12)]);
    msg.extend_from_slice(&txn12);
    msg.extend_from_slice(&body);
    let crc = crc32(&msg) ^ 0x5354_554E;
    msg.extend_from_slice(&0x8028u16.to_be_bytes());
    msg.extend_from_slice(&4u16.to_be_bytes());
    msg.extend_from_slice(&crc.to_be_bytes());
    msg
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn xor_addr_roundtrip() {
        let addr: SocketAddr = "10.77.0.3:3478".parse().unwrap();
        let v = xor_addr(addr);
        assert_eq!(v.len(), 8);
        assert_eq!(decode_xor_addr(&v), Some((Ipv4Addr::new(10, 77, 0, 3), 3478)));
    }

    #[test]
    fn build_and_parse_binding_response() {
        let txn = [7u8; 12];
        let client: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let msg = build_stun(0x0101, &txn, &[(0x0020, xor_addr(client))]);
        assert_eq!(rd_u16(&msg, 0), 0x0101);
        let len = rd_u16(&msg, 2) as usize;
        assert_eq!(msg.len(), 20 + len);
        let attrs = parse_attrs(&msg[20..]);
        let mapped = find_attr(&attrs, 0x0020).unwrap();
        assert_eq!(decode_xor_addr(mapped), Some((Ipv4Addr::new(127, 0, 0, 1), 54321)));
        // fingerprint присутствует последним
        assert_eq!(attrs.last().map(|(t, _)| *t), Some(0x8028));
    }

    #[test]
    fn vip_ip_roundtrip() {
        assert_eq!(vip_to_string(ip_to_vip(Ipv4Addr::new(10, 77, 0, 2)).unwrap()), "10.77.0.2");
        assert!(ip_to_vip(Ipv4Addr::new(192, 168, 1, 5)).is_none());
    }
}
