//! Общая часть виртуальной локальной сети: виртуальные IP и бинарный протокол релея/оверлея.
//!
//! Виртуальная подсеть — 10.77.0.0/24. Хост сети обычно получает 10.77.0.1, участники — .2, .3, …
//! Кадры протокола релея: [len u32 BE][kind u8][payload], len ≤ 65536 (чанки данных ≤ 32 КБ).

use std::io::{Read, Write};
use std::net::TcpStream;

pub const KIND_OPEN: u8 = 0x01; // dialer→relay: [stream u32][dst_vip u32][dst_port u16]; relay→dst: [src_vip u32][stream u32][dst_port u16]
pub const KIND_DATA: u8 = 0x02; // [stream u32][bytes]
pub const KIND_CLOSE: u8 = 0x03; // [stream u32]
pub const KIND_REGISTER: u8 = 0x04; // JSON {net,name,role,vip_req,proof}
pub const KIND_UDP: u8 = 0x05; // dialer→relay: [dst_vip u32][dst_port u16][src_port u16][payload]; relay→dst: [src_vip u32][dst_port u16][src_port u16][payload]
pub const KIND_CHALLENGE: u8 = 0x10; // relay→client: nonce 16 байт
pub const KIND_REGISTERED: u8 = 0x11; // relay→client: JSON {vip, peers:[{vip,name,role}]}
pub const KIND_PEERS: u8 = 0x12; // relay→все: JSON {peers:[...]}
pub const KIND_ERROR: u8 = 0x13; // JSON {code,message}
pub const KIND_PING: u8 = 0x14;
pub const KIND_PONG: u8 = 0x15;

pub const MAX_VLAN_FRAME: usize = 70_000;
pub const RELAY_PORT: u16 = 4780;
pub const VIRTUAL_NET_PREFIX: u32 = (10 << 24) | (77 << 16);

pub fn vip_from_last(n: u32) -> u32 {
    VIRTUAL_NET_PREFIX | (n & 0xff)
}

pub fn vip_to_string(vip: u32) -> String {
    format!("{}.{}.{}.{}", (vip >> 24) & 0xff, (vip >> 16) & 0xff, (vip >> 8) & 0xff, vip & 0xff)
}

pub fn vip_from_string(s: &str) -> Option<u32> {
    let mut parts = s.trim().split('.');
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u32 = parts.next()?.parse().ok()?;
    let c: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || a > 255 || b > 255 || c > 255 || d > 255 { return None; }
    if (a << 24 | b << 16 | c << 8) != VIRTUAL_NET_PREFIX { return None; }
    if d == 0 || d == 255 { return None; }
    Some((a << 24) | (b << 16) | (c << 8) | d)
}

pub fn write_bin_frame(w: &mut TcpStream, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    if payload.len() + 1 > MAX_VLAN_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "vlan frame too large"));
    }
    let len = (payload.len() + 1) as u32;
    let mut hdr = [0u8; 5];
    hdr[0..4].copy_from_slice(&len.to_be_bytes());
    hdr[4] = kind;
    w.write_all(&hdr)?;
    w.write_all(payload)?;
    w.flush()
}

pub enum BinFrameRead {
    Frame(u8, Vec<u8>),
    Timeout,
    Eof,
}

pub fn read_bin_frame(r: &mut TcpStream) -> BinFrameRead {
    let mut hdr = [0u8; 5];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => return BinFrameRead::Timeout,
        Err(_) => return BinFrameRead::Eof,
    }
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if len == 0 || len > MAX_VLAN_FRAME { return BinFrameRead::Eof; }
    let mut buf = vec![0u8; len - 1];
    if r.read_exact(&mut buf).is_err() { return BinFrameRead::Eof; }
    BinFrameRead::Frame(hdr[4], buf)
}

pub fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
pub fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
pub fn wr_u32(out: &mut Vec<u8>, v: u32) { out.extend_from_slice(&v.to_be_bytes()); }
pub fn wr_u16(out: &mut Vec<u8>, v: u16) { out.extend_from_slice(&v.to_be_bytes()); }

/// Ключ доказательства для релея: SHA256("kypbacord-relay-v1:" + token).
/// На устройстве хранится только этот ключ (не сырой токен сети).
pub fn relay_token_key(token: &str) -> [u8; 32] {
    let mut data = Vec::from(&b"kypbacord-relay-v1:"[..]);
    data.extend_from_slice(token.as_bytes());
    crate::sha256::sha256(&data)
}

pub fn relay_proof(token_key: &[u8], nonce: &[u8], net: &str) -> [u8; 32] {
    crate::sha256::hmac_sha256(token_key, &[b"kypbacord-relay-auth-v1", nonce, net.as_bytes()])
}

pub fn valid_net_name(net: &str) -> bool {
    let n = net.trim();
    !n.is_empty() && n.chars().count() <= 32 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vip_roundtrip() {
        assert_eq!(vip_to_string(vip_from_last(1)), "10.77.0.1");
        assert_eq!(vip_from_string("10.77.0.2"), Some(vip_from_last(2)));
        assert_eq!(vip_from_string("10.77.0.0"), None);
        assert_eq!(vip_from_string("192.168.1.5"), None);
        assert_eq!(vip_from_string("10.77.0.255"), None);
        assert_eq!(vip_from_string("garbage"), None);
    }
    #[test]
    fn token_key_stable_and_proof() {
        let k1 = relay_token_key("secret");
        let k2 = relay_token_key("secret");
        let k3 = relay_token_key("other");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        let p1 = relay_proof(&k1, &[1u8; 16], "mynet");
        let p2 = relay_proof(&k1, &[1u8; 16], "mynet");
        assert_eq!(p1, p2);
    }
}
