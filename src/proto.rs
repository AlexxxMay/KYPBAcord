//! Протокол сопряжения: длина-префиксные кадры, рукопожатие, AEAD-сессии.
//!
//! Рукопожатие (клиент — неавторизован до обмена auth):
//! 1. C→H  hello    {epk, nonce, login, fp, name}
//! 2. H→C  challenge{epk, nonce, salt, iter}   (salt случайный, если логин не совпал — без утечки, почему отказано)
//! 3. C→H  auth     {pw?: proof, tok?: proof}  пароль НЕ передаётся: proof = HMAC(PBKDF2(password,salt), nonces)
//! 4. далее все кадры шифруются ChaCha20-Poly1305, ключи из HKDF(X25519 || auth_key, nonces).
//! Первое подключение с новым отпечатком устройства требует подтверждения хоста (pending → paired + device token),
//! последующие — автоматически по токену (пароль на клиенте не хранится).

use crate::chacha::{aead_decrypt, aead_encrypt};
use crate::json::Json;
use std::io::{Read, Write};
use std::net::TcpStream;

pub const PROTOCOL_VERSION: i64 = 1;
pub const DEFAULT_HOST_PORT: u16 = 4777;
pub const DEFAULT_UI_PORT: u16 = 4778;
pub const MAX_PARTICIPANTS: usize = 4; // включая хоста (спецификация)
pub const MAX_FILE_SIZE: u64 = 500 * 1024 * 1024;
pub const FILE_CHUNK_SIZE: usize = 256 * 1024;
pub const MAX_FRAME: usize = 2_000_000;
pub const AAD: &[u8] = b"kypbacord-v1";
pub const PBKDF2_ITER: u32 = 120_000;

pub fn write_frame(w: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    if payload.len() > MAX_FRAME { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large")); }
    let mut hdr = [0u8; 4];
    hdr.copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&hdr)?;
    w.write_all(payload)?;
    w.flush()
}

pub fn read_frame(r: &mut TcpStream) -> Option<Vec<u8>> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).ok()?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME { return None; }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).ok()?;
    Some(buf)
}

pub enum FrameRead {
    Frame(Vec<u8>),
    Timeout,
    Eof,
}

/// Чтение кадра с учётом таймаута сокета: Timeout — просто нет данных за интервал.
pub fn read_frame_maybe(r: &mut TcpStream) -> FrameRead {
    let mut hdr = [0u8; 4];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => return FrameRead::Timeout,
        Err(_) => return FrameRead::Eof,
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME { return FrameRead::Eof; }
    let mut buf = vec![0u8; len];
    match r.read_exact(&mut buf) {
        Ok(()) => FrameRead::Frame(buf),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => FrameRead::Eof, // оборванный кадр = разрыв
        Err(_) => FrameRead::Eof,
    }
}

pub fn write_json(w: &mut TcpStream, v: &Json) -> std::io::Result<()> {
    write_frame(w, crate::json::to_string(v).as_bytes())
}

pub fn read_json(r: &mut TcpStream) -> Option<Json> {
    let raw = read_frame(r)?;
    let txt = std::str::from_utf8(&raw).ok()?;
    crate::json::parse(txt)
}

/// AEAD-сессия в одну сторону: nonce = счётчик (никогда не повторяется при данном ключе).
pub struct EncSession {
    key: [u8; 32],
    ctr: u64,
}
pub struct DecSession {
    key: [u8; 32],
    ctr: u64,
}

fn nonce_of(ctr: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&ctr.to_be_bytes());
    n
}

impl EncSession {
    pub fn new(key: [u8; 32]) -> Self { Self { key, ctr: 0 } }
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let out = aead_encrypt(&self.key, &nonce_of(self.ctr), AAD, plaintext);
        self.ctr = self.ctr.wrapping_add(1);
        out
    }
}

impl DecSession {
    pub fn new(key: [u8; 32]) -> Self { Self { key, ctr: 0 } }
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let pt = aead_decrypt(&self.key, &nonce_of(self.ctr), AAD, ciphertext)?;
        self.ctr = self.ctr.wrapping_add(1);
        Some(pt)
    }
}

/// Материал сессии из эфемерного ECDH и подтверждённого ключа аутентификации (пароль или токен).
pub fn derive_session_keys(shared: &[u8; 32], auth_key: &[u8], c_nonces: &[u8], h_nonce: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut ikm = Vec::with_capacity(32 + auth_key.len());
    ikm.extend_from_slice(shared);
    ikm.extend_from_slice(auth_key);
    let mut salt = Vec::with_capacity(c_nonces.len() + h_nonce.len());
    salt.extend_from_slice(c_nonces);
    salt.extend_from_slice(h_nonce);
    let m = crate::sha256::hkdf_sha256(&ikm, &salt, b"kypbacord-v1 session", 64);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&m[0..32]);
    b.copy_from_slice(&m[32..64]);
    (a, b) // (client→host, host→client)
}

pub fn password_key(password: &[u8], salt: &[u8], iter: u32) -> Vec<u8> {
    crate::sha256::pbkdf2_sha256(password, salt, iter, 32)
}

pub fn pw_proof(pwk: &[u8], c_nonce: &[u8], h_nonce: &[u8], login: &str) -> [u8; 32] {
    crate::sha256::hmac_sha256(pwk, &[b"kypbacord-pw-v1", c_nonce, h_nonce, login.as_bytes()])
}

pub fn tok_proof(tok_key: &[u8], c_nonce: &[u8], h_nonce: &[u8], fp: &str) -> [u8; 32] {
    crate::sha256::hmac_sha256(tok_key, &[b"kypbacord-tok-v1", c_nonce, h_nonce, fp.as_bytes()])
}

pub fn fingerprint(pubkey: &[u8; 32]) -> String {
    crate::util::hex_encode(&crate::sha256::sha256(pubkey))[..32].to_string()
}

/// Безопасное имя файла: без путей, управляющих символов и="../../".
pub fn safe_filename(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => out.push('_'),
            c if (c as u32) < 0x20 => out.push('_'),
            c => out.push(c),
        }
    }
    let out = out.trim().trim_matches('.').to_string();
    if out.is_empty() { "файл".to_string() } else { out.chars().take(180).collect() }
}

pub fn valid_name(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty() && n.chars().count() <= 40 && !n.chars().any(|c| (c as u32) < 0x20)
}

pub fn valid_login(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty() && n.chars().count() <= 40 && !n.chars().any(|c| (c as u32) < 0x20) && !n.chars().any(|c| c == ' ' || c == ':')
}
