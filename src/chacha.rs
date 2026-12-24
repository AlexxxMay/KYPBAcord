//! ChaCha20-Poly1305 AEAD (RFC 8439). Только std.
//! AEAD: шифр ChaCha20 (счётчик с 1), ключ Poly1305 — из блока с счётчиком 0, тег — MAC над AAD и шифртекстом.

fn quarter_rounds(s: &mut [u32; 16]) {
    macro_rules! qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {{
            s[$a] = s[$a].wrapping_add(s[$b]); s[$d] ^= s[$a]; s[$d] = s[$d].rotate_left(16);
            s[$c] = s[$c].wrapping_add(s[$d]); s[$b] ^= s[$c]; s[$b] = s[$b].rotate_left(12);
            s[$a] = s[$a].wrapping_add(s[$b]); s[$d] ^= s[$a]; s[$d] = s[$d].rotate_left(8);
            s[$c] = s[$c].wrapping_add(s[$d]); s[$b] ^= s[$c]; s[$b] = s[$b].rotate_left(7);
        }};
    }
    for _ in 0..10 {
        qr!(0, 4, 8, 12);
        qr!(1, 5, 9, 13);
        qr!(2, 6, 10, 14);
        qr!(3, 7, 11, 15);
        qr!(0, 5, 10, 15);
        qr!(1, 6, 11, 12);
        qr!(2, 7, 8, 13);
        qr!(3, 4, 9, 14);
    }
}

fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut st = [0u32; 16];
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for i in 0..8 {
        st[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    st[12] = counter;
    for i in 0..3 {
        st[13 + i] = u32::from_le_bytes([nonce[i * 4], nonce[i * 4 + 1], nonce[i * 4 + 2], nonce[i * 4 + 3]]);
    }
    let orig = st;
    quarter_rounds(&mut st);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = st[i].wrapping_add(orig[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    let mut ctr = counter;
    for chunk in data.chunks_mut(64) {
        let ks = chacha_block(key, ctr, nonce);
        for i in 0..chunk.len() { chunk[i] ^= ks[i]; }
        ctr = ctr.wrapping_add(1);
    }
}

fn le_u32(b: &[u8]) -> u32 { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) }

/// Poly1305 one-time authenticator (radix-2^26, реализация в стиле poly1305-donna).
fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r0 = (le_u32(&key[0..4]) & 0x3ffffff) as u64;
    let r1 = ((le_u32(&key[3..7]) >> 2) & 0x3ffff03) as u64;
    let r2 = ((le_u32(&key[6..10]) >> 4) & 0x3ffc0ff) as u64;
    let r3 = ((le_u32(&key[9..13]) >> 6) & 0x3f03fff) as u64;
    let r4 = ((le_u32(&key[12..16]) >> 8) & 0x00fffff) as u64;
    let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u64, 0u64, 0u64, 0u64, 0u64);

    let mut chunks = msg.chunks_exact(16);
    for block in &mut chunks {
        h0 += (le_u32(&block[0..4]) & 0x3ffffff) as u64;
        h1 += (((le_u32(&block[3..7]) >> 2) & 0x3ffffff) as u64);
        h2 += (((le_u32(&block[6..10]) >> 4) & 0x3ffffff) as u64);
        h3 += (((le_u32(&block[9..13]) >> 6) & 0x3ffffff) as u64);
        h4 += ((le_u32(&block[12..16]) >> 8) | 0x1000000) as u64;
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
        let mut c = d0 >> 26;
        h0 = d0 & 0x3ffffff;
        d1 += c; c = d1 >> 26; h1 = d1 & 0x3ffffff;
        d2 += c; c = d2 >> 26; h2 = d2 & 0x3ffffff;
        d3 += c; c = d3 >> 26; h3 = d3 & 0x3ffffff;
        d4 += c; c = d4 >> 26; h4 = d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
        let _ = (d2, d3, d4);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut buf = [0u8; 16];
        buf[..rem.len()].copy_from_slice(rem);
        let hibit: u64 = 1u64 << (8 * rem.len());
        // последний неполный блок: добавляем 1 бит после данных (little endian)
        let mut v = [0u8; 17];
        v[..rem.len()].copy_from_slice(rem);
        v[rem.len()] = 1;
        let _ = hibit;
        h0 += (le_u32(&v[0..4]) & 0x3ffffff) as u64;
        h1 += ((le_u32(&v[3..7]) >> 2) & 0x3ffffff) as u64;
        h2 += ((le_u32(&v[6..10]) >> 4) & 0x3ffffff) as u64;
        h3 += (((le_u32(&v[9..13]) >> 6) & 0x3ffffff) as u64);
        h4 += ((le_u32(&v[12..16]) >> 8) & 0xffffff) as u64;
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
        let mut c = d0 >> 26;
        h0 = d0 & 0x3ffffff;
        d1 += c; c = d1 >> 26; h1 = d1 & 0x3ffffff;
        d2 += c; c = d2 >> 26; h2 = d2 & 0x3ffffff;
        d3 += c; c = d3 >> 26; h3 = d3 & 0x3ffffff;
        d4 += c; c = d4 >> 26; h4 = d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
        let _ = (d2, d3, d4);
    }
    // полная нормализация
    let mut c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

    // g = h + 5 - p; если g4 не отрицателен (h >= p), выбираем g
    let mut g0 = h0 + 5;
    c = g0 >> 26; g0 &= 0x3ffffff;
    let mut g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    let mut g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    let mut g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    let g4: i64 = (h4 + c) as i64 - (1i64 << 26);
    let mask: u64 = if g4 >= 0 { u64::MAX } else { 0 };
    let nmask = !mask;
    g0 = (g0 & mask) | (h0 & nmask);
    g1 = (g1 & mask) | (h1 & nmask);
    g2 = (g2 & mask) | (h2 & nmask);
    g3 = (g3 & mask) | (h3 & nmask);
    let g4u = g4 as u64;
    let h4s = (g4u & mask) | (h4 & nmask);

    // сериализуем h в 16 байт (32-битные слова из 26-битных лимбов, как в poly1305-donna)
    // и прибавляем s (key[16..32]) с переносом
    let f0 = (g0 | (g1 << 26)) as u32;
    let f1 = ((g1 >> 6) | (g2 << 20)) as u32;
    let f2 = ((g2 >> 12) | (g3 << 14)) as u32;
    let f3 = ((g3 >> 18) | (h4s << 8)) as u32;
    let s0 = le_u32(&key[16..20]) as u64;
    let s1v = le_u32(&key[20..24]) as u64;
    let s2v = le_u32(&key[24..28]) as u64;
    let s3v = le_u32(&key[28..32]) as u64;
    let mut out = [0u8; 16];
    let mut acc = f0 as u64 + s0;
    out[0..4].copy_from_slice(&(acc as u32).to_le_bytes());
    acc = f1 as u64 + s1v + (acc >> 32);
    out[4..8].copy_from_slice(&(acc as u32).to_le_bytes());
    acc = f2 as u64 + s2v + (acc >> 32);
    out[8..12].copy_from_slice(&(acc as u32).to_le_bytes());
    acc = f3 as u64 + s3v + (acc >> 32);
    out[12..16].copy_from_slice(&(acc as u32).to_le_bytes());
    out
}

fn pad16(data: &[u8], out: &mut Vec<u8>) {
    let rem = data.len() % 16;
    if rem != 0 {
        out.extend(std::iter::repeat(0u8).take(16 - rem));
    }
}

fn aead_mac(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let block0 = chacha_block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);
    let mut mac_data = Vec::with_capacity(aad.len() + ciphertext.len() + 32);
    mac_data.extend_from_slice(aad);
    pad16(aad, &mut mac_data);
    mac_data.extend_from_slice(ciphertext);
    pad16(ciphertext, &mut mac_data);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305_mac(&poly_key, &mac_data)
}

/// Шифрование: возвращает ciphertext || tag(16).
pub fn aead_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut ct = plaintext.to_vec();
    chacha20_xor(key, nonce, 1, &mut ct);
    let tag = aead_mac(key, nonce, aad, &ct);
    ct.extend_from_slice(&tag);
    ct
}

/// Расшифрование с проверкой тега. None при любой подделке/повреждении.
pub fn aead_decrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 { return None; }
    let (ct, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - 16);
    let expect = aead_mac(key, nonce, aad, ct);
    if !crate::sha256::ct_eq(&expect, tag) { return None; }
    let mut pt = ct.to_vec();
    chacha20_xor(key, nonce, 1, &mut pt);
    Some(pt)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unhex(s: &str) -> Vec<u8> { crate::util::hex_decode(s).unwrap() }

    #[test]
    fn rfc8439_aead_vector() {
        let keyv = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let mut key = [0u8; 32]; key.copy_from_slice(&keyv);
        let noncev = unhex("070000004041424344454647");
        let mut nonce = [0u8; 12]; nonce.copy_from_slice(&noncev);
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expect = unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691");
        let ct = aead_encrypt(&key, &nonce, &aad, pt);
        assert_eq!(ct, expect);
        assert_eq!(aead_decrypt(&key, &nonce, &aad, &ct).unwrap(), pt);
        // подделка тега ловится
        let mut bad = ct.clone(); let n = bad.len() - 1; bad[n] ^= 1;
        assert!(aead_decrypt(&key, &nonce, &aad, &bad).is_none());
    }

    #[test]
    fn poly1305_rfc8439() {
        // RFC 8439 §2.5.2
        let kv = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let mut key = [0u8; 32]; key.copy_from_slice(&kv);
        let tag = poly1305_mac(&key, b"Cryptographic Forum Research Group");
        assert_eq!(crate::util::hex_encode(&tag), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    #[test]
    fn roundtrip_various() {
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 255, 1000] {
            let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let ct = aead_encrypt(&key, &nonce, b"aad", &pt);
            assert_eq!(aead_decrypt(&key, &nonce, b"aad", &ct).unwrap(), pt);
            assert!(aead_decrypt(&key, &nonce, b"bad", &ct).is_none());
        }
    }
}
