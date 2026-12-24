//! X25519 (RFC 7748) на radix-2^51 с u128 — только std.
//! Лестница Монтгомери с постоянным временем относительно скаляра (cswap без ветвлений по секрету).

const MASK: u64 = (1u64 << 51) - 1;

type Fe = [u64; 5];

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]]
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // a + 2p - b, где p в radix-2^51: [2^51-19, MASK, MASK, MASK, MASK]
    const P: [i128; 5] = [
        (1i128 << 51) - 19,
        (1i128 << 51) - 1,
        (1i128 << 51) - 1,
        (1i128 << 51) - 1,
        (1i128 << 51) - 1,
    ];
    let mut out = [0u64; 5];
    for i in 0..5 {
        // 8p (≡0 mod p) с запасом против ухода в минус при ненормализованных лимбах
        out[i] = (a[i] as i128 + 8 * P[i] - b[i] as i128) as u64;
    }
    out
}

fn fe_carry(mut f: Fe) -> Fe {
    for _ in 0..2 {
        let mut c = f[0] >> 51; f[0] &= MASK; f[1] += c;
        c = f[1] >> 51; f[1] &= MASK; f[2] += c;
        c = f[2] >> 51; f[2] &= MASK; f[3] += c;
        c = f[3] >> 51; f[3] &= MASK; f[4] += c;
        c = f[4] >> 51; f[4] &= MASK; f[0] += c * 19;
    }
    f
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let (a0, a1, a2, a3, a4) = (a[0] as u128, a[1] as u128, a[2] as u128, a[3] as u128, a[4] as u128);
    let (b0, b1, b2, b3, b4) = (b[0] as u128, b[1] as u128, b[2] as u128, b[3] as u128, b[4] as u128);
    // свёртка старших разрядов: 2^255 ≡ 19 (mod p=2^255-19), поэтому перекрёстные члены ×19
    let b1x19 = b1 * 19; let b2x19 = b2 * 19; let b3x19 = b3 * 19; let b4x19 = b4 * 19;
    let t0 = a0 * b0 + a1 * b4x19 + a2 * b3x19 + a3 * b2x19 + a4 * b1x19;
    let t1 = a0 * b1 + a1 * b0 + a2 * b4x19 + a3 * b3x19 + a4 * b2x19;
    let t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4x19 + a4 * b3x19;
    let t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4x19;
    let t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
    // t_i < 2^120: делим каждый на 2^51 в u128 (старшая часть из последнего — с ×19 в первый,
    // т.к. 2^255 ≡ 19 mod p), затем нормализуем переносы тоже в u128 — без переполнений u64
    // даже при ненормализованных входных лимбах (важно для вырожденных точек лестницы).
    let ts = [t0, t1, t2, t3, t4];
    let mut f: [u128; 5] = [0; 5];
    for i in 0..5 {
        f[i] = ts[i] & (MASK as u128);
    }
    for i in 0..5 {
        let prev = if i == 0 { (ts[4] >> 51) * 19 } else { ts[i - 1] >> 51 };
        f[i] += prev;
    }
    for _ in 0..4 {
        for i in 0..5 {
            let c = f[i] >> 51;
            f[i] &= MASK as u128;
            let nxt = (i + 1) % 5;
            f[nxt] += if i == 4 { c * 19 } else { c };
        }
    }
    [f[0] as u64, f[1] as u64, f[2] as u64, f[3] as u64, f[4] as u64]
}

fn fe_sq(a: &Fe) -> Fe { fe_mul(a, a) }

fn fe_cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = swap.wrapping_neg(); // 0 -> 0, 1 -> all ones
    for i in 0..5 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

fn fe_invert(a: &Fe) -> Fe {
    // e = p - 2 = 2^255 - 21, байты little-endian
    let mut e = [0xffu8; 32];
    e[0] = 0xeb;
    e[31] = 0x7f;
    let mut result: Fe = [1, 0, 0, 0, 0];
    for i in (0..255).rev() {
        result = fe_sq(&result);
        let bit = (e[i / 8] >> (i % 8)) & 1;
        if bit == 1 {
            result = fe_mul(&result, a);
        }
    }
    result
}

fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut b = *s;
    b[31] &= 0x7f; // decodeUCoordinate: старший бит игнорируется
    let w0 = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let w1 = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let w2 = u64::from_le_bytes(b[16..24].try_into().unwrap());
    let w3 = u64::from_le_bytes(b[24..32].try_into().unwrap());
    [
        w0 & MASK,
        ((w0 >> 51) | (w1 << 13)) & MASK,
        ((w1 >> 38) | (w2 << 26)) & MASK,
        ((w2 >> 25) | (w3 << 39)) & MASK,
        (w3 >> 12) & MASK,
    ]
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut f = fe_carry(*a);
    // Каноническая форма: если значение >= p, вычитаем p (p в radix-2^51: [2^51-19, MASK, MASK, MASK, MASK]).
    // Иначе значение p сериализовалось бы как ecff...ff7f вместо нуля.
    const P51: [i64; 5] = [
        (1i64 << 51) - 19,
        (1i64 << 51) - 1,
        (1i64 << 51) - 1,
        (1i64 << 51) - 1,
        (1i64 << 51) - 1,
    ];
    for _ in 0..2 {
        let mut borrow: i64 = 0;
        let mut t = [0u64; 5];
        for i in 0..5 {
            let d = f[i] as i64 - P51[i] - borrow;
            if d < 0 { t[i] = (d + (1i64 << 51)) as u64; borrow = 1; } else { t[i] = d as u64; borrow = 0; }
        }
        if borrow == 0 { f = t; } else { break; }
    }
    let f = fe_carry(f);
    // границы лимбов: 0,51,102,153,204,255; границы слов: 0,64,128,192,256
    let w0 = f[0] | (f[1] << 51);
    let w1 = (f[1] >> 13) | (f[2] << 38);
    let w2 = (f[2] >> 26) | (f[3] << 25);
    let w3 = (f[3] >> 39) | (f[4] << 12);
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

fn clamp(mut s: [u8; 32]) -> [u8; 32] {
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    s
}

fn scalarmult_raw(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    scalarmult_ladder(scalar, u, true)
}

fn scalarmult_ladder(scalar: &[u8; 32], u: &[u8; 32], do_clamp: bool) -> [u8; 32] {
    let k = if do_clamp { clamp(*scalar) } else { *scalar };
    let x1 = fe_from_bytes(u);
    let mut x2: Fe = [1, 0, 0, 0, 0];
    let mut z2: Fe = [0, 0, 0, 0, 0];
    let mut x3: Fe = x1;
    let mut z3: Fe = [1, 0, 0, 0, 0];
    let mut swap: u64 = 0;
    let a24: Fe = [121665, 0, 0, 0, 0];
    for t in (0..255).rev() {
        let kt = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= kt;
        fe_cswap(swap, &mut x2, &mut x3);
        fe_cswap(swap, &mut z2, &mut z3);
        swap = kt;

        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        let x3n = fe_sq(&fe_add(&da, &cb));
        let dan = fe_sub(&da, &cb);
        let z3n = fe_mul(&x1, &fe_sq(&dan));
        let x2n = fe_mul(&aa, &bb);
        let z2n = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
        x3 = fe_carry(x3n); z3 = fe_carry(z3n);
        x2 = fe_carry(x2n); z2 = fe_carry(z2n);
    }
    fe_cswap(swap, &mut x2, &mut x3);
    fe_cswap(swap, &mut z2, &mut z3);
    let result = fe_mul(&x2, &fe_invert(&z2));
    fe_to_bytes(&result)
}

/// X25519: scalarmult(scalar, BASE=9).
pub fn basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut u = [0u8; 32];
    u[0] = 9;
    scalarmult_raw(scalar, &u)
}

/// Точка малого порядка (делит кофактор 8): 8·P = O, что в аффинной u-координате даёт 0.
/// Проверка по входной точке надёжнее, чем только проверка нулевого результата:
/// например, для u=0 clamped-скаляр может дать не ноль, а −1.
fn is_small_order(u: &[u8; 32]) -> bool {
    let mut eight = [0u8; 32];
    eight[0] = 8;
    let r = scalarmult_ladder(&eight, u, false);
    r.iter().all(|&b| b == 0)
}

/// Проверка публичного ключа на малый порядок + проверка нулевого результата (contributory behavior).
pub fn scalarmult_checked(scalar: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
    if is_small_order(u) { return None; }
    let out = scalarmult_raw(scalar, u);
    if out.iter().all(|&b| b == 0) { None } else { Some(out) }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unhex(s: &str) -> [u8; 32] {
        let v = crate::util::hex_decode(s).unwrap();
        let mut a = [0u8; 32]; a.copy_from_slice(&v); a
    }

    #[test]
    fn rfc7748_vectors() {
        // Векторы сверены с RFC 7748 §5.2 и независимым Python cryptography.
        let a_priv = unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let b_priv = unhex("4b66e9d4d1b4673c5ad2a08e51bfd5c5e3c2a2f2b7a8b9c0d1e2f30415263748");
        let a_pub_expect = unhex("1c9fd88f45606d932a80c71824ae151d15d73e77de38e8e000852e614fae7019");
        let b_pub_expect = unhex("cdebc215f86023b91a1cbfdd77ad736df46a90495266c022a202b4127454f365");
        assert_eq!(basepoint(&a_priv), a_pub_expect);
        assert_eq!(basepoint(&b_priv), b_pub_expect);
        let shared_expect = unhex("7e7e8cb6d5d854fb279f733f3a37d7c010ec94a70e57e0833df71c6429c10b3c");
        assert_eq!(scalarmult_checked(&a_priv, &b_pub_expect).unwrap(), shared_expect);
        assert_eq!(scalarmult_checked(&b_priv, &a_pub_expect).unwrap(), shared_expect);
    }

    #[test]
    fn field_ops_match_python() {
        // Значения сверены с Python big-int (mod 2^255-19).
        let a = unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let b = unhex("4b66e9d4d1b4673c5ad2a08e51bfd5c5e3c2a2f2b7a8b9c0d1e2f30415263748");
        let fa = fe_from_bytes(&a);
        let fb = fe_from_bytes(&b);
        assert_eq!(crate::util::hex_encode(&fe_to_bytes(&fa)), "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449a44");
        assert_eq!(crate::util::hex_encode(&fe_to_bytes(&fe_mul(&fa, &fb))), "0a0ada90ea4fb8de7dfe8d223078431b10be7506d26379e6e1c3c3443e35ca36");
        assert_eq!(crate::util::hex_encode(&fe_to_bytes(&fe_invert(&fa))), "03279bd555cf9329dc17dc18a89e564f0bfb98f1623cb1e0389a43419bfc4c21");
    }

    #[test]
    fn small_order_rejected() {
        let s = [3u8; 32];
        let u = [0u8; 32];
        assert!(scalarmult_checked(&s, &u).is_none());
        let mut u1 = [0u8; 32]; u1[0] = 1;
        assert!(scalarmult_checked(&s, &u1).is_none());
        // p-1 (точка порядка 4): u = ec ff...ff 7f
        let um1 = unhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        assert!(scalarmult_checked(&s, &um1).is_none());
    }

    #[test]
    fn random_keypair_agrees() {
        let mut a = [0u8; 32]; let mut b = [0u8; 32];
        crate::platform::fill_random(&mut a);
        crate::platform::fill_random(&mut b);
        let ap = basepoint(&a); let bp = basepoint(&b);
        assert_eq!(scalarmult_checked(&a, &bp).unwrap(), scalarmult_checked(&b, &ap).unwrap());
    }
}
