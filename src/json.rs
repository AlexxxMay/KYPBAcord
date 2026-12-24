//! Минимальный JSON (std-only): парсер и сериализатор, достаточный для протокола и локального API.
//! Ограничение глубины и размера защищают от вредоносных входных данных.

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
    pub fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(m) = self {
            m.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
        } else { None }
    }
    pub fn set(&mut self, key: &str, val: Json) {
        if let Json::Obj(m) = self {
            if let Some(slot) = m.iter_mut().find(|(k, _)| k == key) {
                slot.1 = val;
            } else {
                m.push((key.to_string(), val));
            }
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self { Some(s) } else { None }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Int(i) => Some(*i),
            Json::Float(f) => Some(*f as i64),
            Json::Str(s) => s.parse().ok(),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        if let Json::Bool(b) = self { Some(*b) } else { None }
    }
    pub fn as_arr(&self) -> Option<&Vec<Json>> {
        if let Json::Arr(a) = self { Some(a) } else { None }
    }
    pub fn is_null(&self) -> bool { matches!(self, Json::Null) }
}

pub fn s(v: &str) -> Json { Json::Str(v.to_string()) }
pub fn i(v: i64) -> Json { Json::Int(v) }
pub fn b(v: bool) -> Json { Json::Bool(v) }

pub fn to_string(v: &Json) -> String {
    let mut out = String::new();
    write_val(v, &mut out);
    out
}

fn write_val(v: &Json, out: &mut String) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(n) => out.push_str(&n.to_string()),
        Json::Float(f) => {
            if f.is_finite() { out.push_str(&format!("{}", f)); } else { out.push_str("null"); }
        }
        Json::Str(s) => write_str(s, out),
        Json::Arr(a) => {
            out.push('[');
            for (idx, item) in a.iter().enumerate() {
                if idx > 0 { out.push(','); }
                write_val(item, out);
            }
            out.push(']');
        }
        Json::Obj(m) => {
            out.push('{');
            for (idx, (k, val)) in m.iter().enumerate() {
                if idx > 0 { out.push(','); }
                write_str(k, out);
                out.push(':');
                write_val(val, out);
            }
            out.push('}');
        }
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }

    fn value(&mut self) -> Option<Json> {
        if self.depth > 100 { return None; }
        self.ws();
        match self.peek()? {
            b'{' => {
                self.depth += 1;
                self.pos += 1;
                let mut m = Vec::new();
                self.ws();
                if self.peek() == Some(b'}') { self.pos += 1; self.depth -= 1; return Some(Json::Obj(m)); }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    if self.peek() != Some(b':') { return None; }
                    self.pos += 1;
                    let val = self.value()?;
                    m.push((key, val));
                    self.ws();
                    match self.peek()? {
                        b',' => { self.pos += 1; }
                        b'}' => { self.pos += 1; break; }
                        _ => return None,
                    }
                }
                self.depth -= 1;
                Some(Json::Obj(m))
            }
            b'[' => {
                self.depth += 1;
                self.pos += 1;
                let mut a = Vec::new();
                self.ws();
                if self.peek() == Some(b']') { self.pos += 1; self.depth -= 1; return Some(Json::Arr(a)); }
                loop {
                    let val = self.value()?;
                    a.push(val);
                    self.ws();
                    match self.peek()? {
                        b',' => { self.pos += 1; }
                        b']' => { self.pos += 1; break; }
                        _ => return None,
                    }
                }
                self.depth -= 1;
                Some(Json::Arr(a))
            }
            b'"' => Some(Json::Str(self.string()?)),
            b't' => { self.lit("true")?; Some(Json::Bool(true)) }
            b'f' => { self.lit("false")?; Some(Json::Bool(false)) }
            b'n' => { self.lit("null")?; Some(Json::Null) }
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn lit(&mut self, word: &str) -> Option<()> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Some(())
        } else { None }
    }

    fn string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') { return None; }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.peek()?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // surrogate pair
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    if self.peek() != Some(b'u') { return None; }
                                    self.pos += 1;
                                    let lo = self.hex4()?;
                                    let cpoint = 0x10000 + ((cp - 0xD800) << 10) + (lo.wrapping_sub(0xDC00));
                                    out.push(char::from_u32(cpoint).unwrap_or('\u{FFFD}'));
                                } else { return None; }
                            } else {
                                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return None,
                    }
                }
                _ => {
                    // UTF-8: собираем последовательность байтов и декодируем целиком ниже нельзя посимвольно —
                    // берём байты вперёд по длине ведущего байта.
                    let start = self.pos - 1;
                    let len = if c < 0x80 { 1 } else if c >= 0xF0 { 4 } else if c >= 0xE0 { 3 } else if c >= 0xC0 { 2 } else { return None; };
                    if len == 1 {
                        out.push(c as char);
                    } else {
                        let end = start + len;
                        if end > self.bytes.len() { return None; }
                        match std::str::from_utf8(&self.bytes[start..end]) {
                            Ok(st) => { out.push_str(st); self.pos = end; }
                            Err(_) => return None,
                        }
                    }
                }
            }
        }
        Some(out)
    }

    fn hex4(&mut self) -> Option<u32> {
        if self.pos + 4 > self.bytes.len() { return None; }
        let txt = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).ok()?;
        let v = u32::from_str_radix(txt, 16).ok()?;
        self.pos += 4;
        Some(v)
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        if self.peek() == Some(b'-') { self.pos += 1; }
        while matches!(self.peek(), Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')) {
            self.pos += 1;
        }
        let txt = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        if let Ok(n) = txt.parse::<i64>() {
            Some(Json::Int(n))
        } else if let Ok(f) = txt.parse::<f64>() {
            Some(Json::Float(f))
        } else { None }
    }
}

pub fn parse(text: &str) -> Option<Json> {
    if text.len() > 4 * 1024 * 1024 { return None; } // защита от гигантских сообщений (файлы идут чанками)
    let mut p = Parser { bytes: text.as_bytes(), pos: 0, depth: 0 };
    let v = p.value()?;
    p.ws();
    if p.pos != p.bytes.len() { return None; }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let v = parse(r#"{"a":1,"b":[true,null,"привет \"мир\" 😀"],"c":{"d":-2.5}}"#).unwrap();
        assert_eq!(v.get("a").and_then(|x| x.as_i64()), Some(1));
        let txt = to_string(&v);
        let v2 = parse(&txt).unwrap();
        assert_eq!(v, v2);
        assert_eq!(v2.get("b").and_then(|x| x.as_arr()).map(|a| a.len()), Some(3));
    }
    #[test]
    fn rejects_garbage() {
        assert!(parse("{oops").is_none());
        assert!(parse("{} extra").is_none());
        let deep = "[".repeat(500) + &"]".repeat(500);
        assert!(parse(&deep).is_none());
    }
    #[test]
    fn escapes_surrogate() {
        let v = parse(r#""\ud83d\ude00""#).unwrap();
        assert_eq!(v.as_str(), Some("😀"));
    }
}
