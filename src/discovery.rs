//! Автопоиск хостов KYPBAcord в локальной сети: хост периодически шлёт UDP-маяк,
//! участники собирают список «хосты рядом» — адрес и логин подставляются в форму подключения.
//! Пароль по-прежнему вводит участник, а подключение подтверждает хост: маяк не даёт доступа.

use crate::json::{Json, s};
use crate::state::AppState;
use std::io::Read;
use std::net::UdpSocket;
use std::sync::Arc;

/// Порты поиска: слушатель занимает первый свободный из диапазона
/// (на одной машине может работать несколько копий приложения),
/// вещание идёт на все порты диапазона.
pub const DISCOVERY_PORT: u16 = 47660;
pub const DISCOVERY_PORTS: u16 = 10;

pub fn packet(name: &str, login: &str, port: u16) -> String {
    crate::json::to_string(&Json::obj(vec![
        ("app", s("kypbacord")),
        ("v", crate::json::i(1)),
        ("name", s(name)),
        ("login", s(login)),
        ("port", crate::json::i(port as i64)),
    ]))
}

pub fn parse_packet(txt: &str) -> Option<(String, String, u16)> {
    let v = crate::json::parse(txt)?;
    if v.get("app").and_then(|x| x.as_str()) != Some("kypbacord") {
        return None;
    }
    let name = v.get("name").and_then(|x| x.as_str())?;
    let login = v.get("login").and_then(|x| x.as_str()).unwrap_or("");
    let port = v.get("port").and_then(|x| x.as_i64())?;
    if name.is_empty() || name.chars().count() > 40 || login.chars().count() > 40 || !(1..=65535).contains(&port) {
        return None;
    }
    Some((name.to_string(), login.to_string(), port as u16))
}

/// Слушатель маяков: работает весь жизненный цикл процесса.
pub fn spawn_listener(state: Arc<AppState>) {
    std::thread::spawn(move || {
        // На одной машине может работать несколько копий: занимаем первый
        // свободный порт диапазона (вещатель шлёт на все порты диапазона).
        let mut sock: Option<UdpSocket> = None;
        for i in 0..DISCOVERY_PORTS {
            match UdpSocket::bind(("0.0.0.0", DISCOVERY_PORT + i)) {
                Ok(s) => { sock = Some(s); break; }
                Err(_) => continue,
            }
        }
        let sock = match sock {
            Some(s) => s,
            None => {
                eprintln!("[kypbacord-discovery] Нет свободных портов поиска {}..{}", DISCOVERY_PORT, DISCOVERY_PORT + DISCOVERY_PORTS - 1);
                return;
            }
        };
        let mut buf = [0u8; 2048];
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    let txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if let Some((name, login, port)) = parse_packet(&txt) {
                        let addr = format!("{}:{}", src.ip(), port);
                        state.note_discovered(&name, &login, &addr);
                    }
                }
                Err(_) => continue,
            }
        }
    });
}

/// Поток хоста: маяк каждые 2 секунды в broadcast и на loopback (для локального теста).
pub fn spawn_broadcaster(host: Arc<crate::host::HostCore>) {
    std::thread::spawn(move || {
        let sock = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(_) => return,
        };
        let _ = sock.set_broadcast(true);
        while !host.is_stopped() {
            let (name, login, port) = host.advertised();
            let pkt = packet(&name, &login, port);
            for i in 0..DISCOVERY_PORTS {
                let port = DISCOVERY_PORT + i;
                let _ = sock.send_to(pkt.as_bytes(), ("255.255.255.255", port));
                let _ = sock.send_to(pkt.as_bytes(), ("127.0.0.1", port));
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrip() {
        let p = packet("Домашний Хост", "owner", 4777);
        assert_eq!(parse_packet(&p), Some(("Домашний Хост".to_string(), "owner".to_string(), 4777)));
    }

    #[test]
    fn rejects_foreign_packets() {
        assert!(parse_packet("hello").is_none());
        assert!(parse_packet(r#"{"app":"other","name":"x","port":1}"#).is_none());
        assert!(parse_packet(r#"{"app":"kypbacord","name":"","port":1}"#).is_none());
        assert!(parse_packet(r#"{"app":"kypbacord","name":"x","port":99999}"#).is_none());
    }
}
