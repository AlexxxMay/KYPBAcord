//! Платформенные мелочи без внешних крейтов:
//! - криптографический ГСЧ ОС (Linux/Android: getrandom(2); Windows: BCryptGenRandom; macOS/iOS: arc4random_buf),
//! - открытие браузера по умолчанию,
//! - пути пользовательских конфигов (APPDATA / Library / XDG),
//! - атомарная запись файлов (tmp + rename).

use std::path::{Path, PathBuf};

// ---------- ГСЧ ОС (FFI к системным библиотекам, без крейтов) ----------
#[cfg(target_os = "linux")]
extern "C" {
    fn getrandom(buf: *mut u8, buflen: usize, flags: u32) -> isize;
}
// На Android (bionic) getrandom может отсутствовать на старых API — там ГСЧ читает /dev/urandom (fallback ниже).
#[cfg(any(target_os = "macos", target_os = "ios"))]
extern "C" {
    fn arc4random_buf(buf: *mut u8, nbytes: usize);
}
#[cfg(target_os = "windows")]
#[link(name = "bcrypt")]
extern "C" {
    fn BCryptGenRandom(alg: *mut std::ffi::c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
}

pub fn fill_random(buf: &mut [u8]) {
    #[cfg(target_os = "linux")]
    {
        let mut filled = 0usize;
        while filled < buf.len() {
            let r = unsafe { getrandom(buf[filled..].as_mut_ptr(), buf.len() - filled, 0) };
            if r > 0 {
                filled += r as usize;
            } else {
                break; // syscall недоступен — уйдём в fallback ниже для остатка
            }
        }
        if filled == buf.len() { return; }
        fill_random_fallback(&mut buf[filled..]);
        return;
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        unsafe { arc4random_buf(buf.as_mut_ptr(), buf.len()) };
        return;
    }
    #[cfg(target_os = "windows")]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let status = unsafe {
            BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
        };
        if status == 0 { return; }
        fill_random_fallback(buf);
        return;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", target_os = "windows")))]
    {
        fill_random_fallback(buf);
    }
}

/// Fallback только для экзотических платформ: /dev/urandom, затем микс времени/pid/адреса.
/// На поддерживаемых ОС (Linux/macOS/Windows/Android) не используется при рабочем системном ГСЧ.
fn fill_random_fallback(buf: &mut [u8]) {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() { return; }
    }
    let mut seed = (crate::util::unix_millis() as u64)
        ^ ((std::process::id() as u64) << 32)
        ^ (buf.as_ptr() as u64)
        ^ 0x9E37_79B9_7F4A_7C15;
    for b in buf.iter_mut() {
        // xorshift64*
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        *b = (seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
    }
}

// ---------- Пути конфигов ----------
/// Каталог настроек приложения: Windows %APPDATA%\KYPBAcord, macOS ~/Library/Application Support/KYPBAcord,
/// Linux $XDG_CONFIG_HOME/KYPBAcord или ~/.config/KYPBAcord. Если HOME/APPDATA недоступны — ./.kypbacord.
pub fn config_dir() -> PathBuf {
    // Переопределение для тестов/нескольких экземпляров на одной машине и для портативных установок.
    if let Ok(v) = std::env::var("KYPBACORD_CONFIG_DIR") {
        if !v.is_empty() { return PathBuf::from(v); }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(v) = std::env::var("APPDATA") {
            if !v.is_empty() { return PathBuf::from(v).join("KYPBAcord"); }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(v) = std::env::var("HOME") {
            if !v.is_empty() {
                return PathBuf::from(v).join("Library").join("Application Support").join("KYPBAcord");
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(v) = std::env::var("XDG_CONFIG_HOME") {
            if !v.is_empty() { return PathBuf::from(v).join("KYPBAcord"); }
        }
        if let Ok(v) = std::env::var("HOME") {
            if !v.is_empty() { return PathBuf::from(v).join(".config").join("KYPBAcord"); }
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    {
        // Прочие платформы: смотрим XDG/HOME если есть
        if let Ok(v) = std::env::var("HOME") {
            if !v.is_empty() { return PathBuf::from(v).join(".kypbacord"); }
        }
    }
    PathBuf::from(".kypbacord")
}

/// Каталог данных хоста по умолчанию (<config>/data). Переопределяется в настройках хоста.
pub fn default_data_dir() -> PathBuf {
    config_dir().join("data")
}

// ---------- Открытие браузера ----------
pub fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        // ShellExecuteW через shell32: "open" url
        #[link(name = "shell32")]
        extern "C" { fn ShellExecuteW(hwnd: *mut std::ffi::c_void, op: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize; }
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        unsafe {
            ShellExecuteW(std::ptr::null_mut(), wide("open").as_ptr(), wide(url).as_ptr(), std::ptr::null(), std::ptr::null(), 1);
        }
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
        return;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
        return;
    }
    #[allow(unreachable_code)]
    {
        eprintln!("Откройте в браузере: {}", url);
    }
}

// ---------- Файлы ----------
/// Атомарная запись: пишем во временный файл в том же каталоге и переименовываем.
pub fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
}

pub fn ensure_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

// ---------- Сеть: локальный адрес и сокеты ----------

/// Основной локальный IP этого устройства (IPv4): LAN-адрес исходящего интерфейса
/// без отправки каких-либо пакетов (UDP-connect только выбирает маршрут).
pub fn lan_ip() -> String {
    let fallback = || "127.0.0.1".to_string();
    let sock = match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return fallback(),
    };
    if sock.connect("8.8.8.8:80").is_err() {
        return fallback();
    }
    match sock.local_addr() {
        Ok(a) => {
            let ip = a.ip();
            if ip.is_unspecified() || ip.is_loopback() {
                fallback()
            } else {
                ip.to_string()
            }
        }
        Err(_) => fallback(),
    }
}

