//! JNI-мост для Android: Java запускает встроенное ядро KYPBAcord одной функцией.
//!
//! Android-приложение — автономное: Rust-ядро работает прямо в процессе приложения,
//! поднимает локальный интерфейс на 127.0.0.1 (порт сообщается Java вместе с токеном),
//! а WebView открывает этот адрес. Никакого внешнего устройства и браузера не нужно.
//!
//! Реализован минимальный поднабор JNI напрямую (без внешних крейтов): нужны только
//! GetStringUTFChars / ReleaseStringUTFChars / NewStringUTF. Их позиции в таблице
//! JNINativeInterface сверены с официальным jni.h: 169 / 170 / 167 соответственно.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::sync::Mutex;

type JString = *const c_void;

type GetStringUtfCharsFn = unsafe extern "system" fn(*const JNIEnv, JString, *mut u8) -> *const c_char;
type ReleaseStringUtfCharsFn = unsafe extern "system" fn(*const JNIEnv, JString, *const c_char);
type NewStringUtfFn = unsafe extern "system" fn(*const JNIEnv, *const c_char) -> JString;

#[repr(C)]
struct JNIEnv {
    functions: *const JNIFunctions,
}

/// Таблица функций JNI: заполнены только нужные поля, остальные — заглушки-указатели.
#[repr(C)]
struct JNIFunctions {
    _pad_to_167: [usize; 167], // индексы 0..=166
    new_string_utf: Option<NewStringUtfFn>, // индекс 167
    _pad_168: [usize; 1], // индекс 168 (GetStringUTFLength)
    get_string_utf_chars: Option<GetStringUtfCharsFn>, // индекс 169
    release_string_utf_chars: Option<ReleaseStringUtfCharsFn>, // индекс 170
}

unsafe fn jstring_to_string(env: *const JNIEnv, s: JString) -> String {
    if env.is_null() || s.is_null() {
        return String::new();
    }
    let functions = &*(*env).functions;
    let get = match functions.get_string_utf_chars {
        Some(f) => f,
        None => return String::new(),
    };
    let ptr = get(env, s, std::ptr::null_mut());
    if ptr.is_null() {
        return String::new();
    }
    let out = CStr::from_ptr(ptr).to_string_lossy().into_owned();
    if let Some(release) = functions.release_string_utf_chars {
        release(env, s, ptr);
    }
    out
}

unsafe fn string_to_jstring(env: *const JNIEnv, value: &str) -> JString {
    if env.is_null() {
        return std::ptr::null();
    }
    let functions = &*(*env).functions;
    let make = match functions.new_string_utf {
        Some(f) => f,
        None => return std::ptr::null(),
    };
    let cstr = match CString::new(value) {
        Ok(c) => c,
        Err(_) => return std::ptr::null(),
    };
    make(env, cstr.as_ptr())
}

/// Токен запущенного ядра ("порт:токен"), None — ядро не запущено.
static CORE_TOKEN: Mutex<Option<String>> = Mutex::new(None);

/// Запускает ядро в фоновом потоке (один раз) и возвращает "<порт>:<токен интерфейса>".
fn start_core(config_dir: &str) -> String {
    let mut guard = CORE_TOKEN.lock().unwrap();
    if let Some(existing) = &*guard {
        return existing.clone();
    }
    std::env::set_var("KYPBACORD_CONFIG_DIR", config_dir);
    let _ = std::fs::create_dir_all(config_dir);

    let state = crate::state::AppState::new();
    let token = state.ui_token.clone();
    let (listener, port) = match crate::ui_server::bind_ui("127.0.0.1", crate::proto::DEFAULT_UI_PORT) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("[kypbacord-android] Не удалось занять порт интерфейса: {}", e);
            return String::new();
        }
    };
    let result = format!("{}:{}", port, token);
    *guard = Some(result.clone());
    drop(guard);

    std::thread::spawn(move || {
        if let Err(e) = crate::ui_server::serve_ui_listener(state, listener, port, "127.0.0.1", false) {
            eprintln!("[kypbacord-android] Интерфейс остановлен: {}", e);
        }
        if let Ok(mut g) = CORE_TOKEN.lock() {
            *g = None;
        }
    });
    result
}

fn entry_impl<F: FnOnce(&str) -> String>(env: *const JNIEnv, config_dir: JString, starter: F) -> JString {
    let dir = unsafe { jstring_to_string(env, config_dir) };
    let dir = if dir.trim().is_empty() {
        ".kypbacord".to_string()
    } else {
        dir
    };
    let token = starter(&dir);
    unsafe { string_to_jstring(env, &token) }
}

/// Java: org.kypbacord.app.MainActivity.nativeStart(String configDir) -> String "<порт>:<токен>".
#[no_mangle]
pub extern "system" fn Java_org_kypbacord_app_MainActivity_nativeStart(
    env: *const JNIEnv,
    _this: *const c_void,
    config_dir: JString,
) -> JString {
    entry_impl(env, config_dir, start_core)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    static NEW_VALUE: StdMutex<Option<CString>> = StdMutex::new(None);

    unsafe extern "system" fn mock_get_string_utf_chars(
        _env: *const JNIEnv,
        s: JString,
        _is_copy: *mut u8,
    ) -> *const c_char {
        // В тесте сам JString — указатель на нашу C-строку с путём.
        s as *const c_char
    }

    unsafe extern "system" fn mock_release(_env: *const JNIEnv, _s: JString, _p: *const c_char) {}

    unsafe extern "system" fn mock_new_string_utf(_env: *const JNIEnv, p: *const c_char) -> JString {
        let v = CStr::from_ptr(p).to_string_lossy().into_owned();
        let mut slot = NEW_VALUE.lock().unwrap();
        *slot = Some(CString::new(v).unwrap());
        slot.as_ref().unwrap().as_ptr() as JString
    }

    #[test]
    fn entry_passes_config_dir_and_returns_token() {
        let functions = JNIFunctions {
            _pad_to_167: [0; 167],
            new_string_utf: Some(mock_new_string_utf),
            _pad_168: [0; 1],
            get_string_utf_chars: Some(mock_get_string_utf_chars),
            release_string_utf_chars: Some(mock_release),
        };
        let env = JNIEnv { functions: &functions };
        let dir = CString::new("/data/user/0/org.kypbacord.app/files/kypbacord").unwrap();

        let out = entry_impl(&env, dir.as_ptr() as JString, |d| {
            assert_eq!(d, "/data/user/0/org.kypbacord.app/files/kypbacord");
            "4778:deadbeef".to_string()
        });
        assert!(!out.is_null());
        let got = unsafe { CStr::from_ptr(out as *const c_char) }.to_string_lossy().into_owned();
        assert_eq!(got, "4778:deadbeef");
    }

    #[test]
    fn entry_falls_back_for_empty_config_dir() {
        let functions = JNIFunctions {
            _pad_to_167: [0; 167],
            new_string_utf: Some(mock_new_string_utf),
            _pad_168: [0; 1],
            get_string_utf_chars: Some(mock_get_string_utf_chars),
            release_string_utf_chars: Some(mock_release),
        };
        let env = JNIEnv { functions: &functions };
        let dir = CString::new("").unwrap();
        let out = entry_impl(&env, dir.as_ptr() as JString, |d| {
            assert_eq!(d, ".kypbacord");
            "4779:cafe".to_string()
        });
        assert!(!out.is_null());
    }
}
