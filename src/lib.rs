//! KYPBAcord — приватные аудио/видеозвонки, демонстрация экрана и чат без сторонних серверов.
//!
//! Библиотека содержит всё ядро приложения. Из неё собираются:
//!  * десктопный бинарь `kypbacord` (src/main.rs) — Windows/macOS/Linux;
//!  * Android-библиотека `libkypbacord.so` (crate-type cdylib) — ядро встраивается в APK
//!    и запускается из Java через JNI (src/android.rs), поэтому Android-версия —
//!    полноценное автономное приложение, а не оболочка над чужим интерфейсом.

pub mod android;
pub mod chacha;
pub mod client;
pub mod discovery;
pub mod host;
pub mod json;
pub mod overlay;
pub mod platform;
pub mod proto;
pub mod relay;
pub mod sha256;
pub mod state;
pub mod store;
pub mod turn_local;
pub mod ui_server;
pub mod util;
pub mod vlan;
pub mod x25519;

pub const VERSION: &str = "0.0.5";
