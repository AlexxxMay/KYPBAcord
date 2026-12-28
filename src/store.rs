//! Хранилище хоста: конфиг хоста, список сопряжённых устройств, журнал чата, файлы.
//! Данные чата и файлы хранятся ТОЛЬКО в папке данных хоста (настраивается в параметрах хоста).

use crate::json::{Json, s};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn valid_fid(fid: &str) -> bool {
    fid.len() == 32 && fid.chars().all(|c| c.is_ascii_hexdigit())
}

#[derive(Clone)]
pub struct HostConfig {
    pub login: String,
    pub name: String,
    pub salt: Vec<u8>,
    pub pwk: Vec<u8>, // PBKDF2(password, salt) — сам пароль нигде не хранится
    pub iter: u32,
    pub port: u16,
}

pub fn host_config_path() -> PathBuf { crate::platform::config_dir().join("host.json") }
pub fn paired_path() -> PathBuf { crate::platform::config_dir().join("paired.json") }

pub fn load_host_config() -> Option<HostConfig> {
    let txt = std::fs::read_to_string(host_config_path()).ok()?;
    let v = crate::json::parse(&txt)?;
    let salt = crate::util::b64_decode(v.get("salt")?.as_str()?)?;
    let pwk = crate::util::b64_decode(v.get("pwk")?.as_str()?)?;
    Some(HostConfig {
        login: v.get("login")?.as_str()?.to_string(),
        name: v.get("name")?.as_str()?.to_string(),
        salt,
        pwk,
        iter: v.get("iter")?.as_i64()? as u32,
        port: v.get("port")?.as_i64().unwrap_or(crate::proto::DEFAULT_HOST_PORT as i64) as u16,
    })
}

pub fn save_host_config(cfg: &HostConfig) -> std::io::Result<()> {
    let v = Json::obj(vec![
        ("v", crate::json::i(1)),
        ("login", s(&cfg.login)),
        ("name", s(&cfg.name)),
        ("salt", s(&crate::util::b64_encode(&cfg.salt))),
        ("pwk", s(&crate::util::b64_encode(&cfg.pwk))),
        ("iter", crate::json::i(cfg.iter as i64)),
        ("port", crate::json::i(cfg.port as i64)),
        ("created", crate::json::i(crate::util::unix_secs() as i64)),
    ]);
    crate::platform::atomic_write(&host_config_path(), crate::json::to_string(&v).as_bytes())
}

#[derive(Clone)]
pub struct Paired {
    pub fp: String,
    pub name: String,
    pub token_key: Vec<u8>, // SHA256(token) — сырой токен хранится только на устройстве клиента
    pub added: u64,
    pub last_seen: u64,
    pub vip: Option<String>, // виртуальный IP участника в виртуальной сети, если используется
}

pub fn load_paired() -> Vec<Paired> {
    let txt = match std::fs::read_to_string(paired_path()) { Ok(t) => t, Err(_) => return Vec::new() };
    let v = match crate::json::parse(&txt) { Some(v) => v, None => return Vec::new() };
    let mut out = Vec::new();
    if let Some(arr) = v.get("devices").and_then(|x| x.as_arr()) {
        for d in arr {
            if let (Some(fp), Some(name), Some(tk)) = (
                d.get("fp").and_then(|x| x.as_str()),
                d.get("name").and_then(|x| x.as_str()),
                d.get("token_key").and_then(|x| x.as_str()),
            ) {
                if let Some(tkv) = crate::util::b64_decode(tk) {
                    out.push(Paired {
                        fp: fp.to_string(),
                        name: name.to_string(),
                        token_key: tkv,
                        added: d.get("added").and_then(|x| x.as_i64()).unwrap_or(0) as u64,
                        last_seen: d.get("last_seen").and_then(|x| x.as_i64()).unwrap_or(0) as u64,
                        vip: d.get("vip").and_then(|x| x.as_str()).map(|x| x.to_string()),
                    });
                }
            }
        }
    }
    out
}

pub fn save_paired(list: &[Paired]) -> std::io::Result<()> {
    let devices = Json::Arr(list.iter().map(|p| {
        let mut f = vec![
            ("fp", s(&p.fp)),
            ("name", s(&p.name)),
            ("token_key", s(&crate::util::b64_encode(&p.token_key))),
            ("added", crate::json::i(p.added as i64)),
            ("last_seen", crate::json::i(p.last_seen as i64)),
        ];
        if let Some(v) = &p.vip { f.push(("vip", s(v))); }
        Json::obj(f)
    }).collect());
    let v = Json::obj(vec![("v", crate::json::i(1)), ("devices", devices)]);
    crate::platform::atomic_write(&paired_path(), crate::json::to_string(&v).as_bytes())
}

#[derive(Clone, Debug)]
pub struct FileMeta {
    pub fid: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub from: String,
    pub from_fp: String,
    pub ts: u64,
}

impl FileMeta {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("fid", s(&self.fid)),
            ("name", s(&self.name)),
            ("size", crate::json::i(self.size as i64)),
            ("sha256", s(&self.sha256)),
            ("from", s(&self.from)),
            ("from_fp", s(&self.from_fp)),
            ("ts", crate::json::i(self.ts as i64)),
        ])
    }
    pub fn from_json(v: &Json) -> Option<FileMeta> {
        Some(FileMeta {
            fid: v.get("fid")?.as_str()?.to_string(),
            name: v.get("name")?.as_str()?.to_string(),
            size: v.get("size")?.as_i64()? as u64,
            sha256: v.get("sha256")?.as_str().unwrap_or("").to_string(),
            from: v.get("from")?.as_str().unwrap_or("").to_string(),
            from_fp: v.get("from_fp")?.as_str().unwrap_or("").to_string(),
            ts: v.get("ts")?.as_i64().unwrap_or(0) as u64,
        })
    }
}

/// Журнал чата + файлы в папке данных хоста.
pub struct ChatStore {
    pub dir: PathBuf,
    seq: u64,
    pub messages: Vec<Json>, // последние сообщения (для синхронизации при входе), в памяти до 500
    pub files: HashMap<String, FileMeta>,
}

impl ChatStore {
    pub fn new(dir: &Path) -> std::io::Result<ChatStore> {
        std::fs::create_dir_all(dir.join("files"))?;
        let mut store = ChatStore { dir: dir.to_path_buf(), seq: 0, messages: Vec::new(), files: HashMap::new() };
        let chat_path = dir.join("chat.jsonl");
        if let Ok(txt) = std::fs::read_to_string(&chat_path) {
            for line in txt.lines() {
                if let Some(m) = crate::json::parse(line) {
                    if let Some(seq) = m.get("seq").and_then(|x| x.as_i64()) {
                        if (seq as u64) > store.seq { store.seq = seq as u64; }
                    }
                    store.push_memory(m);
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir(dir.join("files")) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if let Some(fid) = name.strip_suffix(".meta.json") {
                    if valid_fid(fid) {
                        if let Ok(txt) = std::fs::read_to_string(e.path()) {
                            if let Some(v) = crate::json::parse(&txt) {
                                if let Some(meta) = FileMeta::from_json(&v) {
                                    if store.blob_path(&meta.fid).exists() {
                                        store.files.insert(meta.fid.clone(), meta);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(store)
    }

    fn push_memory(&mut self, m: Json) {
        self.messages.push(m);
        if self.messages.len() > 500 {
            let drop_n = self.messages.len() - 500;
            self.messages.drain(0..drop_n);
        }
    }

    pub fn files_dir(&self) -> PathBuf { self.dir.join("files") }
    pub fn blob_path(&self, fid: &str) -> PathBuf { self.files_dir().join(format!("{}.blob", fid)) }
    pub fn part_path(&self, fid: &str) -> PathBuf { self.files_dir().join(format!("{}.part", fid)) }
    pub fn meta_path(&self, fid: &str) -> PathBuf { self.files_dir().join(format!("{}.meta.json", fid)) }

    /// Добавляет сообщение в журнал (с fsync — надёжность при сбое питания), возвращает полную запись.
    pub fn append(&mut self, mut msg: Json) -> Json {
        self.seq += 1;
        msg.set("seq", crate::json::i(self.seq as i64));
        msg.set("id", s(&format!("m{}-{}", self.seq, crate::util::random_id(4))));
        msg.set("ts", crate::json::i(crate::util::unix_millis() as i64));
        let line = crate::json::to_string(&msg);
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(self.dir.join("chat.jsonl")) {
            let _ = f.write_all(line.as_bytes());
            let _ = f.write_all(b"\n");
            let _ = f.sync_all();
        }
        self.push_memory(msg.clone());
        msg
    }

    pub fn add_file(&mut self, meta: FileMeta) -> std::io::Result<()> {
        crate::platform::atomic_write(&self.meta_path(&meta.fid), crate::json::to_string(&meta.to_json()).as_bytes())?;
        self.files.insert(meta.fid.clone(), meta);
        Ok(())
    }

    pub fn history_json(&self) -> Json {
        Json::obj(vec![
            ("messages", Json::Arr(self.messages.clone())),
            ("files", Json::Arr(self.files.values().cloned().map(|m| m.to_json()).collect())),
        ])
    }
}
