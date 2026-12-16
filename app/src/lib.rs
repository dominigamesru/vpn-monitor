//! VPN Monitor: логика, общая для всех платформ (пробы, оценка, иконка, обновление, лог).
//! Трей и установка — только Windows, в `main.rs`.

pub mod advice;
pub mod announce;
pub mod bundle;
pub mod creds;
pub mod deep_diag;
pub mod diag;
pub mod domini;
pub mod gitlab;
pub mod icon;
pub mod issues;
pub mod jobs;
pub mod jsm;
pub mod ldap;
pub mod log;
pub mod login;
pub mod mcp;
pub mod metrics;
pub mod monitor;
pub mod net;
pub mod netctx;
pub mod notify;
pub mod office;
pub mod prefs;
pub mod probe;
pub mod progress;
pub mod route;
pub mod schedule;
pub mod score;
pub mod secrets;
pub mod security;
pub mod settings;
pub mod setup;
pub mod taskbar_anim;
pub mod telemetry;
pub mod update;
pub mod vpn;
pub mod zipfile;

/// Версия этой сборки (из Cargo.toml; CI проверяет, что совпадает с тегом релиза).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
