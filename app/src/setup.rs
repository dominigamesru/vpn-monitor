//! Тихая CLI-настройка мастера (`--setup`, `--setup-schema`, `--quiet`, ADR 0025):
//! принимает параметры всех 4 шагов мастера (вход AD, нейросети «Мир», уведомления, стиль)
//! и дополнительные параметры `user.json` через версионированный JSON (`schema: 1`, обратно совместимо)
//! или флаги командной строки.
//!
//! Безопасность (Unix way): пароль AD НИКОГДА не принимается аргументом командной строки (чтобы не
//! светиться в `Win32_Process.CommandLine`, EDR и логах) — только через `stdin` pipe (`--password-stdin`
//! или JSON через `--stdin`), обнуляется через `zeroize` и сохраняется напрямую в Диспетчер учётных
//! данных Windows.

use crate::prefs::{CHANNELS, Prefs, THEMES, TONES, VIEWS, WINDOW_THEMES};
use crate::settings::{Role, Settings};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroize;

/// Актуальная версия схемы JSON-настройки `--setup`.
pub const CURRENT_SCHEMA: u32 = 1;

fn default_schema() -> u32 {
    CURRENT_SCHEMA
}

/// Десериализация тройного состояния JSON: поле отсутствует (`None`), `null` (`Some(None)`), значение (`Some(Some(v))`).
fn deserialize_double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotifyPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tickets: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow: Option<bool>,
}

/// Входной конфиг CLI-настройки (`--setup --stdin`, `--setup --config <file>` или CLI-флаги).
/// Обратно совместим: `schema` по умолчанию 1, новые поля с `#[serde(default)]`, незнакомые терпятся.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SetupInput {
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// Шаг 1 мастера: логин AD (`s.rykov` или `s.rykov@dominigames.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    /// Шаг 1 мастера: пароль AD (только через `stdin` / `--password-stdin`, никогда не сериализуется).
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
    /// Шаг 2 мастера: видимые нейросети (`null` = авто, список id = вручную).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub world_visible: Option<Option<Vec<String>>>,
    /// Режим «Мир только через Happ» (`null` = авто по стране РФ, `true`/`false` = вручную).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub world_requires_happ: Option<Option<bool>>,
    /// Шаг 3 мастера: уведомления Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<NotifyPatch>,
    /// Шаг 4 мастера: стиль общения (`ny` | `fun` | `strict`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<String>,
    /// Шаг 4 мастера: новогодняя сценка над панелью задач (при `tone = "ny"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taskbar_anim: Option<bool>,
    /// Доп. параметры из «Настроек».
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_theme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_tray_shield: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_tray_block: Option<bool>,
    /// Завершить мастер (`onboarded = true`, `uninstalled = false`). По умолчанию `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onboarded: Option<bool>,
}

impl Drop for SetupInput {
    fn drop(&mut self) {
        if let Some(p) = &mut self.password {
            p.zeroize();
        }
    }
}

/// Разобранные параметры CLI-вызова `--setup`.
#[derive(Debug, Clone)]
pub struct ParsedSetupCli {
    pub input: SetupInput,
    pub quiet: bool,
    pub no_start: bool,
    pub skip_login_check: bool,
    pub config_path: Option<String>,
    pub from_stdin_json: bool,
    pub password_from_stdin: bool,
}

/// Итог применения настроек к `Prefs`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ApplyReport {
    pub schema_used: u32,
    pub applied: Vec<String>,
    pub warnings: Vec<String>,
}

/// Машиночитаемая схема параметров мастера (`--setup-schema`) + текущие несекретные значения.
pub fn schema_doc(settings: &Settings, prefs: &Prefs, ad_login: Option<&str>) -> Value {
    let world_catalog: Vec<Value> = settings
        .targets
        .iter()
        .filter(|t| t.enabled && t.role == Role::World && !t.id.starts_with("custom_"))
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "is_default": crate::prefs::DEFAULT_WORLD_VISIBLE.contains(&t.id.as_str()),
            })
        })
        .collect();
    let world_ids: Vec<&str> = settings
        .targets
        .iter()
        .filter(|t| t.enabled && t.role == Role::World && !t.id.starts_with("custom_"))
        .map(|t| t.id.as_str())
        .collect();

    json!({
        "schema": CURRENT_SCHEMA,
        "supported_schemas": [1],
        "app_version": crate::VERSION,
        "usage": {
            "quiet_install": "domini-vpn-monitor.exe --quiet",
            "schema": "domini-vpn-monitor.exe --setup-schema",
            "setup_json_stdin": "echo '{\"schema\":1,\"login\":\"user\",\"password\":\"...\",\"world_visible\":[\"chatgpt\",\"claude\"],\"tone\":\"strict\"}' | domini-vpn-monitor.exe --quiet --setup --stdin",
            "setup_flags_and_password_pipe": "echo <password> | domini-vpn-monitor.exe --quiet --setup --login user --password-stdin --world chatgpt,claude --tone strict --notify-slow=false",
            "setup_config_file_and_password_pipe": "echo <password> | domini-vpn-monitor.exe --quiet --setup --config setup.json --password-stdin"
        },
        "cli_flags": [
            "--quiet",
            "--setup",
            "--setup-schema",
            "--stdin",
            "--config <path>",
            "--password-stdin",
            "--no-start",
            "--skip-login-check"
        ],
        "security_note": "Пароль AD нельзя передавать флагом командной строки — только через --password-stdin или JSON в --stdin. Если офисные сервисы недоступны при установке (VPN выключен), логин и пароль сохраняются в Диспетчер учётных данных Windows с предупреждением; при явном отказе 401 пароль не сохраняется.",
        "api_token_file": settings.install_dir().join(crate::creds::API_TOKEN_FILE).display().to_string(),
        "current": {
            "onboarded": prefs.onboarded,
            "ad_login": ad_login,
            "world_visible": prefs.world_visible,
            "world_requires_happ": prefs.world_requires_happ,
            "notify": prefs.notify,
            "tone": prefs.tone,
            "taskbar_anim": prefs.taskbar_anim,
            "view": prefs.view,
            "theme": prefs.theme,
            "window_theme": prefs.window_theme,
            "channel": prefs.channel,
            "security_tray_shield": prefs.security_tray_shield,
            "security_tray_block": prefs.security_tray_block,
        },
        "world_catalog": world_catalog,
        "parameters": [
            {"name": "schema", "type": "integer", "step": 0, "default": CURRENT_SCHEMA, "description": "Версия схемы JSON (обратная совместимость: отсутствие поля = 1)."},
            {"name": "login", "type": "string", "step": 1, "cli_flag": "--login <user>", "description": "Логин AD (Шаг 1 мастера)."},
            {"name": "password", "type": "secret", "step": 1, "cli_flag": "--password-stdin", "description": "Пароль AD (Шаг 1 мастера; только через stdin/JSON, никогда в аргументах CLI)."},
            {"name": "world_visible", "type": "array<string>|null", "step": 2, "cli_flag": "--world id1,id2|auto", "values": world_ids, "default": crate::prefs::DEFAULT_WORLD_VISIBLE, "description": "Видимые нейросети «Мир» (Шаг 2 мастера; null/auto = авто по запущенным)."},
            {"name": "world_requires_happ", "type": "boolean|null", "step": 2, "cli_flag": "--world-requires-happ true|false|auto", "default": null, "description": "Режим «Мир только через Happ» (null/auto = авто для РФ)."},
            {"name": "notify.vpn", "type": "boolean", "step": 3, "cli_flag": "--notify-vpn true|false", "default": true, "description": "Уведомления «VPN выключился / снова работает» (Шаг 3 мастера)."},
            {"name": "notify.auth", "type": "boolean", "step": 3, "cli_flag": "--notify-auth true|false", "default": true, "description": "Уведомление «Пароль AD не подошёл» (Шаг 3 мастера)."},
            {"name": "notify.tickets", "type": "boolean", "step": 3, "cli_flag": "--notify-tickets true|false", "default": true, "description": "Уведомления о смене статуса заявок Jira (Шаг 3 мастера)."},
            {"name": "notify.update", "type": "boolean", "step": 3, "cli_flag": "--notify-update true|false", "default": true, "description": "Уведомления об обновлениях (Шаг 3 мастера)."},
            {"name": "notify.slow", "type": "boolean", "step": 3, "cli_flag": "--notify-slow true|false", "default": false, "description": "Уведомление «Медленнее обычного» (Шаг 3 мастера)."},
            {"name": "tone", "type": "enum", "step": 4, "cli_flag": "--tone ny|fun|strict", "values": TONES, "default": "ny", "description": "Стиль общения приложения (Шаг 4 мастера)."},
            {"name": "taskbar_anim", "type": "boolean", "step": 4, "cli_flag": "--taskbar-anim true|false", "default": true, "description": "Новогодняя сценка над таскбаром при tone=ny (Шаг 4 мастера)."},
            {"name": "view", "type": "enum", "step": 0, "cli_flag": "--view route|dash|strip", "values": ["route", "dash", "strip"], "default": "route", "description": "Вид меню у иконки в трее."},
            {"name": "theme", "type": "enum", "step": 0, "cli_flag": "--theme auto|light|dark", "values": ["", "light", "dark"], "default": "", "description": "Тема меню трея (\"\" / auto = как в системе)."},
            {"name": "window_theme", "type": "enum", "step": 0, "cli_flag": "--window-theme auto|light|dark", "values": WINDOW_THEMES, "default": "auto", "description": "Тема окна в браузере."},
            {"name": "channel", "type": "enum", "step": 0, "cli_flag": "--channel latest|beta", "values": CHANNELS, "default": "latest", "description": "Канал обновлений."},
            {"name": "security_tray_shield", "type": "boolean", "step": 0, "cli_flag": "--security-tray-shield true|false", "default": true, "description": "Показывать значок щита защиты ПК в шапке трея."},
            {"name": "security_tray_block", "type": "boolean", "step": 0, "cli_flag": "--security-tray-block true|false", "default": false, "description": "Показывать компактный блок «Защита ПК» в меню трея."},
            {"name": "onboarded", "type": "boolean", "step": 0, "default": true, "description": "Пометить мастер настройки завершённым."}
        ]
    })
}

fn parse_bool(flag: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!(
            "флаг {flag}: ожидалось true/false, получено «{raw}»"
        )),
    }
}

/// Разбирает аргументы `--setup` (поддерживает `--flag val`, `--flag=val`, `--stdin`, `--config`, `--password-stdin`).
/// `read_file` и `read_stdin` вынесены в замыкания для чистых unit-тестов.
pub fn parse_cli_args_with(
    args: &[String],
    read_file: &dyn Fn(&str) -> Result<String, String>,
    read_stdin: &dyn Fn() -> Result<String, String>,
) -> Result<ParsedSetupCli, String> {
    let mut quiet = false;
    let mut no_start = false;
    let mut skip_login_check = false;
    let mut from_stdin_json = false;
    let mut password_from_stdin = false;
    let mut config_path: Option<String> = None;

    // Первый проход: находим источники JSON/stdin и отсекаем небезопасный `--password`
    let mut i = 0usize;
    let mut flag_pairs: Vec<(String, Option<String>)> = Vec::new();
    while i < args.len() {
        let a = &args[i];
        let (name, inline_val) = match a.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (a.clone(), None),
        };
        if matches!(
            name.as_str(),
            "--password" | "--pass" | "-p" | "--ad-password"
        ) {
            return Err(
                "Передавать пароль аргументом командной строки небезопасно — используйте --password-stdin или JSON через --stdin."
                    .into(),
            );
        }
        match name.as_str() {
            "--setup" => {}
            "--quiet" | "-q" => quiet = true,
            "--no-start" => no_start = true,
            "--skip-login-check" => skip_login_check = true,
            "--stdin" | "-" => from_stdin_json = true,
            "--password-stdin" => password_from_stdin = true,
            "--config" => {
                let v = match inline_val {
                    Some(v) => v,
                    None => {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| "флаг --config требует путь к JSON-файлу".to_string())?
                    }
                };
                config_path = Some(v);
            }
            "--login"
            | "--world"
            | "--world-visible"
            | "--world-requires-happ"
            | "--notify-vpn"
            | "--notify-auth"
            | "--notify-tickets"
            | "--notify-update"
            | "--notify-slow"
            | "--tone"
            | "--taskbar-anim"
            | "--view"
            | "--theme"
            | "--window-theme"
            | "--channel"
            | "--security-tray-shield"
            | "--security-tray-block"
            | "--onboarded" => {
                let v = match inline_val {
                    Some(v) => v,
                    None => {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| format!("флаг {name} требует значение"))?
                    }
                };
                flag_pairs.push((name, Some(v)));
            }
            other => {
                return Err(format!("неизвестный флаг --setup: {other}"));
            }
        }
        i += 1;
    }

    if from_stdin_json && password_from_stdin {
        return Err(
            "Нельзя одновременно указать --stdin и --password-stdin (передайте поле \"password\" внутри JSON в --stdin)."
                .into(),
        );
    }

    let mut input = if let Some(ref path) = config_path {
        let raw = read_file(path)?;
        parse_setup_json(&raw)?
    } else if from_stdin_json {
        let raw = read_stdin()?;
        parse_setup_json(&raw)?
    } else {
        SetupInput::default()
    };

    if password_from_stdin {
        let mut raw = read_stdin()?;
        // Берём первую строку (как `docker login --password-stdin`), убирая только \r\n в конце
        let line = raw
            .lines()
            .next()
            .unwrap_or("")
            .trim_end_matches(['\r', '\n'])
            .to_string();
        raw.zeroize();
        if line.is_empty() {
            return Err("stdin пустой — ожидался пароль для --password-stdin".into());
        }
        input.password = Some(line);
    }

    // Применяем CLI-флаги поверх JSON (если переданы оба — флаги главнее)
    for (flag, val) in flag_pairs {
        let v = val.unwrap_or_default();
        match flag.as_str() {
            "--login" => input.login = Some(v),
            "--world" | "--world-visible" => {
                let tl = v.trim().to_lowercase();
                if tl.is_empty() || tl == "auto" || tl == "null" {
                    input.world_visible = Some(None);
                } else {
                    let list: Vec<String> = v
                        .split(',')
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    input.world_visible = Some(Some(list));
                }
            }
            "--world-requires-happ" => {
                let tl = v.trim().to_lowercase();
                if tl == "auto" || tl == "null" {
                    input.world_requires_happ = Some(None);
                } else {
                    input.world_requires_happ = Some(Some(parse_bool(&flag, &v)?));
                }
            }
            "--notify-vpn" => {
                input.notify.get_or_insert_with(Default::default).vpn =
                    Some(parse_bool(&flag, &v)?);
            }
            "--notify-auth" => {
                input.notify.get_or_insert_with(Default::default).auth =
                    Some(parse_bool(&flag, &v)?);
            }
            "--notify-tickets" => {
                input.notify.get_or_insert_with(Default::default).tickets =
                    Some(parse_bool(&flag, &v)?);
            }
            "--notify-update" => {
                input.notify.get_or_insert_with(Default::default).update =
                    Some(parse_bool(&flag, &v)?);
            }
            "--notify-slow" => {
                input.notify.get_or_insert_with(Default::default).slow =
                    Some(parse_bool(&flag, &v)?);
            }
            "--tone" => input.tone = Some(v),
            "--taskbar-anim" => input.taskbar_anim = Some(parse_bool(&flag, &v)?),
            "--view" => input.view = Some(v),
            "--theme" => {
                input.theme = Some(if v.eq_ignore_ascii_case("auto") {
                    String::new()
                } else {
                    v
                })
            }
            "--window-theme" => input.window_theme = Some(v),
            "--channel" => input.channel = Some(v),
            "--security-tray-shield" => input.security_tray_shield = Some(parse_bool(&flag, &v)?),
            "--security-tray-block" => input.security_tray_block = Some(parse_bool(&flag, &v)?),
            "--onboarded" => input.onboarded = Some(parse_bool(&flag, &v)?),
            _ => {}
        }
    }

    if input.password.is_some()
        && input
            .login
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return Err(
            "Передан пароль, но не указан login (--login или поле \"login\" в JSON).".into(),
        );
    }

    Ok(ParsedSetupCli {
        input,
        quiet,
        no_start,
        skip_login_check,
        config_path,
        from_stdin_json,
        password_from_stdin,
    })
}

/// Разбирает JSON настройки (удаляет UTF-8 BOM, поддерживает старую схему без поля `schema`).
pub fn parse_setup_json(raw: &str) -> Result<SetupInput, String> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("пустой JSON конфигурации --setup".into());
    }
    serde_json::from_str::<SetupInput>(trimmed)
        .map_err(|e| format!("некорректный JSON --setup: {e}"))
}

/// Применяет валидированные поля `SetupInput` к `Prefs` с учётом версии схемы и каталога нейросетей.
pub fn apply_to_prefs(
    prefs: &mut Prefs,
    input: &SetupInput,
    world_catalog_ids: &[String],
) -> ApplyReport {
    let mut rep = ApplyReport {
        schema_used: if input.schema == 0 { 1 } else { input.schema },
        applied: Vec::new(),
        warnings: Vec::new(),
    };
    if input.schema > CURRENT_SCHEMA {
        rep.warnings.push(format!(
            "передана схема v{}, поддерживается до v{} — применены известные поля",
            input.schema, CURRENT_SCHEMA
        ));
    }

    if let Some(wv) = &input.world_visible {
        match wv {
            None => {
                prefs.world_visible = None;
                rep.applied.push("world_visible=auto".into());
            }
            Some(list) => {
                let mut picked = Vec::new();
                for raw_id in list.iter().take(30) {
                    let id = raw_id.trim().to_lowercase();
                    if id.is_empty() {
                        continue;
                    }
                    if !world_catalog_ids.is_empty() && !world_catalog_ids.iter().any(|c| c == &id)
                    {
                        rep.warnings
                            .push(format!("неизвестная нейросеть «{id}» пропущена"));
                        continue;
                    }
                    if !picked.contains(&id) {
                        picked.push(id);
                    }
                }
                prefs.world_visible = Some(picked);
                rep.applied.push("world_visible".into());
            }
        }
    }

    if let Some(wrh) = input.world_requires_happ {
        prefs.world_requires_happ = wrh;
        rep.applied.push("world_requires_happ".into());
    }

    if let Some(n) = &input.notify {
        if let Some(b) = n.vpn {
            prefs.notify.vpn = b;
            rep.applied.push("notify.vpn".into());
        }
        if let Some(b) = n.auth {
            prefs.notify.auth = b;
            rep.applied.push("notify.auth".into());
        }
        if let Some(b) = n.tickets {
            prefs.notify.tickets = b;
            rep.applied.push("notify.tickets".into());
        }
        if let Some(b) = n.update {
            prefs.notify.update = b;
            rep.applied.push("notify.update".into());
        }
        if let Some(b) = n.slow {
            prefs.notify.slow = b;
            rep.applied.push("notify.slow".into());
        }
    }

    if let Some(t) = &input.tone {
        if TONES.contains(&t.as_str()) {
            prefs.tone = t.clone();
            rep.applied.push("tone".into());
        } else {
            rep.warnings.push(format!(
                "неизвестный tone «{t}» (допустимо: {})",
                TONES.join(", ")
            ));
        }
    }
    if let Some(b) = input.taskbar_anim {
        prefs.taskbar_anim = b;
        rep.applied.push("taskbar_anim".into());
    }
    if let Some(v) = &input.view {
        if VIEWS.contains(&v.as_str()) {
            prefs.view = v.clone();
            rep.applied.push("view".into());
        } else {
            rep.warnings.push(format!("неизвестный view «{v}»"));
        }
    }
    if let Some(th) = &input.theme {
        let norm = if th.eq_ignore_ascii_case("auto") {
            ""
        } else {
            th.as_str()
        };
        if THEMES.contains(&norm) {
            prefs.theme = norm.to_string();
            rep.applied.push("theme".into());
        } else {
            rep.warnings.push(format!("неизвестная theme «{th}»"));
        }
    }
    if let Some(wt) = &input.window_theme {
        if WINDOW_THEMES.contains(&wt.as_str()) {
            prefs.window_theme = Some(wt.clone());
            rep.applied.push("window_theme".into());
        } else {
            rep.warnings
                .push(format!("неизвестная window_theme «{wt}»"));
        }
    }
    if let Some(ch) = &input.channel {
        if CHANNELS.contains(&ch.as_str()) {
            prefs.channel = ch.clone();
            rep.applied.push("channel".into());
        } else {
            rep.warnings.push(format!(
                "неизвестный channel «{ch}» (допустимо: latest, beta)"
            ));
        }
    }
    if let Some(b) = input.security_tray_shield {
        prefs.security_tray_shield = b;
        rep.applied.push("security_tray_shield".into());
    }
    if let Some(b) = input.security_tray_block {
        prefs.security_tray_block = b;
        rep.applied.push("security_tray_block".into());
    }

    let finish = input.onboarded.unwrap_or(true);
    prefs.onboarded = finish;
    if finish {
        prefs.uninstalled = false;
    }
    rep.applied.push("onboarded".into());
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Vec<String> {
        Settings::embedded()
            .targets
            .into_iter()
            .filter(|t| t.enabled && t.role == Role::World)
            .map(|t| t.id)
            .collect()
    }

    #[test]
    fn rejects_password_in_cli_arguments() {
        let args: Vec<String> = ["--setup", "--login", "s.rykov", "--password", "secret"]
            .into_iter()
            .map(String::from)
            .collect();
        let err =
            parse_cli_args_with(&args, &|_| Err("no".into()), &|| Err("no".into())).unwrap_err();
        assert!(err.contains("небезопасно") && err.contains("--password-stdin"));
    }

    #[test]
    fn parses_cli_flags_with_password_stdin_pipe() {
        let args: Vec<String> = [
            "--quiet",
            "--setup",
            "--login",
            "s.rykov",
            "--password-stdin",
            "--world",
            "chatgpt,claude,gemini",
            "--tone=strict",
            "--notify-slow=true",
            "--channel",
            "beta",
            "--no-start",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_cli_args_with(&args, &|_| Err("no".into()), &|| {
            Ok("MySecretPass!\r\n".into())
        })
        .unwrap();
        assert!(parsed.quiet && parsed.no_start && parsed.password_from_stdin);
        assert_eq!(parsed.input.login.as_deref(), Some("s.rykov"));
        assert_eq!(parsed.input.password.as_deref(), Some("MySecretPass!"));
        assert_eq!(parsed.input.tone.as_deref(), Some("strict"));
        assert_eq!(parsed.input.channel.as_deref(), Some("beta"));
        assert_eq!(
            parsed.input.world_visible,
            Some(Some(vec![
                "chatgpt".into(),
                "claude".into(),
                "gemini".into()
            ]))
        );
        assert_eq!(parsed.input.notify.as_ref().unwrap().slow, Some(true));
    }

    #[test]
    fn schema_backward_and_forward_compatibility_and_apply() {
        // Старый минимальный JSON без `schema` (читается как v1) + `world_visible: null` (авто)
        let old = "\u{feff}{\"login\":\"s.rykov\",\"world_visible\":null,\"notify\":{\"slow\":true},\"tone\":\"fun\"}";
        let inp = parse_setup_json(old).unwrap();
        assert_eq!(inp.schema, 1);
        assert_eq!(inp.world_visible, Some(None));

        let mut prefs = Prefs {
            world_visible: Some(vec!["chatgpt".into()]),
            uninstalled: true,
            ..Default::default()
        };
        let rep = apply_to_prefs(&mut prefs, &inp, &catalog());
        assert!(prefs.onboarded && !prefs.uninstalled);
        assert_eq!(prefs.world_visible, None, "null сбрасывает в авто");
        assert!(prefs.notify.slow);
        assert_eq!(prefs.tone, "fun");
        assert!(rep.warnings.is_empty());

        // Будущая схема v2 с незнакомыми полями — не падает, даёт предупреждение, известные поля применяет
        let future = r#"{"schema":2,"tone":"strict","world_visible":["claude","nonexistent_ai"],"future_opt":42}"#;
        let inp2 = parse_setup_json(future).unwrap();
        let rep2 = apply_to_prefs(&mut prefs, &inp2, &catalog());
        assert_eq!(prefs.tone, "strict");
        assert_eq!(prefs.world_visible, Some(vec!["claude".into()]));
        assert_eq!(rep2.warnings.len(), 2);
    }

    #[test]
    fn schema_doc_contains_all_wizard_params_without_secrets() {
        let s = Settings::embedded();
        let doc = schema_doc(&s, &Prefs::default(), Some("s.rykov"));
        assert_eq!(doc["schema"], CURRENT_SCHEMA);
        assert_eq!(doc["current"]["ad_login"], "s.rykov");
        let names: Vec<&str> = doc["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["name"].as_str())
            .collect();
        for req in [
            "schema",
            "login",
            "password",
            "world_visible",
            "notify.vpn",
            "notify.slow",
            "tone",
            "taskbar_anim",
        ] {
            assert!(names.contains(&req), "нет параметра {req} в schema_doc");
        }
    }
}
