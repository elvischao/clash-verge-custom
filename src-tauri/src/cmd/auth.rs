use super::{CmdResult, WithErrorCode as _, coded_error};
use crate::{
    cmd::profile::{ProfilePatch, patch_profile, update_profile},
    config::{
        Config, PrfItem, PrfOption,
        auth::{self as auth_store, AuthAccount, AuthSession},
        profiles::{profiles_append_item_safe, profiles_save_file_safe},
    },
    core::handle,
    utils::network::{NetworkManager, ProxyType},
};
use anyhow::{Context as _, Result, anyhow, bail};
use clash_verge_logging::{Type, logging};
use serde_json::Value;

/// 客户端登录接口的候选面板地址，按顺序尝试（末尾不要带斜杠）。
///
/// 公开域名一旦被墙，主域名只影响候选顺序，不影响已登录用户同步订阅；
/// 这里保留公开域作为兜底，避免所有用户同时登录失败。
const PANEL_BASE_URLS: [&str; 2] = ["https://t1.afunv.work", "https://www.afunv.cyou"];
/// 面板没返回 baseUrl 时，拼订阅地址用的兜底域名。
const PANEL_FALLBACK_BASE_URL: &str = PANEL_BASE_URLS[0];
/// 下载订阅必须用 Clash 客户端 UA，否则面板返回其它客户端格式。
const SUBSCRIBE_UA: &str = "clash-verge/v2.6.0";
const REQUEST_TIMEOUT_SECS: u64 = 12;

fn api(base: &str, path: &str) -> String {
    format!("{base}{path}")
}

/// 单个域名 + 单个传输策略的探测结果。
enum Probe {
    Success(reqwest::Client, String),
    /// 域名不可达（DNS/超时/5xx/没有该接口），值得换下一个域名再试。
    Unreachable(anyhow::Error),
    /// 面板明确拒绝了身份（密码错/封禁/未激活），换域名重试没有意义。
    Rejected(anyhow::Error),
}

fn is_success_payload(value: &Value) -> bool {
    value.get("ret").and_then(Value::as_i64) == Some(1)
        || value.get("status").and_then(Value::as_str) == Some("success")
}

fn payload_message(value: &Value) -> String {
    value
        .get("msg")
        .and_then(Value::as_str)
        .or_else(|| value.get("message").and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned()
}

fn payload_error(value: &Value, fallback: &str) -> String {
    let message = payload_message(value);
    if message.is_empty() {
        fallback.to_owned()
    } else {
        message
    }
}

/// 依次尝试候选面板域名；返回(客户端, 令牌, 命中域名)。
async fn panel_login(email: &str, password: &str) -> Result<(reqwest::Client, String, &'static str)> {
    let mut failures = Vec::with_capacity(PANEL_BASE_URLS.len());

    for base in PANEL_BASE_URLS {
        match panel_login_at(base, email, password).await {
            Probe::Success(client, token) => {
                logging!(info, Type::Cmd, "[面板登录] 成功，命中域名: {base}");
                return Ok((client, token, base));
            }
            Probe::Rejected(error) => {
                logging!(warn, Type::Cmd, "[面板登录] {base} 拒绝登录: {error}");
                return Err(error);
            }
            Probe::Unreachable(error) => {
                logging!(warn, Type::Cmd, "[面板登录] {base} 不可达: {error:#}");
                failures.push(format!("{base}: {error:#}"));
            }
        }
    }

    bail!("所有面板地址都不可用：{}", failures.join(" | "))
}

async fn panel_login_at(base: &str, email: &str, password: &str) -> Probe {
    // 直连优先：系统代理在未启动内核、或代理拒绝目标地址时会失败。
    match panel_login_with(base, email, password, ProxyType::None).await {
        // 没有开启系统代理时，ProxyType::System 与直连等价，跳过这次重复等待。
        Probe::Unreachable(_) if system_proxy_available() => {
            panel_login_with(base, email, password, ProxyType::System).await
        }
        other => other,
    }
}

fn system_proxy_available() -> bool {
    matches!(sysproxy::Sysproxy::get_system_proxy(), Ok(proxy) if proxy.enable)
}

async fn panel_login_with(base: &str, email: &str, password: &str, proxy_type: ProxyType) -> Probe {
    let client = match NetworkManager::new()
        .session_client(proxy_type, Some(REQUEST_TIMEOUT_SECS), None)
        .await
    {
        Ok(client) => client,
        Err(error) => return Probe::Unreachable(error),
    };

    // 用 form-encoded 而不是 JSON：面板 Nginx 可能没有向 PHP 传递
    // CONTENT_TYPE，导致 Laravel 无法解析 JSON body（$_POST 不受影响）。
    let resp = match client
        .post(api(base, "/api/v1/login"))
        .form(&[
            ("email", email),
            ("username", email),
            ("password", password),
            ("passwd", password),
        ])
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(error) => return Probe::Unreachable(anyhow::Error::new(error).context("面板登录请求失败")),
    };

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Probe::Unreachable(anyhow!("面板没有 /api/v1/login 接口，请部署客户端 API 补丁"));
    }

    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        // 优先取面板给出的中文提示，避免把原始 JSON（含转义）抛给用户。
        let detail = serde_json::from_str::<Value>(&text)
            .ok()
            .map(|value| payload_error(&value, ""))
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| format!("HTTP {status} {text}"));

        return match status {
            reqwest::StatusCode::UNAUTHORIZED
            | reqwest::StatusCode::FORBIDDEN
            | reqwest::StatusCode::UNPROCESSABLE_ENTITY => Probe::Rejected(anyhow!("{detail}")),
            _ => Probe::Unreachable(anyhow!("{detail}")),
        };
    }

    let value: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => return Probe::Unreachable(anyhow::Error::new(error).context("面板返回的不是 JSON")),
    };

    if !is_success_payload(&value) {
        return Probe::Rejected(anyhow!("{}", payload_error(&value, "账号或密码错误")));
    }

    let token = value["data"]["token"].as_str().unwrap_or_default().to_owned();

    Probe::Success(client, token)
}

async fn fetch_account(client: &reqwest::Client, base: &str, token: &str, fallback_email: &str) -> Result<AuthAccount> {
    let mut request = client.get(api(base, "/api/v1/getuserinfo"));
    if !token.is_empty() {
        request = request.bearer_auth(token);
    }

    let resp = request.send().await.context("获取用户信息请求失败")?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("获取用户信息失败: HTTP {status}");
    }

    let value: Value = serde_json::from_str(&text).context("面板返回的不是 JSON")?;
    if !is_success_payload(&value) {
        bail!("{}", payload_error(&value, "登录态无效，请重新登录"));
    }

    // 兼容两种返回结构：本面板的 data.info，以及旧客户端的顶层 info
    let info = if value["data"]["info"].is_object() {
        &value["data"]["info"]
    } else {
        &value["info"]
    };

    let email = info["user"]["email"]
        .as_str()
        .filter(|email| !email.is_empty())
        .unwrap_or(fallback_email);

    let subscribe_url = build_subscribe_url(
        info["subUrl"].as_str().unwrap_or_default(),
        info["baseUrl"].as_str().unwrap_or(PANEL_FALLBACK_BASE_URL),
        info["ssrSubToken"].as_str(),
    )
    .ok_or_else(|| anyhow!("面板没有返回订阅地址，请确认账号已购买套餐"))?;

    logging!(info, Type::Cmd, "[面板登录] 已获取订阅地址");

    Ok(AuthAccount {
        email: email.to_owned(),
        subscribe_url,
    })
}

fn build_subscribe_url(sub_url: &str, base_url: &str, sub_token: Option<&str>) -> Option<String> {
    let base = base_url.trim_end_matches('/');
    let from_token = sub_token.map(|token| format!("{base}/s/{token}"));

    let candidate = if sub_url.starts_with("http://") || sub_url.starts_with("https://") {
        sub_url.to_owned()
    } else {
        from_token.clone()?
    };

    // APP_URL 没配置时 route() 会生成 localhost 地址
    let candidate = if candidate.contains("://localhost") || candidate.contains("://127.0.0.1") {
        from_token?
    } else {
        candidate
    };

    Some(with_clash_target(candidate))
}

fn with_clash_target(mut url: String) -> String {
    if !url.contains("target=") {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str("target=clash");
    }
    url
}

/// 订阅首次导入的传输候选：直连 → 系统代理 → Clash 代理。
///
/// 直连放第一位，避免内核未启动或系统代理拒绝回环地址时导不进来。
fn subscription_attempts() -> [PrfOption; 3] {
    let ua = || Some(SUBSCRIBE_UA.into());

    [
        PrfOption {
            user_agent: ua(),
            with_proxy: Some(false),
            self_proxy: Some(false),
            ..PrfOption::default()
        },
        PrfOption {
            user_agent: ua(),
            with_proxy: Some(true),
            ..PrfOption::default()
        },
        PrfOption {
            user_agent: ua(),
            self_proxy: Some(true),
            ..PrfOption::default()
        },
    ]
}

fn profile_name(session: &AuthSession) -> String {
    format!("{} 订阅", session.email)
}

#[tauri::command]
#[specta::specta]
pub async fn auth_login(email: String, password: String) -> CmdResult<AuthAccount> {
    let (client, token, base) = panel_login(&email, &password)
        .await
        .map_err(|e| coded_error("AUTH_LOGIN_FAILED", e))?;

    let account = fetch_account(&client, base, &token, &email)
        .await
        .map_err(|e| coded_error("AUTH_SUBSCRIBE_FAILED", e))?;

    // 同一账号重新登录时保留已导入的订阅，避免重复添加
    let profile_uid = auth_store::load()
        .await
        .ok()
        .flatten()
        .filter(|session| session.email == account.email)
        .and_then(|session| session.profile_uid);

    let session = AuthSession {
        email: account.email.clone(),
        subscribe_url: account.subscribe_url.clone(),
        profile_uid,
    };
    auth_store::save(&session).await.with_error_code("AUTH_SAVE_FAILED")?;

    Ok(account)
}

#[tauri::command]
#[specta::specta]
pub async fn auth_account() -> CmdResult<Option<AuthAccount>> {
    let session = auth_store::load().await.with_error_code("AUTH_LOAD_FAILED")?;
    Ok(session.as_ref().map(AuthAccount::from))
}

#[tauri::command]
#[specta::specta]
pub async fn auth_logout() -> CmdResult {
    auth_store::clear().await.with_error_code("AUTH_CLEAR_FAILED")?;
    Ok(())
}

/// Imports the logged-in user's subscription, or refreshes it when it already exists.
#[tauri::command]
#[specta::specta]
pub async fn auth_import_subscription() -> CmdResult<String> {
    let mut session = auth_store::load()
        .await
        .with_error_code("AUTH_LOAD_FAILED")?
        .ok_or_else(|| coded_error("AUTH_REQUIRED", "请先登录"))?;

    let attempts = subscription_attempts();

    if let Some(uid) = session.profile_uid.clone()
        && Config::profiles().await.latest_arc().get_item(&uid).is_ok()
    {
        patch_profile(
            uid.clone(),
            ProfilePatch {
                name: Some(profile_name(&session).into()),
                url: Some(session.subscribe_url.clone().into()),
                ..Default::default()
            },
        )
        .await?;
        // 更新路径自带「配置→Clash→系统」三级重试，直接用首选 option 即可。
        update_profile(uid.clone(), Some(attempts[0].clone())).await?;
        return Ok(uid);
    }

    let mut item = None;
    let mut last_error = None;
    for option in attempts.iter() {
        match PrfItem::from_url(&session.subscribe_url, None, None, Some(option)).await {
            Ok(found) => {
                item = Some(found);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }

    let mut item = match item {
        Some(item) => item,
        None => {
            return Err(last_error
                .map(|error| coded_error("PROFILE_IMPORT_FAILED", error))
                .unwrap_or_else(|| coded_error("PROFILE_IMPORT_FAILED", "订阅导入失败")));
        }
    };
    let name = profile_name(&session);
    item.name = Some(name.as_str().into());
    profiles_append_item_safe(&mut item)
        .await
        .with_error_code("PROFILE_IMPORT_FAILED")?;
    profiles_save_file_safe()
        .await
        .with_error_code("PROFILE_IMPORT_FAILED")?;

    let uid = item.uid.as_ref().map(|uid| uid.to_string()).unwrap_or_default();
    session.profile_uid = Some(uid.clone());
    auth_store::save(&session).await.with_error_code("AUTH_SAVE_FAILED")?;

    handle::Handle::notify_profile_changed(&uid);

    Ok(uid)
}
