use crate::error::{AppError, AppResult};
use crate::models::User;
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::http::header;
use axum::http::request::Parts;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

pub const SESSION_COOKIE: &str = "sc_session";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub username: String,
    pub adm: bool,
    pub kind: String,
    pub ins: Option<String>,
    pub iat: usize,
    pub exp: usize,
}

#[derive(Debug, Clone)]
pub struct AuthUser(pub User);

impl AuthUser {
    pub fn is_admin(&self) -> bool {
        self.0.is_admin
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let token = bearer_token(parts)
            .or_else(|| cookie_value(&parts.headers, SESSION_COOKIE))
            .ok_or_else(|| AppError::Unauthorized("authentication required".into()))?;
        let claims = decode_claims(&token, &state.jwt_secret)?;
        if claims.kind != "session" {
            return Err(AppError::Unauthorized("invalid session token".into()));
        }
        let user = state
            .db
            .find_user_by_id(&claims.sub)
            .map_err(|e| AppError::Internal(e.to_string()))?
            .ok_or_else(|| AppError::Unauthorized("user no longer exists".into()))?;
        if !user.is_active {
            return Err(AppError::Forbidden("account is disabled".into()));
        }
        Ok(AuthUser(user))
    }
}

pub struct AdminUser(pub User);

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let AuthUser(user) = AuthUser::from_request_parts(parts, state).await?;
        if !user.is_admin {
            return Err(AppError::Forbidden("administrator role required".into()));
        }
        Ok(AdminUser(user))
    }
}

pub fn issue_session(user: &User, secret: &[u8], ttl_hours: i64) -> AppResult<(String, u64)> {
    let now = Utc::now();
    let exp = now + Duration::hours(ttl_hours);
    let claims = Claims {
        sub: user.id.clone(),
        username: user.username.clone(),
        adm: user.is_admin,
        kind: "session".into(),
        ins: None,
        iat: now.timestamp() as usize,
        exp: exp.timestamp() as usize,
    };
    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(|e| AppError::Internal(format!("issuing token: {e}")))?;
    Ok((token, ttl_hours as u64 * 3600))
}

pub fn issue_desktop_ticket(
    user_id: &str,
    username: &str,
    instance_id: &str,
    secret: &[u8],
    ttl_secs: i64,
) -> AppResult<String> {
    let now = Utc::now();
    let claims = Claims {
        sub: user_id.to_string(),
        username: username.to_string(),
        adm: false,
        kind: "desktop".into(),
        ins: Some(instance_id.to_string()),
        iat: now.timestamp() as usize,
        exp: (now + Duration::seconds(ttl_secs)).timestamp() as usize,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(|e| AppError::Internal(format!("issuing desktop ticket: {e}")))
}

pub fn decode_claims(token: &str, secret: &[u8]) -> AppResult<Claims> {
    let mut validation = Validation::default();
    validation.validate_exp = true;
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret),
        &validation,
    )
    .map_err(|_| AppError::Unauthorized("invalid or expired token".into()))?;
    Ok(data.claims)
}

pub fn bearer_token(parts: &Parts) -> Option<String> {
    parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn cookie_value(headers: &header::HeaderMap, name: &str) -> Option<String> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookies.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn client_ip(headers: &header::HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().to_string())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into())
}

pub fn session_cookie(token: &str, ttl_secs: u64, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ttl_secs}{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

pub fn desktop_cookie(token: &str, ttl_secs: u64) -> String {
    // The desktop proxy is only ever served over TLS, but the NSH client
    // terminates the connection locally and loads it over http://127.0.0.1.
    // A Secure cookie would not be stored/sent by that local WebView.
    format!("sc_desktop={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl_secs}")
}

pub fn desktop_cookie_named(name: &str, token: &str, path: &str, ttl_secs: u64) -> String {
    // No `Secure`: the NSH desktop tunnel reaches the WebView over
    // http://127.0.0.1, where a Secure cookie would be dropped. The remote
    // control plane itself only serves HTTPS.
    format!("{name}={token}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={ttl_secs}")
}