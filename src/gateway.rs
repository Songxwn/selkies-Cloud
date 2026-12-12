use crate::auth::{decode_claims, desktop_cookie_named};
use crate::error::AppError;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::ws::{Message as AxMessage, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message as TMessage;

/// A single Web gateway: /d/<instance-id>/...
/// The upstream Selkies server is started with SELKIES_SUBFOLDER=/d/<instance-id>/
/// so every asset, API call and WebSocket already lives under this path.
pub async fn handler(State(state): State<AppState>, req: Request<Body>) -> Response {
    match handle(&state, req).await {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

async fn handle(state: &AppState, mut req: Request<Body>) -> Result<Response, AppError> {
    let raw_path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let rest = raw_path
        .strip_prefix("/d/")
        .ok_or_else(|| AppError::NotFound("desktop route not found".into()))?;
    let (id, tail) = rest
        .split_once('/')
        .map(|(id, tail)| (id, format!("/{tail}")))
        .unwrap_or((rest, "/".to_string()));
    if !valid_instance_id(id) {
        return Err(AppError::NotFound("desktop route not found".into()));
    }
    if tail == "/" && !raw_path.ends_with('/') {
        let location = match query {
            Some(q) => format!("/d/{id}/?{q}"),
            None => format!("/d/{id}/"),
        };
        return Ok(Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(header::LOCATION, location)
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()));
    }

    let rec = state
        .db
        .get_instance_record(id)?
        .ok_or_else(|| AppError::NotFound("desktop not found".into()))?;
    if rec.status != "running" || rec.upstream.is_none() {
        return Err(AppError::ServiceUnavailable(
            "desktop is not running".into(),
        ));
    }
    let upstream = rec.upstream.clone().unwrap();
    let cookie_name = format!("sc_d_{id}");
    let cookie_path = format!("/d/{id}/");
    let authenticated = crate::auth::cookie_value(req.headers(), &cookie_name)
        .and_then(|token| decode_claims(&token, &state.jwt_secret).ok())
        .filter(|c| c.kind == "desktop" && c.ins.as_deref() == Some(id))
        .is_some();

    if !authenticated {
        if let Some((ticket, without)) = ticket_from_query(query.as_deref()) {
            if let Ok(claims) = decode_claims(&ticket, &state.jwt_secret) {
                if claims.kind == "desktop" && claims.ins.as_deref() == Some(id) {
                    let location = match without {
                        Some(q) => format!("/d/{id}{tail}?{q}"),
                        None => format!("/d/{id}{tail}"),
                    };
                    return Ok(Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, location)
                        .header(
                            header::SET_COOKIE,
                            desktop_cookie_named(&cookie_name, &ticket, &cookie_path, 12 * 3600),
                        )
                        .body(Body::empty())
                        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()));
                }
            }
        }
        return Err(AppError::Unauthorized(
            "open this desktop from the Selkies Cloud console".into(),
        ));
    }

    state.db.touch_instance(id).ok();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| format!("/d/{id}/"));

    let headers = req.headers().clone();
    let is_websocket = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
        && headers
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_ascii_lowercase().contains("upgrade"))
            .unwrap_or(false);

    if is_websocket {
        let (mut parts, body) = req.into_parts();
        let ws =
            <WebSocketUpgrade as axum::extract::FromRequestParts<AppState>>::from_request_parts(
                &mut parts,
                state,
            )
            .await;
        match ws {
            Ok(ws) => {
                let protocols: Vec<String> = parts
                    .headers
                    .get(header::SEC_WEBSOCKET_PROTOCOL)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
                    .unwrap_or_default();
                let ws = if protocols.is_empty() {
                    ws
                } else {
                    ws.protocols(protocols.clone())
                };
                let state = state.clone();
                let instance_id = id.to_string();
                let basic = basic_auth(state.db.setting("desktop_basic_user", "selkies"), &rec.access_token);
                return Ok(ws
                    .on_upgrade(move |socket| async move {
                        if let Err(e) = proxy_websocket(
                            state,
                            socket,
                            upstream,
                            path_and_query,
                            basic,
                            instance_id,
                            protocols,
                        )
                        .await
                        {
                            tracing::debug!(error = %e, "desktop websocket closed");
                        }
                    })
                    .into_response());
            }
            Err(e) => {
                tracing::debug!(error = %e, "websocket upgrade rejected; falling back to HTTP");
                req = Request::from_parts(parts, body);
            }
        }
    }

    forward_http(state, req, upstream, path_and_query, &rec.access_token).await
}

async fn forward_http(
    state: &AppState,
    req: Request<Body>,
    upstream: String,
    path_and_query: String,
    access_token: &str,
) -> Result<Response, AppError> {
    let (parts, body) = req.into_parts();
    let url = format!("http://{upstream}{path_and_query}");
    let mut headers = parts.headers;
    sanitize_request_headers(&mut headers);
    let basic = basic_auth(state.db.setting("desktop_basic_user", "selkies"), access_token);
    if let Ok(value) = basic.parse() {
        headers.insert(header::AUTHORIZATION, value);
    }
    let stream = body.into_data_stream();
    let body = reqwest::Body::wrap_stream(stream);
    let response = state
        .gateway_http
        .request(parts.method, &url)
        .headers(headers)
        .header("x-forwarded-proto", "https")
        .body(body)
        .send()
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, upstream = %upstream, "gateway upstream request failed");
            AppError::BadGateway(format!("desktop is not reachable yet: {e}"))
        })?;
    let status = response.status();
    let mut out_headers = response.headers().clone();
    sanitize_response_headers(&mut out_headers);
    let stream = response.bytes_stream();
    let mut out = Response::new(Body::from_stream(stream));
    *out.status_mut() = status;
    *out.headers_mut() = out_headers;
    Ok(out)
}

async fn proxy_websocket(
    state: AppState,
    socket: WebSocket,
    upstream: String,
    path_and_query: String,
    basic_auth: String,
    instance_id: String,
    protocols: Vec<String>,
) -> anyhow::Result<()> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let url = format!("ws://{upstream}{path_and_query}");
    let mut request = url.into_client_request()?;
    if let Ok(value) = basic_auth.parse() {
        request.headers_mut().insert(header::AUTHORIZATION, value);
    }
    if !protocols.is_empty() {
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            protocols.join(", ").parse()?,
        );
    }
    let (upstream, _) = tokio_tungstenite::connect_async(request).await?;
    state.activity.begin(&instance_id).await;
    state.db.touch_instance(&instance_id).ok();
    let (mut up_tx, mut up_rx) = upstream.split();
    let (mut cl_tx, mut cl_rx) = socket.split();
    let c2u = async {
        while let Some(Ok(msg)) = cl_rx.next().await {
            if let Some(msg) = ax_to_tungstenite(msg) {
                if up_tx.send(msg).await.is_err() {
                    break;
                }
            }
        }
    };
    let u2c = async {
        while let Some(Ok(msg)) = up_rx.next().await {
            if let Some(msg) = tungstenite_to_ax(msg) {
                if cl_tx.send(msg).await.is_err() {
                    break;
                }
            }
        }
    };
    tokio::join!(c2u, u2c);
    state.activity.end(&instance_id).await;
    state.db.touch_instance(&instance_id).ok();
    Ok(())
}

fn basic_auth(user: String, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

fn valid_instance_id(value: &str) -> bool {
    value.len() >= 8
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn ax_to_tungstenite(msg: AxMessage) -> Option<TMessage> {
    match msg {
        AxMessage::Text(text) => Some(TMessage::Text(text.to_string().into())),
        AxMessage::Binary(data) => Some(TMessage::Binary(data)),
        AxMessage::Ping(data) => Some(TMessage::Ping(data)),
        AxMessage::Pong(data) => Some(TMessage::Pong(data)),
        AxMessage::Close(frame) => Some(TMessage::Close(frame.map(|f| {
            tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from(
                    f.code,
                ),
                reason: f.reason.to_string().into(),
            }
        }))),
    }
}

fn tungstenite_to_ax(msg: TMessage) -> Option<AxMessage> {
    match msg {
        TMessage::Text(text) => Some(AxMessage::Text(text.to_string().into())),
        TMessage::Binary(data) => Some(AxMessage::Binary(data)),
        TMessage::Ping(data) => Some(AxMessage::Ping(data)),
        TMessage::Pong(data) => Some(AxMessage::Pong(data)),
        TMessage::Close(frame) => Some(AxMessage::Close(frame.map(|f| {
            axum::extract::ws::CloseFrame {
                code: u16::from(f.code),
                reason: f.reason.to_string().into(),
            }
        }))),
        TMessage::Frame(_) => None,
    }
}

fn sanitize_request_headers(headers: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
}

fn sanitize_response_headers(headers: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
}

fn ticket_from_query(query: Option<&str>) -> Option<(String, Option<String>)> {
    let query = query?;
    let mut ticket = None;
    let mut rest = Vec::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "ticket" {
            ticket = Some(value.into_owned());
        } else {
            rest.push(format!(
                "{}={}",
                url::form_urlencoded::byte_serialize(key.as_bytes()).collect::<String>(),
                url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>()
            ));
        }
    }
    let ticket = ticket?;
    let rest = if rest.is_empty() {
        None
    } else {
        Some(rest.join("&"))
    };
    Some((ticket, rest))
}

// Keep the module's helpers together; route matching is in main.rs.