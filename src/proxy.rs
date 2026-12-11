use crate::auth::{decode_claims, desktop_cookie};
use crate::db::Db;
use crate::models::InstanceRecord;
use crate::state::ActivityTracker;
use axum::body::Body;
use axum::extract::ws::{Message as AxMessage, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as TMessage;

#[derive(Clone)]
struct ProxyCtx {
    instance_id: String,
    upstream: String,
    basic_auth: String,
    secret: Arc<Vec<u8>>,
    db: Db,
    activity: Arc<ActivityTracker>,
    http: reqwest::Client,
}

struct ProxyEntry {
    handle: axum_server::Handle,
}

pub struct ProxyManager {
    entries: Mutex<HashMap<String, ProxyEntry>>,
}

impl Default for ProxyManager {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl ProxyManager {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn ensure(
        &self,
        rec: &InstanceRecord,
        tls: axum_server::tls_rustls::RustlsConfig,
        secret: Arc<Vec<u8>>,
        db: Db,
        activity: Arc<ActivityTracker>,
        bind: &str,
        host_port: u16,
    ) -> anyhow::Result<()> {
        {
            let entries = self.entries.lock().await;
            if entries.contains_key(&rec.id) {
                return Ok(());
            }
        }
        let upstream = rec
            .upstream
            .clone()
            .ok_or_else(|| anyhow::anyhow!("instance has no upstream address"))?;
        let user = db.setting("desktop_basic_user", "selkies");
        let basic_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{}", rec.access_token))
        );
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        let ctx = ProxyCtx {
            instance_id: rec.id.clone(),
            upstream,
            basic_auth,
            secret,
            db,
            activity,
            http,
        };
        let router = Router::new().fallback(any(proxy_handler)).with_state(ctx);
        let addr: SocketAddr = format!("{bind}:{host_port}")
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid proxy bind address: {e}"))?;
        let handle = axum_server::Handle::new();
        let handle2 = handle.clone();
        let instance_name = rec.container_name.clone();
        tokio::spawn(async move {
            if let Err(e) = axum_server::bind_rustls(addr, tls)
                .handle(handle2)
                .serve(router.into_make_service())
                .await
            {
                tracing::error!(error = %e, instance = %instance_name, "desktop proxy stopped");
            }
        });
        let mut entries = self.entries.lock().await;
        entries.insert(rec.id.clone(), ProxyEntry { handle });
        tracing::info!(instance = %rec.id, port = host_port, "desktop TLS proxy started");
        Ok(())
    }

    pub async fn stop(&self, instance_id: &str) {
        let mut entries = self.entries.lock().await;
        if let Some(entry) = entries.remove(instance_id) {
            entry.handle.graceful_shutdown(Some(Duration::from_secs(2)));
            tracing::info!(instance = %instance_id, "desktop TLS proxy stopped");
        }
    }

    pub async fn stop_all(&self) {
        let mut entries = self.entries.lock().await;
        for (_, entry) in entries.drain() {
            entry.handle.graceful_shutdown(Some(Duration::from_millis(500)));
        }
    }
}

async fn proxy_handler(
    State(ctx): State<ProxyCtx>,
    mut req: Request<Body>,
) -> Response {
    let headers = req.headers().clone();
    let decoded_cookie = crate::auth::cookie_value(&headers, "sc_desktop")
        .and_then(|token| decode_claims(&token, &ctx.secret).ok())
        .filter(|c| c.kind == "desktop" && c.ins.as_deref() == Some(ctx.instance_id.as_str()));

    let authenticated = decoded_cookie.is_some();
    if !authenticated {
        if let Some((ticket, without)) = ticket_from_query(req.uri().query()) {
            match decode_claims(&ticket, &ctx.secret) {
                Ok(claims)
                    if claims.kind == "desktop"
                        && claims.ins.as_deref() == Some(ctx.instance_id.as_str()) =>
                {
                    let location = match without {
                        Some(q) => format!("{}?{}", req.uri().path(), q),
                        None => req.uri().path().to_string(),
                    };
                    return Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, location)
                        .header(header::SET_COOKIE, desktop_cookie(&ticket, 12 * 3600))
                        .body(Body::empty())
                        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
                }
                _ => {}
            }
        }
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from(r##"<!doctype html><meta charset=utf-8><title>Selkies Cloud</title><body style="font-family:system-ui;background:#0b1020;color:#dbe4ff;display:grid;place-items:center;height:100vh"><div style="text-align:center"><h2>Desktop access ticket required</h2><p>Open this desktop again from the Selkies Cloud console.</p></div>"##))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let _ = ctx.db.touch_instance(&ctx.instance_id);
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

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
        match <WebSocketUpgrade as axum::extract::FromRequestParts<ProxyCtx>>::from_request_parts(
            &mut parts,
            &ctx,
        )
        .await
        {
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
                let ctx2 = ctx.clone();
                return ws
                    .on_upgrade(move |socket| async move {
                        if let Err(e) = proxy_websocket(ctx2, socket, path, protocols).await {
                            tracing::debug!(error = %e, "desktop websocket closed");
                        }
                    })
                    .into_response();
            }
            Err(e) => {
                tracing::debug!(error = %e, "websocket upgrade rejected; falling back to HTTP");
                req = Request::from_parts(parts, body);
            }
        }
    }

    forward_http(ctx, req, path).await
}

async fn forward_http(ctx: ProxyCtx, req: Request<Body>, path: String) -> Response {
    let (parts, body) = req.into_parts();
    let url = format!("http://{}{}", ctx.upstream, path);
    let mut headers = parts.headers;
    sanitize_request_headers(&mut headers);
    if let Ok(value) = ctx.basic_auth.parse() {
        headers.insert(header::AUTHORIZATION, value);
    }
    let stream = body.into_data_stream();
    let body = reqwest::Body::wrap_stream(stream);
    let mut builder = ctx
        .http
        .request(parts.method, &url)
        .headers(headers)
        .body(body);
    if let Some(host) = parts.uri.host() {
        builder = builder.header("x-forwarded-host", host);
    }
    builder = builder.header("x-forwarded-proto", "https");
    match builder.send().await {
        Ok(resp) => {
            let status = resp.status();
            let mut out_headers = resp.headers().clone();
            sanitize_response_headers(&mut out_headers);
            let stream = resp.bytes_stream();
            let mut response = Response::new(Body::from_stream(stream));
            *response.status_mut() = status;
            *response.headers_mut() = out_headers;
            response
        }
        Err(e) => {
            tracing::warn!(error = %e, upstream = %ctx.upstream, "desktop proxy upstream request failed");
            Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from(format!("Desktop is not reachable yet: {e}")))
            .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response()),
        }
    }
}

async fn proxy_websocket(
    ctx: ProxyCtx,
    socket: WebSocket,
    path: String,
    protocols: Vec<String>,
) -> anyhow::Result<()> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let url = format!("ws://{}{}", ctx.upstream, path);
    let mut request = url.into_client_request()?;
    if let Ok(value) = ctx.basic_auth.parse() {
        request.headers_mut().insert(header::AUTHORIZATION, value);
    }
    if !protocols.is_empty() {
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            protocols.join(", ").parse()?,
        );
    }
    let (upstream, _) = tokio_tungstenite::connect_async(request).await?;
    ctx.activity.begin(&ctx.instance_id).await;
    ctx.db.touch_instance(&ctx.instance_id).ok();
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
    ctx.activity.end(&ctx.instance_id).await;
    ctx.db.touch_instance(&ctx.instance_id).ok();
    Ok(())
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