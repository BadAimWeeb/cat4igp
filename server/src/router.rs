pub(crate) mod operator;

use axum::{
    Json, Router, extract::{Request, State}, http::{HeaderValue, StatusCode, header},
    middleware::Next, response::{IntoResponse, Response}, routing::{get, post},
};
use std::{sync::{Arc, Mutex}, time::Duration};
use tokio::sync::{mpsc::error::TrySendError, watch};

const READINESS_TIMEOUT: Duration = Duration::from_secs(1);
type ReadinessProbe = watch::Receiver<Option<bool>>;

#[derive(Clone)]
struct Readiness {
    jobs: crate::DatabaseSender,
    listening: watch::Receiver<bool>,
    pending: Arc<Mutex<Option<ReadinessProbe>>>,
}

impl Readiness {
    fn listening(&self) -> bool {
        self.listening.has_changed().is_ok() && *self.listening.borrow()
    }

    fn probe(&self) -> Result<ReadinessProbe, &'static str> {
        let mut pending = self.pending.lock().unwrap();
        if let Some(probe) = pending.as_ref().filter(|probe| probe.has_changed().is_ok()) {
            return Ok(probe.clone());
        }
        // At most one probe takes a queue slot, including after HTTP waiters time out.
        let (reply, probe) = watch::channel(None);
        self.jobs.try_send(crate::DatabaseJob::Readiness(reply)).map_err(|error| match error {
            TrySendError::Full(_) => "queue_full",
            TrySendError::Closed(_) => "worker_unavailable",
        })?;
        *pending = Some(probe.clone());
        Ok(probe)
    }

    async fn check(&self) -> Result<(), &'static str> {
        if !self.listening() {
            return Err("not_listening");
        }
        let mut probe = self.probe()?;
        let result = tokio::time::timeout(READINESS_TIMEOUT, probe.wait_for(Option::is_some)).await;
        match result {
            Err(_) => Err("deadline"),
            Ok(Err(_)) => Err("worker_unavailable"),
            Ok(Ok(readable)) if *readable != Some(true) => Err("database_error"),
            Ok(Ok(_)) if !self.listening() => Err("not_listening"),
            Ok(Ok(_)) => Ok(()),
        }
    }
}

pub(super) fn readiness_router(jobs: crate::DatabaseSender, listening: watch::Receiver<bool>) -> Router {
    Router::new().route("/readyz", get(readiness)).with_state(Readiness {
        jobs, listening, pending: Arc::default(),
    })
}

#[derive(serde::Serialize)]
struct ReadinessStatus {
    ready: bool,
    reason: Option<&'static str>,
    #[serde(flatten)]
    queue: crate::DatabaseQueueSnapshot,
}

async fn readiness(State(state): State<Readiness>) -> Response {
    let reason = state.check().await.err();
    let ready = reason.is_none();
    let status = if ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    let mut response = (status, Json(ReadinessStatus { ready, reason, queue: state.jobs.snapshot() })).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if !ready {
        response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

pub(crate) async fn make_router(
    jobs: crate::DatabaseSender,
    listening: watch::Receiver<bool>,
    inventory_events: tokio::sync::watch::Receiver<()>,
    enrollment_endpoints: tokio::sync::watch::Receiver<Vec<String>>,
) -> Result<Router, Box<dyn std::error::Error>> {
    use tower_http::services::{ServeDir, ServeFile};
    let web = if let Some(path) = std::env::var_os("WEB_ROOT") {
        let path = std::path::PathBuf::from(path);
        let index = path.join("index.html");
        if !index.is_file() || !path.join("assets").is_dir() {
            return Err("WEB_ROOT must contain the built frontend index.html and assets directory".into());
        }
        Router::new().route_service("/", ServeFile::new(index))
            .nest_service("/assets", ServeDir::new(path.join("assets")).append_index_html_on_directories(false))
    } else {
        Router::new().route("/", axum::routing::get(|| async {
            "CAT4IGP Controller Server - https://github.com/BadAimWeeb/cat4igp"
        }))
    };
    Ok(web.merge(readiness_router(jobs.clone(), listening)).nest(
            "/admin",
            crate::admin::router(jobs.clone(), inventory_events, enrollment_endpoints)
                .await
                .map_err(|e| -> Box<dyn std::error::Error> { e })?,
        )
        .nest("/operator", make_router_operator(jobs).await?))
}

pub(crate) async fn auth_middleware_operator(request: Request, next: Next) -> Response {
    let token_option: Option<&str> =
        if let Some(auth_header) = request.headers().get("Authorization") {
            if let Ok(token_str) = auth_header.to_str() {
                Some(token_str)
            } else {
                None
            }
        } else {
            None
        };

    if let Some(token) = token_option {
        let operator_key = std::env::var("OPERATOR_AUTH_KEY").unwrap_or_default();
        if operator_key.is_empty() {
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body("Unauthorized: Please set OPERATOR_AUTH_KEY environment variable".into())
                .unwrap()
        } else if token == operator_key {
            next.run(request).await
        } else {
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body("Unauthorized".into())
                .unwrap()
        }
    } else {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body("Unauthorized".into())
            .unwrap()
    }
}

async fn make_router_operator(
    jobs: crate::DatabaseSender,
) -> Result<Router, Box<dyn std::error::Error>> {
    Ok(Router::new()
        .route("/create_invite", post(operator::create_invite))
        .layer(axum::middleware::from_fn(auth_middleware_operator))
        .with_state(jobs))
}
