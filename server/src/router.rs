pub(crate) mod operator;

use axum::{
    Router, extract::Request, http::StatusCode, middleware::Next, response::Response, routing::post,
};

pub(crate) async fn make_router(
    jobs: crate::DatabaseSender,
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
    Ok(web.nest(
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
