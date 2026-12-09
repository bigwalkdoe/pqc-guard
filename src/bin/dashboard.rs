use std::net::SocketAddr;

use clap::Parser;
use pqc_guard::dashboard::{self, AppState, Storage};

#[derive(Parser)]
#[command(
    name = "pqc-guard-dashboard",
    version,
    about = "Org-wide pqc-guard drift dashboard"
)]
struct Cli {
    #[arg(long, default_value = "0.0.0.0:8080")]
    bind: String,
    #[arg(long, default_value = "./pqc-guard.db")]
    db: String,
    #[arg(long, env = "PQC_DASHBOARD_TOKEN")]
    token: Option<String>,
    #[arg(long, env = "PQC_DASHBOARD_WEBHOOK")]
    webhook_url: Option<String>,
    #[arg(long)]
    token_file: Option<String>,
    #[arg(long)]
    audit_log: Option<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let storage = Storage::open(&cli.db).expect("failed to open database");
    let token = cli.token.or_else(|| {
        cli.token_file
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
    });
    let state = AppState {
        storage: std::sync::Arc::new(storage),
        token,
        webhook_url: cli.webhook_url,
        audit_log: cli.audit_log.clone(),
        rate: std::sync::Arc::new(std::sync::Mutex::new((0, std::time::Instant::now()))),
    };
    let app = dashboard::api::router(state);
    let addr: SocketAddr = cli.bind.parse().expect("invalid bind address");
    println!("pqc-guard-dashboard listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind failed");
    axum::serve(listener, app).await.expect("server error");
}
