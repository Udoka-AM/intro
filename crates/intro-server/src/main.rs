//! `intro-server --config server.toml`: runs an introduction server.
//! Testnet prototype. Spec: SPEC § Operators.

use std::process::ExitCode;
use std::sync::Arc;

use intro_server::{Config, Server, Store, SystemClock};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().collect();
    let path = match args.as_slice() {
        [_, flag, p] if flag == "--config" => p.clone(),
        _ => {
            eprintln!("usage: intro-server --config server.toml");
            return ExitCode::from(2);
        }
    };
    let config = match std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|t| Config::from_toml(&t).map_err(|e| e.to_string()))
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let store = match Store::open(&config.database) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}: {e}", config.database.display());
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(config.listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{}: {e}", config.listen);
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(
        "intro-server {} listening on {} (pow {} bits, {} fetches/h per handle)",
        config.server_id,
        config.listen,
        config.pow_bits,
        config.rate_per_hour
    );
    let server = Arc::new(Server::new(config, store, Arc::new(SystemClock)));
    tokio::select! {
        () = server.serve(listener) => {}
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    ExitCode::SUCCESS
}
