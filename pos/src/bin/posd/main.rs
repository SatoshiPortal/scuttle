use std::path::PathBuf;
use std::process;

use anyhow::Context;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use pos::config::Config;


#[derive(Parser)]
#[command(name = "posd", version, about = "A point-of-sale and Lightning address service for Ark wallets")]
struct Cli {
	/// The config file. `POSD__` environment variables override it.
	#[arg(long, short = 'C', global = true, env = "POSD_CONFIG")]
	config: Option<PathBuf>,
	#[command(subcommand)]
	command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
	/// Runs the service.
	Start,
	/// Checks the config and prints it.
	CheckConfig,
	/// Prints the OpenAPI document of the HTTP API.
	Openapi,
}

#[tokio::main]
async fn main() {
	tracing_subscriber::fmt()
		.with_env_filter(EnvFilter::try_from_default_env()
			.unwrap_or_else(|_| EnvFilter::new("info,tokio_postgres=warn")))
		.init();
	if let Err(e) = inner_main().await {
		eprintln!("An error occurred: {}", e);
		eprintln!();
		eprintln!("{:?}", e);
		process::exit(1);
	}
}

async fn inner_main() -> anyhow::Result<()> {
	let cli = Cli::parse();
	if let Command::Openapi = cli.command {
		println!("{}", pos::api::openapi_json());
		return Ok(());
	}
	let cfg = Config::load(cli.config.as_deref())?;
	match cli.command {
		Command::CheckConfig => {
			println!("{}", serde_json::to_string_pretty(&cfg)?);
			Ok(())
		},
		Command::Start => start(cfg).await,
		Command::Openapi => unreachable!("handled without a config"),
	}
}

async fn start(cfg: Config) -> anyhow::Result<()> {
	let listen = cfg.http.listen;
	let app = pos::App::new(cfg).await?;
	let shutdown = app.shutdown.clone();
	tokio::spawn(pos::watcher::run(app.clone()));

	let listener = tokio::net::TcpListener::bind(listen).await
		.with_context(|| format!("failed to listen on {}", listen))?;
	tracing::info!("posd listening on {}", listen);
	axum::serve(listener, pos::api::router(app))
		.with_graceful_shutdown(shutdown_signal(shutdown))
		.await?;
	Ok(())
}

async fn shutdown_signal(shutdown: tokio::sync::watch::Sender<bool>) {
	let ctrl_c = async {
		let _ = tokio::signal::ctrl_c().await;
	};
	#[cfg(unix)]
	let terminate = async {
		match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
			Ok(mut sig) => {
				sig.recv().await;
			},
			Err(e) => {
				tracing::error!("failed to install SIGTERM handler: {}", e);
				std::future::pending::<()>().await;
			},
		}
	};
	#[cfg(not(unix))]
	let terminate = std::future::pending::<()>();
	tokio::select! {
		_ = ctrl_c => {},
		_ = terminate => {},
	}
	let _ = shutdown.send(true);
}
