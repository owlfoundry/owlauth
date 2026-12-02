use std::{env, error::Error, process::ExitCode};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Do not print chained SQL, network, or provider causes.
            eprintln!("OwlAuth: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
    let arguments: Vec<_> = env::args().skip(1).collect();
    let mode = match arguments.as_slice() {
        [] => Mode::Serve,
        [flag, plane] if flag == "--openapi" => {
            println!("{}", owlauth_types::export::to_pretty_json(plane.parse()?)?);
            return Ok(());
        }
        [cmd, sub] if cmd == "maintenance" && sub == "prune" => {
            Mode::Prune(owlauth_server::PruneOptions::default())
        }
        [cmd, sub, flag, value]
            if cmd == "maintenance" && sub == "prune" && flag == "--batch-size" =>
        {
            Mode::Prune(owlauth_server::PruneOptions {
                batch_size: value.parse().map_err(|_| "invalid --batch-size value")?,
            })
        }
        _ => {
            return Err(
                "usage: owlauth-server [--openapi <runtime|server|control> | maintenance prune [--batch-size <N>]]"
                    .into(),
            );
        }
    };
    tracing_subscriber::fmt()
        // Module filters are operator-controlled; the server does not log raw SQL causes.
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("owlauth_server=info")),
        )
        .json()
        .with_current_span(true)
        .with_span_list(true)
        .try_init()?;
    match mode {
        Mode::Serve => Box::pin(owlauth_server::run_from_env()).await,
        Mode::Prune(options) => {
            let report = owlauth_server::run_prune_from_env(options).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}

enum Mode {
    Serve,
    Prune(owlauth_server::PruneOptions),
}
