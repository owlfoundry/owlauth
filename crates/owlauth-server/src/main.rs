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
    match arguments.as_slice() {
        [] => {}
        [flag, plane] if flag == "--openapi" => {
            println!("{}", owlauth_types::export::to_pretty_json(plane.parse()?)?);
            return Ok(());
        }
        _ => return Err("usage: owlauth-server [--openapi <runtime|server|control>]".into()),
    }
    tracing_subscriber::fmt()
        // Module filters are operator-controlled; the server does not log raw SQL causes.
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("owlauth_server=info")))
        .json()
        .with_current_span(true)
        .with_span_list(true)
        .try_init()?;
    Box::pin(owlauth_server::run_from_env()).await
}
