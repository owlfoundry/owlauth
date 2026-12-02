#![forbid(unsafe_code)]

mod control;
mod remote;
mod update;

use std::{error::Error, process::ExitCode};

use clap::{Arg, Command, FromArgMatches, Subcommand};

#[derive(Subcommand)]
enum LocalCommand {
    /// Discover, pin and select a Control endpoint.
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Update this CLI from an `OwlAuth` GitHub Release.
    Update(update::UpdateArgs),
}

#[derive(Subcommand)]
enum ProfileCommand {
    /// Discover an endpoint and save its confirmed identity.
    Add {
        name: String,
        #[arg(long)]
        endpoint: String,
        /// Variable name (defaults to `OWLAUTH_CONTROL_API_KEY`); its value is never stored.
        #[arg(long)]
        credential_env: Option<String>,
        /// Confirm the displayed identity.
        #[arg(long)]
        yes: bool,
    },
    /// List saved profiles.
    List,
    /// Show a profile without reading its credential.
    Inspect { name: Option<String> },
    /// Verify discovery against the saved identity.
    Check { name: Option<String> },
    /// Verify and select a profile as the default.
    Use { name: String },
    /// Replace the pinned identity and select a new credential reference.
    Rebind {
        name: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        credential_env: String,
        /// Confirm the displayed old and new identities.
        #[arg(long)]
        yes: bool,
    },
    /// Remove a saved profile and clear the default if it was selected.
    Remove { name: String },
}

fn command() -> Command {
    control::augment(LocalCommand::augment_subcommands(
        Command::new("owlauth")
            .version(env!("CARGO_PKG_VERSION"))
            .about("OwlAuth v1 Control CLI")
            .arg_required_else_help(true)
            .subcommand_required(true)
            .arg(
                Arg::new("profile")
                    .long("profile")
                    .value_name("NAME")
                    .global(true)
                    .help("Saved endpoint profile used by remote commands"),
            ),
    ))
}

fn run() -> Result<(), Box<dyn Error>> {
    let matches = command().get_matches();
    let profile = matches.get_one::<String>("profile").map(String::as_str);
    match matches.subcommand_name() {
        Some("profile" | "update") => match LocalCommand::from_arg_matches(&matches)? {
            LocalCommand::Profile { command } => command.run(profile)?,
            LocalCommand::Update(args) => update::run(&args)?,
        },
        _ => control::run(&matches, profile)?,
    }
    Ok(())
}

impl ProfileCommand {
    fn run(self, profile: Option<&str>) -> Result<(), remote::RemoteError> {
        match self {
            Self::Add {
                name,
                endpoint,
                credential_env,
                yes,
            } => remote::add_profile(&name, &endpoint, credential_env.as_deref(), yes),
            Self::List => remote::list_profiles(),
            Self::Inspect { name } => remote::inspect_profile(name.as_deref().or(profile)),
            Self::Check { name } => remote::check_profile(name.as_deref().or(profile)),
            Self::Use { name } => remote::use_profile(&name),
            Self::Rebind {
                name,
                endpoint,
                credential_env,
                yes,
            } => remote::rebind_profile(&name, &endpoint, &credential_env, yes),
            Self::Remove { name } => remote::remove_profile(&name),
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("owlauth: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod test_http;
