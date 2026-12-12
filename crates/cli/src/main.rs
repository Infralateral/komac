#[cfg(all(feature = "openssl", feature = "rustls"))]
compile_error!("`openssl` and `rustls` are mutually exclusive. Please enable only one.");

mod commands;
mod download_progress;
mod editor;
mod environment;
mod field_name;
mod github;
mod i18n;
mod manifest_output;
mod prompts;
mod terminal;
mod token;
mod update_notifier;

use std::{
    cell::LazyCell,
    io::{IsTerminal, stderr},
};

use clap::{
    Parser,
    builder::styling::{AnsiColor, Effects, Styles},
};
use color_eyre::eyre::Result;
use commands::Commands;
use github::Repository;
use komac_core::{analysis, build_info, download, http_headers, manifests, traits};
use token::TokenManager;
use tokio::runtime::Runtime;
use tracing::{Level, metadata::LevelFilter};
use tracing_indicatif::IndicatifLayer;
use tracing_subscriber::{
    filter, fmt::writer::EitherWriter, layer::SubscriberExt, util::SubscriberInitExt,
};
use update_notifier::UpdateNotifier;

use crate::i18n::fl;

// Parallel YAML formatting contends on musl's allocator across worker threads.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const KOMAC_NAME: &str = env!("CARGO_BIN_NAME");

fn main() -> Result<()> {
    color_eyre::config::HookBuilder::default()
        .display_env_section(false)
        .install()?;

    setup_logging();

    let cli = Cli::parse();

    github::set_upstream(cli.repository);

    // Only network commands and background update checks need Tokio workers.
    let runtime: LazyCell<Runtime> =
        LazyCell::new(|| Runtime::new().expect("failed to start Tokio runtime"));
    let update_notifier = UpdateNotifier::start(&cli.command, &runtime);

    cli.command.run(&runtime).map_err(github::localize_error)?;

    TokenManager::unset_default_store();

    if let Some(notifier) = update_notifier {
        runtime.block_on(notifier.finish());
    }

    Ok(())
}

fn setup_logging() {
    // Redirected logs never display progress bars.
    let indicatif_layer = stderr().is_terminal().then(IndicatifLayer::new);
    let progress_writer = indicatif_layer
        .as_ref()
        .map(IndicatifLayer::get_stderr_writer);
    let targets = std::env::var("RUST_LOG")
        .ok()
        .and_then(|directives| directives.parse::<filter::Targets>().ok())
        .unwrap_or_else(|| {
            filter::Targets::new()
                .with_default(LevelFilter::INFO)
                .with_target(KOMAC_NAME, Level::TRACE)
                .with_target("komac_core", Level::TRACE)
                // The translation loader logs the detected language at info level.
                .with_target("i18n_embed", Level::WARN)
        });

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(move || match &progress_writer {
                    Some(writer) => EitherWriter::A(writer.clone()),
                    None => EitherWriter::B(stderr()),
                })
                .with_target(cfg!(debug_assertions))
                .without_time(),
        )
        .with(indicatif_layer)
        .with(targets)
        .init();
}

const STYLES: Styles = Styles::styled()
    .header(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .usage(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .literal(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .placeholder(AnsiColor::Cyan.on_default());

#[derive(Parser)]
#[command(
    name = KOMAC_NAME,
    author,
    version = build_info::DISPLAY_VERSION,
    about = fl!("command-komac"),
    long_about = None,
    disable_version_flag = true,
    styles = STYLES,
)]
struct Cli {
    #[arg(short = 'v', short_alias = 'V', long, action = clap::builder::ArgAction::Version)]
    version: (),
    #[arg(
        long,
        global = true,
        env = "KOMAC_REPOSITORY",
        value_name = "OWNER/NAME",
        default_value_t = Repository::WINGET_PKGS,
        value_parser = github::parse_repository,
        help = fl!("arg-repository"),
        long_help = fl!("arg-repository", "long"),
    )]
    repository: Repository,
    #[command(subcommand)]
    command: Commands,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::Cli;
    use crate::traits::AsciiExt;

    #[test]
    fn deferred_commands_preserve_completion_metadata() {
        let mut command = Cli::command();
        command.build();
        let help = command.find_subcommand("help").unwrap();
        let token = help.find_subcommand("token").unwrap();
        assert!(token.find_subcommand("remove").is_some());
        assert!(token.find_subcommand("update").is_some());
        assert!(help.find_subcommand("move").unwrap().get_about().is_some());
    }

    #[test]
    fn github_token_env_values_are_hidden_in_help() {
        fn assert_github_token_env_is_hidden(command: &clap::Command) {
            for arg in command.get_arguments() {
                if arg
                    .get_env()
                    .is_some_and(|env| env.contains_ignore_ascii_case("TOKEN"))
                {
                    assert!(
                        arg.is_hide_env_values_set(),
                        "command {:?} arg {:?} exposes token values in help",
                        command.get_name(),
                        arg.get_id()
                    );
                }
            }

            for subcommand in command.get_subcommands() {
                assert_github_token_env_is_hidden(subcommand);
            }
        }

        let mut command = Cli::command();
        command.build();
        assert_github_token_env_is_hidden(&command);
    }
}
