pub mod analyze;
pub mod cleanup;
pub mod complete;
pub mod format;
pub mod list_versions;
pub mod move_package;
pub mod new_locale;
pub mod new_version;
pub mod remove_dead_versions;
pub mod remove_version;
pub mod show_version;
pub mod submit;
pub mod sync_fork;
pub mod token;
pub mod update_version;
pub mod utils;

use std::{cell::LazyCell, future::Future, pin::Pin};

use analyze::Analyze;
use clap::Subcommand;
use cleanup::Cleanup;
use complete::Complete;
use format::Format;
use list_versions::ListVersions;
use move_package::MovePackage;
use new_locale::NewLocale;
use new_version::NewVersion;
use remove_dead_versions::RemoveDeadVersions;
use remove_version::RemoveVersion;
use show_version::ShowVersion;
use submit::Submit;
use sync_fork::SyncFork;
use token::commands::TokenCommands;
use tokio::runtime::Runtime;
use update_version::UpdateVersion;

use crate::i18n::fl;

// Keep descriptions and aliases on the variants so root help does not need to build every argument.
#[derive(Subcommand)]
#[command(defer = true)]
pub enum Commands {
    #[command(about = fl!("command-new"))]
    New(Box<NewVersion>), // Comparatively large so boxed to store on the heap
    /// Create a new locale manifest for an existing package version
    #[command(visible_alias = "add-locale")]
    NewLocale(Box<NewLocale>), // Comparatively large so boxed to store on the heap
    #[command(about = fl!("command-update"))]
    Update(Box<UpdateVersion>), // Comparatively large so boxed to store on the heap
    #[command(about = fl!("command-remove"), long_about = fl!("command-remove", "long"))]
    Remove(RemoveVersion),
    /// Move all versions to a new package identifier
    ///
    /// Creates two independent pull requests per version: one adding the new identifier,
    /// and one removing the old identifier.
    #[command(hide = true)]
    Move(MovePackage),
    #[command(about = fl!("command-cleanup"), visible_alias = "clean")]
    Cleanup(Cleanup),
    #[command(subcommand)]
    Token(TokenCommands),
    #[command(about = fl!("command-list"), visible_alias = "list-versions")]
    List(ListVersions),
    #[command(about = fl!("command-show"))]
    Show(ShowVersion),
    #[command(about = fl!("command-sync"), visible_aliases = ["sync-fork", "merge-upstream"])]
    Sync(SyncFork),
    #[command(about = fl!("command-complete"), long_about = fl!("command-complete", "long"), visible_alias = "autocomplete")]
    Complete(Complete),
    /// Format `WinGet` manifests using Komac's canonical style
    #[command(visible_alias = "fmt")]
    Format(Format),
    #[command(about = fl!("command-analyze"), visible_alias = "analyse")]
    Analyze(Analyze),
    #[command(alias = "rdv", hide = true)]
    RemoveDeadVersions(RemoveDeadVersions),
    Submit(Submit),
}

impl Commands {
    pub fn run(self, runtime: &LazyCell<Runtime>) -> color_eyre::Result<()> {
        let command: Pin<Box<dyn Future<Output = color_eyre::Result<()>>>> = match self {
            Self::New(new_version) => Box::pin(new_version.run()),
            Self::NewLocale(new_locale) => Box::pin(new_locale.run()),
            Self::Update(update_version) => Box::pin(update_version.run()),
            Self::Cleanup(cleanup) => Box::pin(cleanup.run()),
            Self::Remove(remove_version) => Box::pin(remove_version.run()),
            Self::Move(move_package) => Box::pin(move_package.run()),
            Self::Token(command) => match command {
                TokenCommands::Remove(remove_token) => return remove_token.run(),
                TokenCommands::Update(update_token) => Box::pin(update_token.run()),
            },
            Self::List(list_versions) => Box::pin(list_versions.run()),
            Self::Show(show_version) => Box::pin(show_version.run()),
            Self::Sync(sync_fork) => Box::pin(sync_fork.run()),
            Self::Complete(complete) => return complete.run(),
            Self::Format(format) => return format.run(),
            Self::Analyze(analyse) => return analyse.run(),
            Self::RemoveDeadVersions(remove_dead_versions) => Box::pin(remove_dead_versions.run()),
            Self::Submit(submit) => Box::pin(submit.run()),
        };
        runtime.block_on(command)
    }
}
