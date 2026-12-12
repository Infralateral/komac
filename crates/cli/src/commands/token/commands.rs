use clap::Subcommand;

use crate::commands::token::{remove::RemoveToken, update::UpdateToken};

#[derive(Subcommand)]
pub enum TokenCommands {
    Update(UpdateToken),
    Remove(RemoveToken),
}
