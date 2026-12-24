use std::{fmt::Display, process};

use inquire::{InquireError, MultiSelect, Select, error::InquireResult};
use winget_types::{
    enumset::{EnumSet, EnumSetType},
    installer::UpgradeBehavior,
};

use crate::field_name::Name;

pub mod list;
pub mod text;

pub trait AllItems {
    type Item: Display;

    fn all() -> impl IntoIterator<Item = Self::Item>;
}

impl AllItems for UpgradeBehavior {
    type Item = Self;

    fn all() -> impl IntoIterator<Item = Self::Item> {
        [
            Self::Item::Install,
            Self::Item::UninstallPrevious,
            Self::Item::Deny,
        ]
    }
}

pub fn radio_prompt<T>() -> InquireResult<T>
where
    T: Name + AllItems<Item = T> + Display,
{
    Select::new(
        &format!("{}:", T::name()),
        <T as AllItems>::all().into_iter().collect(),
    )
    .prompt()
    .map_err(handle_inquire_error)
}

pub fn check_prompt<T>() -> InquireResult<EnumSet<T>>
where
    T: Name + EnumSetType + Display,
{
    MultiSelect::new(
        &format!("{}:", T::name()),
        EnumSet::<T>::all().iter().collect(),
    )
    .prompt()
    .map(|items| items.into_iter().collect())
    .map_err(handle_inquire_error)
}

/// Inquire captures Ctrl+C and returns an error. This will instead exit normally if the prompt is
/// interrupted.
pub fn handle_inquire_error(error: InquireError) -> InquireError {
    if matches!(
        error,
        InquireError::OperationCanceled | InquireError::OperationInterrupted
    ) {
        process::exit(0);
    }
    error
}
