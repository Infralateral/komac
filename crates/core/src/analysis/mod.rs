mod analyzer;
pub(crate) mod extensions;
mod font_info;
mod installer_update;
pub(crate) mod installers;
mod pe_info;
mod r#trait;

pub use analyzer::Analyzer;
pub use font_info::FontInfo;
pub(crate) use installer_update::InstallerExt;
pub use installer_update::{InstallerUpdate, Optional};
pub use installers::{
    font::FontAnalysis,
    zip::{MatchedInstaller, Zip},
};
pub use pe_info::PeInfo;
pub use r#trait::Installers;
