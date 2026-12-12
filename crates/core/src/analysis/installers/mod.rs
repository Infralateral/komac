mod advanced;
pub mod burn;
mod exe;
pub mod font;
pub mod inno;
mod msi;
pub mod msix_family;
pub mod nsis;
pub mod pe;
mod sfx;
pub mod squirrel;
pub mod utils;
pub(crate) mod zip;

pub use advanced::AdvancedInstaller;
pub use burn::Burn;
pub use exe::Exe;
pub use font::Font;
pub use msi::Msi;
pub use nsis::Nsis;
pub use squirrel::Squirrel;
pub use zip::Zip;

// Share parser code across standalone files, embedded resources and in-memory payloads.
pub(crate) trait ReadSeek: std::io::Read + std::io::Seek {}
impl<R: std::io::Read + std::io::Seek> ReadSeek for R {}
