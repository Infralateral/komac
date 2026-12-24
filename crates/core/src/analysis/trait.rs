use super::InstallerAnalysis;

pub trait Installers {
    fn installers(&self) -> Vec<InstallerAnalysis>;
}
