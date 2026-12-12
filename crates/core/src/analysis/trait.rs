use super::InstallerUpdate;

pub trait Installers {
    fn installers(&self) -> Vec<InstallerUpdate>;
}
