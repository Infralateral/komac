use std::str::FromStr;

use winget_types::{
    DefaultLocaleManifest, InstallerManifest, LocaleManifest, Manifest as WingetManifest,
    ManifestType, PackageIdentifier, PackageVersion, VersionManifest, utils::GenericManifest,
};

pub enum Manifest {
    Installer(InstallerManifest),
    DefaultLocale(DefaultLocaleManifest),
    Locale(LocaleManifest),
    Version(VersionManifest),
}

impl FromStr for Manifest {
    type Err = serde_saphyr::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::from_yaml(input, Self::parse_type(input)?)
    }
}

impl Manifest {
    #[inline(never)]
    pub(crate) fn parse_installer(input: &str) -> Result<InstallerManifest, serde_saphyr::Error> {
        serde_saphyr::from_str(input)
    }

    pub fn parse_type(input: &str) -> Result<ManifestType, serde_saphyr::Error> {
        serde_saphyr::from_str::<GenericManifest>(input).map(|manifest| manifest.r#type)
    }

    /// Keep the typed YAML readers in core alongside the GitHub manifest readers.
    pub fn from_yaml(input: &str, kind: ManifestType) -> Result<Self, serde_saphyr::Error> {
        match kind {
            ManifestType::Installer => Self::parse_installer(input).map(Self::Installer),
            ManifestType::DefaultLocale => serde_saphyr::from_str(input).map(Self::DefaultLocale),
            ManifestType::Locale => serde_saphyr::from_str(input).map(Self::Locale),
            ManifestType::Version => serde_saphyr::from_str(input).map(Self::Version),
            _ => Err(serde::de::Error::custom("unsupported manifest type")),
        }
    }

    /// Returns the package identifier.
    #[must_use]
    pub fn package_identifier(&self) -> &PackageIdentifier {
        match self {
            Self::Installer(installer) => installer.package_identifier(),
            Self::DefaultLocale(default_locale) => default_locale.package_identifier(),
            Self::Locale(locale) => locale.package_identifier(),
            Self::Version(version) => version.package_identifier(),
        }
    }

    /// Returns the package version.
    #[must_use]
    pub fn package_version(&self) -> &PackageVersion {
        match self {
            Self::Installer(installer) => installer.package_version(),
            Self::DefaultLocale(default_locale) => default_locale.package_version(),
            Self::Locale(locale) => locale.package_version(),
            Self::Version(version) => version.package_version(),
        }
    }
}
