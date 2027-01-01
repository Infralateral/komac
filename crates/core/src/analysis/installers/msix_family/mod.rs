pub mod app_installer;
pub mod bundle;
mod utils;

use std::{
    collections::BTreeSet,
    io::{Read, Seek},
};

use color_eyre::eyre::Result;
use quick_xml::{Reader, XmlVersion, events::Event};
use winget_types::{
    BoundedPath, BoundedSet, Sha256String,
    installer::{
        Architecture, Capabilities, Capability, FileExtension, InstallationMetadata, InstallerType,
        MinimumOsVersion, PackageFamilyName, PartialInstaller, Platform, RestrictedCapability,
        UpgradeBehavior,
    },
};
use zip::ZipArchive;

use super::msix_family::utils::{get_install_location, hash_signature, read_manifest};
use crate::{
    analysis::{
        InstallerAnalysis, Installers, extensions::FileExtension as InstallerFileExtension,
    },
    traits::AsciiExt,
};

pub struct Msix {
    appx_manifest: String,
    pub signature_sha256: Sha256String,
    pub manifest: Package,
    package_family_name: PackageFamilyName,
}

const APPX_MANIFEST_XML: &str = "AppxManifest.xml";

const MSIX_MIN_VERSION: MinimumOsVersion = MinimumOsVersion::new(10, 0, 17763, 0);

impl Msix {
    pub fn new<R: Read + Seek>(reader: R) -> Result<Self> {
        let mut zip = ZipArchive::new(reader)?;

        let appx_manifest = read_manifest(&mut zip, APPX_MANIFEST_XML)?;

        let signature_sha256 = hash_signature(&mut zip)?;

        let mut manifest = Package::default();

        let mut reader = Reader::from_str(&appx_manifest);
        let config = reader.config_mut();
        config.expand_empty_elements = true;
        config.trim_text(true);

        loop {
            match reader.read_event()? {
                Event::Start(event) => match event.local_name().into_inner() {
                    "Identity" => {
                        for attribute in event.attributes().flatten() {
                            match attribute.key.into_inner() {
                                "Name" => {
                                    manifest.identity.name = attribute
                                        .normalized_value(XmlVersion::Implicit1_0)?
                                        .into_owned();
                                }
                                "Version" => {
                                    manifest.identity.version = attribute
                                        .normalized_value(XmlVersion::Implicit1_0)?
                                        .into_owned();
                                }
                                "Publisher" => {
                                    manifest.identity.publisher = attribute
                                        .normalized_value(XmlVersion::Implicit1_0)?
                                        .into_owned();
                                }
                                "ProcessorArchitecture" => {
                                    manifest.identity.processor_architecture = attribute
                                        .normalized_value(XmlVersion::Implicit1_0)?
                                        .into_owned();
                                }
                                "ResourceId" => {
                                    manifest.identity.resource_id = attribute
                                        .normalized_value(XmlVersion::Implicit1_0)?
                                        .into_owned();
                                }
                                _ => {}
                            }
                        }
                    }
                    "DisplayName" if event.name().prefix().is_none() => {
                        manifest.properties.display_name = reader
                            .read_text(event.to_end().name())?
                            .xml10_content()
                            .into_owned();
                    }
                    "PublisherDisplayName" => {
                        manifest.properties.publisher_display_name = reader
                            .read_text(event.to_end().name())?
                            .xml10_content()
                            .into_owned();
                    }
                    "TargetDeviceFamily" => {
                        let mut name = None;
                        let mut min_version = None;
                        for attribute in event.attributes().flatten() {
                            if attribute.key.into_inner() == "Name"
                                && let Ok(platform) =
                                    attribute.normalized_value(XmlVersion::Implicit1_0)
                                && let Ok(platform) = platform.parse()
                            {
                                name = Some(platform);
                            } else if attribute.key.into_inner() == "MinVersion"
                                && let Ok(version) =
                                    attribute.normalized_value(XmlVersion::Implicit1_0)
                                && let Ok(version) = version.parse()
                            {
                                min_version = Some(version);
                            }
                        }
                        if let (Some(name), Some(min_version)) = (name, min_version) {
                            manifest
                                .dependencies
                                .target_device_family
                                .insert(TargetDeviceFamily { name, min_version });
                        }
                    }
                    "FileType" => {
                        if let Ok(extension) = FileExtension::new(
                            reader
                                .read_text(event.to_end().name())?
                                .xml10_content()
                                .trim_start_matches('.'),
                        ) {
                            manifest
                                .file_type_association
                                .supported_file_types
                                .insert(extension)?;
                        }
                    }
                    element @ ("Capability" | "DeviceCapability") => {
                        if let Some(attribute) = event
                            .attributes()
                            .flatten()
                            .find(|attribute| attribute.key.into_inner() == "Name")
                            && let Ok(name) = attribute.normalized_value(XmlVersion::Implicit1_0)
                        {
                            // Some restricted names use uap:Capability in AppxManifest.xml.
                            if let Ok(capability) = name.parse::<Capability>() {
                                manifest.capabilities.insert(capability);
                            } else if element == "Capability"
                                && let Ok(capability) = name.parse::<RestrictedCapability>()
                            {
                                manifest.capabilities.insert_restricted(capability);
                            }
                        }
                    }
                    _ => {}
                },
                Event::Eof => break,
                _ => {}
            }
        }

        // MSIX packages without executable code may omit ProcessorArchitecture.
        if manifest.identity.processor_architecture.is_empty() {
            manifest.identity.processor_architecture = Architecture::Neutral.to_string();
        }
        Ok(Self {
            appx_manifest,
            package_family_name: PackageFamilyName::new(
                &manifest.identity.name,
                &manifest.identity.publisher,
            )?,
            signature_sha256,
            manifest,
        })
    }

    pub(super) fn architecture(&self) -> Option<Architecture> {
        self.manifest.identity.processor_architecture.parse().ok()
    }
}

impl Installers for Msix {
    fn installers(&self) -> Vec<InstallerAnalysis> {
        let is_appx = self
            .manifest
            .target_device_families()
            .all(|target_device_family| target_device_family.min_version < MSIX_MIN_VERSION)
            && !self
                .appx_manifest
                .contains_ignore_ascii_case(InstallerFileExtension::Msix.as_str());

        let installer = PartialInstaller {
            platform: self
                .manifest
                .target_device_families()
                .map(|target_device_family| target_device_family.name)
                .collect(),
            minimum_os_version: self
                .manifest
                .target_device_families()
                .find(|target_device_family| target_device_family.is_windows_desktop())
                .map(|target_device_family| target_device_family.min_version)
                .or_else(|| {
                    self.manifest
                        .target_device_families()
                        .map(|target_device_family| target_device_family.min_version)
                        .min()
                }),
            architecture: self.architecture(),
            r#type: if is_appx {
                Some(InstallerType::Appx)
            } else {
                Some(InstallerType::Msix)
            },
            signature_sha256: Some(self.signature_sha256),
            upgrade_behavior: Some(UpgradeBehavior::Install),
            file_extensions: self
                .manifest
                .file_type_association
                .supported_file_types
                .clone(),
            package_family_name: Some(self.package_family_name),
            capabilities: self.manifest.capabilities,
            installation_metadata: InstallationMetadata::new_install_location(
                BoundedPath::new(
                    get_install_location(
                        &self.manifest.identity.name,
                        self.package_family_name.publisher_id(),
                        &self.manifest.identity.version,
                        &self.manifest.identity.processor_architecture,
                        &self.manifest.identity.resource_id,
                    )
                    .as_str(),
                )
                .ok(),
            ),
            ..Default::default()
        };
        vec![installer.into()]
    }
}

/// <https://learn.microsoft.com/uwp/schemas/appxpackage/uapmanifestschema/element-package>
#[derive(Clone, Default)]
pub struct Package {
    identity: Identity,
    properties: Properties,
    dependencies: Dependencies,
    capabilities: Capabilities,
    file_type_association: FileTypeAssociation,
}

impl Package {
    /// Returns an iterator of [`TargetDeviceFamily`].
    #[inline]
    pub fn target_device_families(&self) -> impl Iterator<Item = &TargetDeviceFamily> {
        self.dependencies.target_device_family.iter()
    }
}

/// <https://learn.microsoft.com/uwp/schemas/appxpackage/uapmanifestschema/element-identity>
#[derive(Clone, Default)]
pub struct Identity {
    name: String,
    processor_architecture: String,
    publisher: String,
    version: String,
    resource_id: String,
}

/// <https://learn.microsoft.com/uwp/schemas/appxpackage/uapmanifestschema/element-properties>
#[derive(Clone, Default)]
pub struct Properties {
    display_name: String,
    publisher_display_name: String,
}

/// <https://learn.microsoft.com/uwp/schemas/appxpackage/uapmanifestschema/element-dependencies>
#[derive(Clone, Default)]
pub struct Dependencies {
    target_device_family: BTreeSet<TargetDeviceFamily>,
}

/// <https://learn.microsoft.com/uwp/schemas/appxpackage/uapmanifestschema/element-targetdevicefamily>
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct TargetDeviceFamily {
    name: Platform,
    min_version: MinimumOsVersion,
}

impl TargetDeviceFamily {
    /// Returns `true` if the target device family's name is `Windows.Desktop`.
    #[must_use]
    #[inline]
    pub const fn is_windows_desktop(&self) -> bool {
        matches!(self.name, Platform::WindowsDesktop)
    }
}

/// <https://learn.microsoft.com/uwp/schemas/appxpackage/uapmanifestschema/element-uap-filetypeassociation>
#[derive(Clone, Default)]
pub struct FileTypeAssociation {
    supported_file_types: BoundedSet<FileExtension, 512>,
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use rstest::rstest;

    use super::*;
    use crate::analysis::installers::nsis::test_installer::{msix, msix_without_architecture};

    #[rstest]
    #[case::x64(msix("x64"), Architecture::X64)]
    #[case::unspecified(msix_without_architecture(), Architecture::Neutral)]
    fn reads_architecture(#[case] bytes: Vec<u8>, #[case] expected: Architecture) {
        let package = Msix::new(Cursor::new(bytes)).unwrap();
        let installer = package.installers().swap_remove(0).installer;
        assert_eq!(installer.architecture, Some(expected));
        let path = get_install_location(
            "Test",
            package.package_family_name.publisher_id(),
            "1.0.0.0",
            expected.as_str(),
            "",
        );
        assert_eq!(
            installer.installation_metadata,
            InstallationMetadata::new_install_location(Some(
                BoundedPath::new(path.as_str()).unwrap()
            ))
        );
    }
}
