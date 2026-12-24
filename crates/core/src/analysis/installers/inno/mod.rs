use inno::{
    InnoInner,
    header::{Architecture as InnoArchitecture, PrivilegesRequiredOverrides},
};
use msi::LanguageId as CodePageLanguage;
use winget_types::{
    LanguageTag,
    enumset::EnumSet,
    installer::{
        AppsAndFeaturesEntries, AppsAndFeaturesEntry, Architecture as WingetArchitecture,
        ElevationRequirement, InstallationMetadata, InstallerType, PartialInstaller, Scope,
        Switches, UnsupportedOsArchitecture, switches::CustomSwitch,
    },
};

use super::utils::{
    RELATIVE_APP_DATA, RELATIVE_COMMON_FILES_32, RELATIVE_COMMON_FILES_64, RELATIVE_LOCAL_APP_DATA,
    RELATIVE_PROGRAM_DATA, RELATIVE_PROGRAM_FILES_32, RELATIVE_PROGRAM_FILES_64,
    RELATIVE_SYSTEM_DRIVE, RELATIVE_SYSTEM_ROOT, RELATIVE_WINDOWS_DIR,
};
use crate::analysis::{InstallerAnalysis, Installers, Optional};

const CODE: &str = "{code:";

impl Installers for InnoInner {
    fn installers(&self) -> Vec<InstallerAnalysis> {
        let scope = self.header().privileges_required().to_scope();

        let install_dir = scope.and_then(|scope| {
            self.header
                .default_dir_name()
                .map(str::to_owned)
                .map(|install_dir| to_relative_install_dir(install_dir, scope))
                .filter(|dir| !dir.contains(['{', '}']))
        });

        let product_code = self
            .header()
            .product_code()
            .filter(|code| !code.starts_with(CODE));

        let app_versioned_name = self
            .header
            .app_versioned_name()
            .filter(|code| !code.starts_with(CODE))
            .map(str::to_owned)
            .or_else(|| {
                if self.version().major() >= 7 {
                    Some(format!(
                        "{} {}",
                        self.header.app_name()?,
                        self.header.app_version()?
                    ))
                } else {
                    Some(format!(
                        "{} version {}",
                        self.header.app_name()?,
                        self.header.app_version()?
                    ))
                }
            });

        let display_name = self
            .header()
            .uninstall_name()
            .or_else(|| self.header().app_versioned_name())
            .or(app_versioned_name.as_deref())
            .filter(|name| !name.starts_with(CODE));

        let publisher = self
            .header()
            .app_publisher()
            .filter(|publisher| !publisher.starts_with(CODE));

        let display_version = self
            .header()
            .app_version()
            .filter(|version| !version.starts_with(CODE));

        let mut installer = PartialInstaller {
            locale: self.primary_language().and_then(|language_entry| {
                CodePageLanguage::from_id(u16::try_from(language_entry.id()).ok()?)
                    .tag()
                    .parse::<LanguageTag>()
                    .ok()
            }),
            architecture: Some(WingetArchitecture::from_inno(
                self.header().architectures_allowed(),
            )),
            r#type: Some(InstallerType::Inno),
            unsupported_os_architectures: EnumSet::from_inno(
                self.header().architectures_disallowed(),
            ),
            apps_and_features_entries: if [display_name, publisher, display_version]
                .iter()
                .any(Option::is_some)
            {
                AppsAndFeaturesEntry {
                    display_name: display_name.and_then(|value| value.parse().ok()),
                    publisher: publisher.and_then(|value| value.parse().ok()),
                    display_version: display_version.and_then(|value| value.parse().ok()),
                    product_code: product_code.as_deref().and_then(|value| value.parse().ok()),
                    ..Default::default()
                }
                .into()
            } else {
                AppsAndFeaturesEntries::new()
            },
            product_code: product_code.and_then(|v| v.parse().ok()),
            installation_metadata: InstallationMetadata::new_install_location(
                install_dir.and_then(|dir| dir.parse().ok()),
            ),
            ..Default::default()
        };

        let overrides = self.header().privileges_required_overrides_allowed();
        let elevation_requirement = self
            .header()
            .privileges_required()
            .to_elevation_requirement(overrides);
        let Some(scope) = scope else {
            return vec![InstallerAnalysis::new(
                installer,
                Optional::Unset,
                elevation_requirement,
            )];
        };
        if overrides.is_empty() {
            vec![InstallerAnalysis::new(
                installer,
                scope,
                elevation_requirement,
            )]
        } else {
            let has_scope_switch = overrides.contains(PrivilegesRequiredOverrides::COMMAND_LINE);

            let override_scope = match scope {
                Scope::Machine => Scope::User,
                Scope::User => Scope::Machine,
                _ => {
                    return vec![InstallerAnalysis::new(
                        installer,
                        scope,
                        elevation_requirement,
                    )];
                }
            };

            let (override_switch, default_switch) = match override_scope {
                Scope::Machine => (CustomSwitch::all_users(), CustomSwitch::current_user()),
                Scope::User => (CustomSwitch::current_user(), CustomSwitch::all_users()),
                _ => unreachable!(),
            };

            installer.switches = Switches {
                custom: has_scope_switch.then_some(default_switch),
                ..Default::default()
            };

            let override_installer = PartialInstaller {
                switches: Switches {
                    custom: has_scope_switch.then_some(override_switch),
                    ..Default::default()
                },
                installation_metadata: InstallationMetadata::new_install_location(
                    self.header()
                        .default_dir_name()
                        .map(|install_dir| {
                            to_relative_install_dir(install_dir.to_owned(), override_scope)
                        })
                        .filter(|dir| !dir.contains(['{', '}']))
                        .and_then(|dir| dir.parse().ok()),
                ),
                ..installer.clone()
            };

            vec![
                InstallerAnalysis::new(installer, scope, elevation_requirement),
                InstallerAnalysis::new(override_installer, override_scope, elevation_requirement),
            ]
        }
    }
}

trait PrivilegeLevelExt {
    fn to_elevation_requirement(
        &self,
        overrides: PrivilegesRequiredOverrides,
    ) -> Optional<ElevationRequirement>;

    fn to_scope(&self) -> Option<Scope>;
}

impl PrivilegeLevelExt for inno::header::PrivilegeLevel {
    fn to_elevation_requirement(
        &self,
        overrides: PrivilegesRequiredOverrides,
    ) -> Optional<ElevationRequirement> {
        match self {
            Self::Lowest if overrides.is_empty() => Optional::Unset,
            _ => Optional::Some(ElevationRequirement::ElevatesSelf),
        }
    }

    fn to_scope(&self) -> Option<Scope> {
        match self {
            Self::Lowest => Some(Scope::User),
            Self::PowerUser | Self::Admin => Some(Scope::Machine),
            Self::None => None,
        }
    }
}

pub trait FromInnoArch {
    fn from_inno(value: InnoArchitecture) -> Self;
}

impl FromInnoArch for WingetArchitecture {
    fn from_inno(value: InnoArchitecture) -> Self {
        if value.intersects(
            InnoArchitecture::X64_OS | InnoArchitecture::WIN64 | InnoArchitecture::X64_COMPATIBLE,
        ) {
            Self::X64
        } else if value.intersects(InnoArchitecture::ARM64 | InnoArchitecture::ARM32_COMPATIBLE) {
            Self::Arm64
        } else {
            Self::X86
        }
    }
}

impl FromInnoArch for EnumSet<UnsupportedOsArchitecture> {
    fn from_inno(value: InnoArchitecture) -> Self {
        value.iter().fold(
            Self::empty(),
            |unsupported_arch, architecture| match architecture {
                InnoArchitecture::X64_OS
                | InnoArchitecture::WIN64
                | InnoArchitecture::X64_COMPATIBLE => {
                    unsupported_arch | UnsupportedOsArchitecture::X64
                }
                InnoArchitecture::ARM64 => unsupported_arch | UnsupportedOsArchitecture::Arm64,
                InnoArchitecture::ARM32_COMPATIBLE => {
                    unsupported_arch | UnsupportedOsArchitecture::Arm
                }
                InnoArchitecture::X86_OS | InnoArchitecture::X86_COMPATIBLE => {
                    unsupported_arch | UnsupportedOsArchitecture::X86
                }
                _ => unsupported_arch,
            },
        )
    }
}

pub fn to_relative_install_dir(mut install_dir: String, scope: Scope) -> String {
    const WINDOWS: &str = "{win}";
    const SYSTEM: &str = "{sys}";
    const SYSTEM_NATIVE: &str = "{sysnative}";
    const SYSTEM_DRIVE: &str = "{sd}";

    const PROGRAM_FILES: &str = "{commonpf}";
    const PROGRAM_FILES_32: &str = "{commonpf32}";
    const PROGRAM_FILES_64: &str = "{commonpf64}";
    const COMMON_FILES: &str = "{commoncf}";
    const COMMON_FILES_32: &str = "{commoncf32}";
    const COMMON_FILES_64: &str = "{commoncf64}";

    const PROGRAM_FILES_OLD: &str = "{pf}";
    const PROGRAM_FILES_32_OLD: &str = "{pf32}";
    const PROGRAM_FILES_64_OLD: &str = "{pf64}";
    const COMMON_FILES_OLD: &str = "{cf}";
    const COMMON_FILES_32_OLD: &str = "{cf32}";
    const COMMON_FILES_64_OLD: &str = "{cf64}";

    const AUTO_PROGRAM_FILES: &str = "{autopf}";
    const AUTO_PROGRAM_FILES_32: &str = "{autopf32}";
    const AUTO_PROGRAM_FILES_64: &str = "{autopf64}";
    const AUTO_COMMON_FILES: &str = "{autocf}";
    const AUTO_COMMON_FILES_32: &str = "{autocf32}";
    const AUTO_COMMON_FILES_64: &str = "{autocf64}";
    const AUTO_APP_DATA: &str = "{autoappdata}";

    const LOCAL_APP_DATA: &str = "{localappdata}";
    const USER_APP_DATA: &str = "{userappdata}";
    const COMMON_APP_DATA: &str = "{commonappdata}";

    const USER_PROGRAM_FILES: &str = "{userpf}";
    const USER_COMMON_FILES: &str = "{usercf}";

    const RELATIVE_USER_PROGRAM_FILES: &str = r"%LocalAppData%\Programs";
    const RELATIVE_USER_COMMON_FILES: &str = r"%LocalAppData%\Programs\Common";

    let (
        auto_program_files,
        auto_program_files_32,
        auto_program_files_64,
        auto_common_files,
        auto_common_files_32,
        auto_common_files_64,
        auto_app_data,
    ) = if matches!(scope, Scope::User) {
        (
            RELATIVE_USER_PROGRAM_FILES,
            RELATIVE_USER_PROGRAM_FILES,
            RELATIVE_USER_PROGRAM_FILES,
            RELATIVE_USER_COMMON_FILES,
            RELATIVE_USER_COMMON_FILES,
            RELATIVE_USER_COMMON_FILES,
            RELATIVE_APP_DATA,
        )
    } else {
        (
            RELATIVE_PROGRAM_FILES_64,
            RELATIVE_PROGRAM_FILES_32,
            RELATIVE_PROGRAM_FILES_64,
            RELATIVE_COMMON_FILES_64,
            RELATIVE_COMMON_FILES_32,
            RELATIVE_COMMON_FILES_64,
            RELATIVE_PROGRAM_DATA,
        )
    };

    let directories: [(&str, &str); 28] = [
        (WINDOWS, RELATIVE_WINDOWS_DIR),
        (SYSTEM, RELATIVE_SYSTEM_ROOT),
        (SYSTEM_NATIVE, RELATIVE_SYSTEM_ROOT),
        (SYSTEM_DRIVE, RELATIVE_SYSTEM_DRIVE),
        (PROGRAM_FILES, RELATIVE_PROGRAM_FILES_64),
        (PROGRAM_FILES_32, RELATIVE_PROGRAM_FILES_32),
        (PROGRAM_FILES_64, RELATIVE_PROGRAM_FILES_64),
        (COMMON_FILES, RELATIVE_COMMON_FILES_64),
        (COMMON_FILES_32, RELATIVE_COMMON_FILES_32),
        (COMMON_FILES_64, RELATIVE_COMMON_FILES_64),
        (PROGRAM_FILES_OLD, RELATIVE_PROGRAM_FILES_64),
        (PROGRAM_FILES_32_OLD, RELATIVE_PROGRAM_FILES_32),
        (PROGRAM_FILES_64_OLD, RELATIVE_PROGRAM_FILES_64),
        (COMMON_FILES_OLD, RELATIVE_COMMON_FILES_64),
        (COMMON_FILES_32_OLD, RELATIVE_COMMON_FILES_32),
        (COMMON_FILES_64_OLD, RELATIVE_COMMON_FILES_64),
        (AUTO_PROGRAM_FILES, auto_program_files),
        (AUTO_PROGRAM_FILES_32, auto_program_files_32),
        (AUTO_PROGRAM_FILES_64, auto_program_files_64),
        (AUTO_COMMON_FILES, auto_common_files),
        (AUTO_COMMON_FILES_32, auto_common_files_32),
        (AUTO_COMMON_FILES_64, auto_common_files_64),
        (AUTO_APP_DATA, auto_app_data),
        (LOCAL_APP_DATA, RELATIVE_LOCAL_APP_DATA),
        (USER_APP_DATA, RELATIVE_APP_DATA),
        (COMMON_APP_DATA, RELATIVE_PROGRAM_DATA),
        (USER_PROGRAM_FILES, RELATIVE_USER_PROGRAM_FILES),
        (USER_COMMON_FILES, RELATIVE_USER_COMMON_FILES),
    ];

    for (inno_directory, relative_directory) in directories {
        if let Some(index) = install_dir.find(inno_directory) {
            install_dir.replace_range(index..index + inno_directory.len(), relative_directory);
            break;
        }
    }

    install_dir
}

#[cfg(test)]
mod tests {
    use inno::header::PrivilegeLevel;

    use super::*;

    #[test]
    fn lowest_privileges_clear_elevation_only_when_overrides_are_disabled() {
        assert_eq!(
            PrivilegeLevel::Lowest.to_elevation_requirement(PrivilegesRequiredOverrides::empty()),
            Optional::Unset
        );
        assert_eq!(
            PrivilegeLevel::Lowest
                .to_elevation_requirement(PrivilegesRequiredOverrides::COMMAND_LINE),
            Optional::Some(ElevationRequirement::ElevatesSelf)
        );
    }
}
