#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "NSIS bytecode and Windows API emulation use fixed-width integers and bit patterns"
)]

mod arp;
mod codepage;
mod entry;
mod error;
mod file_data;
mod file_io;
mod file_system;
mod first_header;
mod header;
mod ini;
mod int_fmt;
mod language;
mod registry;
mod scope_switches;
mod section;
mod simulation;
mod state;
mod strings;
#[cfg(test)]
pub(super) mod test_installer;
mod variables;
mod version;

use std::{
    cell::RefCell,
    io::{Read, Seek, SeekFrom},
};

pub use error::NsisError;
use itertools::Itertools;
use msi::LanguageId;
use registry::Registry;
use simulation::Simulation;
use state::{ExtractableFile, NsisState};
use strsim::levenshtein;
use tracing::{debug, error, warn};
use typed_path::{Utf8Component, Utf8WindowsPath, Utf8WindowsPathBuf};
use variables::Variables;
use winget_types::{
    LanguageTag,
    installer::{
        AppsAndFeaturesEntries, AppsAndFeaturesEntry, Architecture, InstallationMetadata,
        InstallerType, PartialInstaller, Scope, Switches,
    },
};

use super::{
    msix_family::{Msix, bundle::MsixBundle},
    nsis::{
        entry::Entry,
        file_system::FsEntry,
        first_header::FirstHeader,
        header::{Decompressed, Header},
    },
    pe::{PE, utils::machine_from_exe_reader},
    utils::{RELATIVE_PROGRAM_FILES_64, RELATIVE_TEMP_FOLDER},
};
use crate::{
    analysis::{
        InstallerAnalysis, Installers, Optional, extensions::FileExtension,
        installers::nsis::first_header::finder::FirstHeaderFinder,
    },
    traits::{FromMachine, IntoWingetArchitecture},
};

const APP_32: &str = "app-32";
const APP_64: &str = "app-64";

pub struct Nsis {
    pub architecture: Architecture,
    pub is_portable: bool,
    pub scope_switches: Option<scope_switches::ScopeSwitches>,
    pub registry: Registry,
    pub literal_arp_entries: AppsAndFeaturesEntries,
    pub primary_language_id: u16,
    pub install_directory: Option<Utf8WindowsPathBuf>,
}

impl Nsis {
    pub fn new<R: Read + Seek>(
        mut reader: R,
        pe: &PE,
        target_architecture: Option<Architecture>,
    ) -> Result<Self, NsisError> {
        let manifest = pe.manifest(&mut reader).ok();
        let finder = FirstHeaderFinder::find(&mut reader, pe)?;
        let first_header = finder.first_header();
        let indexed = first_header.is_nsisbi()
            && header::indexed::probe(&mut reader, first_header.length_of_header())?;
        let data_offset = finder.data_offset()
            + if indexed {
                4
            } else if first_header.is_nsisbi() {
                8
            } else {
                0
            };
        reader.seek(SeekFrom::Start(data_offset))?;
        debug!(?finder, data_offset);

        let Decompressed {
            data: decompressed_data,
            is_solid,
            non_solid_start_offset,
            record_width,
            compression,
            decoder,
        } = Header::decompress(&mut reader, finder.first_header())?;

        let architecture = pe.winget_architecture();

        let header = if indexed {
            Header::read_indexed(&decompressed_data)?
        } else {
            Header::read_from(&decompressed_data, architecture.is_64_bit())?
        };

        debug!(?header);

        let file_data = file_data::FileData::new(
            decoder.into_inner(),
            data_offset,
            first_header.length_of_header(),
            is_solid,
            non_solid_start_offset,
            compression,
        )
        .with_record_width(record_width)
        .with_indexed_files(header.indexed_files().map(<[_]>::to_vec));
        // All attempts share the solid archive's decompression cache.
        let file_data = RefCell::new(file_data);
        let read_file = |position| file_data.borrow_mut().read(position);
        let new_state = || {
            NsisState::new(
                &decompressed_data,
                &header,
                manifest.as_deref(),
                &read_file,
                first_header.is_nsisbi(),
            )
        };
        let mut state = new_state()?;
        let arm64_payload = architecture == Architecture::X86
            && has_arm64_payload(state.entries(), |offset| {
                state.get_string(offset).into_string_lossy()
            });
        state.mock_caller.configure(
            architecture,
            state.str_block.starts_with(b"\0\0"),
            manifest.as_deref(),
            target_architecture.or(arm64_payload.then_some(Architecture::Arm64)),
        );
        state.exec_flags[entry::ExecFlag::Silent] =
            zerocopy::I32::new(i32::from(first_header.is_silent()));

        state.exec_flags[entry::ExecFlag::RegView] =
            zerocopy::I32::new(if architecture.is_64_bit() {
                0x100
            } else {
                0x200
            });

        let scope_switches = scope_switches::detect(
            state.entries(),
            |offset| state.get_string(offset).into_string_lossy(),
            |offset| state.string_variable(offset),
            state.str_block,
        );

        let Simulation {
            state,
            errors,
            download_interrupted,
            unmodeled_initialization_abort,
            ..
        } = Simulation::new(&decompressed_data, &header, state, new_state)?;
        for invalid_entry in errors {
            error!(%invalid_entry);
        }

        let mut architecture = if arm64_payload {
            Some(Architecture::Arm64)
        } else {
            Some(architecture).filter(|&architecture| architecture != Architecture::X86)
        };

        for entry in state.file_system.entries().map(FsEntry::name) {
            // If there is an app-64 entry, the app is x64.
            // If there is an app-32 entry or both entries are present, the app is x86.
            // (x86 apps can still install on x64 systems)
            if entry.contains(APP_64) && architecture.is_none() {
                architecture = Some(Architecture::X64);
            } else if entry.contains(APP_32) {
                architecture = Some(Architecture::X86);
            }
        }

        debug!(%state.registry, %state.file_system);

        architecture = architecture
            .or_else(|| {
                let mut has_32_bit_section = false;
                let mut has_64_bit_section = false;

                for section in header.blocks().sections(&decompressed_data) {
                    let name = state.get_string(section.name_offset()).into_string_lossy();
                    has_32_bit_section |= name.contains("32Bit") || name.contains("32-bit");
                    has_64_bit_section |= name.contains("64Bit") || name.contains("64-bit");
                }

                match (has_32_bit_section, has_64_bit_section) {
                    (true, true) => Some(Architecture::X86),
                    (false, true) => Some(Architecture::X64),
                    _ => None,
                }
            })
            .or_else(|| {
                state
                    .variables
                    .install_dir()
                    .is_some_and(|dir| dir.as_str().contains(RELATIVE_PROGRAM_FILES_64))
                    .then_some(Architecture::X64)
            })
            .or_else(|| payload_architecture(&state));

        let literal_arp_entries = if (download_interrupted || unmodeled_initialization_abort)
            && state.registry.uninstall_entries().next().is_none()
        {
            let entries = arp::from_literal_writes(
                state.entries(),
                |offset| state.literal_string(offset),
                unmodeled_initialization_abort,
            );
            if !entries.is_empty() {
                warn!(
                    "Recovered literal ARP identity from compiled registry writes after an incomplete simulation"
                );
            }
            entries
        } else {
            AppsAndFeaturesEntries::default()
        };

        Ok(Self {
            architecture: architecture.unwrap_or(Architecture::X86),
            is_portable: state.is_portable(),
            scope_switches,
            registry: state.registry,
            literal_arp_entries,
            install_directory: state.variables.install_dir(),
            primary_language_id: state.language_table.id(),
        })
    }

    #[cfg(test)]
    pub fn display_name(&self) -> Option<&registry::Value> {
        self.registry.display_name()
    }
}

fn has_arm64_payload(entries: &[Entry], decode: impl Fn(i32) -> String) -> bool {
    let mut arm64 = false;
    for entry in entries {
        if let Entry::ExtractFile { name, .. } = entry {
            // electron-builder names each embedded archive after its payload architecture.
            let name = decode(name.get());
            let file_name = name.rsplit(['\\', '/']).next().unwrap_or_default();
            match file_name.to_ascii_lowercase().as_str() {
                "app-arm64.7z" | "app-arm64.zip" => arm64 = true,
                "app-32.7z" | "app-32.zip" | "app-64.7z" | "app-64.zip" => return false,
                _ => {}
            }
        }
    }
    arm64
}

/// Returns the architecture of the app that the installer extracts.
///
/// This is read from the executable, MSIX package or MSIX bundle whose name is the most similar to
/// the app's name. Several files have the same name if the app is included for different
/// architectures, in which case this is the one that can be installed on the most systems. If only
/// some of their names have an architecture, those are ignored, as they could be helpers.
fn payload_architecture(state: &NsisState<'_>) -> Option<Architecture> {
    let app_name = state.get_string(state.language_table.name_offset()?);
    let (app_name, _) = comparable_name(&app_name.to_string_lossy());

    let mut candidates = state
        .extractable_files()
        .filter_map(|file| {
            let ExtractableFile {
                name,
                position,
                is_name_uncertain,
            } = file;
            let name = name.to_string_lossy();
            let name = Utf8WindowsPath::new(&*name);
            let extension = name.extension()?.parse::<FileExtension>().ok()?;
            match extension {
                FileExtension::Exe
                | FileExtension::Msix
                | FileExtension::Appx
                | FileExtension::MsixBundle
                | FileExtension::AppxBundle => {}
                _ => return None,
            }
            let (name, has_architecture) = comparable_name(name.file_stem()?);
            let distance = levenshtein(&name, &app_name);
            Some((
                (is_name_uncertain, distance, has_architecture),
                name,
                position,
                extension,
            ))
        })
        .min_set_by_key(|&(similarity, ..)| similarity);

    // Files can be equally similar without being the same app, especially if they aren't similar
    let name = candidates.first().map(|(_, name, ..)| name.clone())?;
    candidates.retain(|(_, other, ..)| *other == name);

    candidates
        .into_iter()
        .unique_by(|&(.., position, _)| position)
        .filter_map(|(.., position, extension)| {
            let reader = (state.read_file)(position)
                .inspect_err(|error| warn!("Failed to read the architecture of the app: {error}"))
                .ok()?;
            match extension {
                FileExtension::Exe => {
                    Architecture::try_from_machine(machine_from_exe_reader(reader).ok()?)
                }
                FileExtension::Msix | FileExtension::Appx => Msix::new(reader).ok()?.architecture(),
                FileExtension::MsixBundle | FileExtension::AppxBundle => MsixBundle::new(reader)
                    .ok()?
                    .msix_files
                    .iter()
                    .filter_map(Msix::architecture)
                    .min(),
                _ => unreachable!(),
            }
        })
        // Architectures are ordered from x86, which can also be installed on x64 and ARM64 systems,
        // to neutral, which isn't specific to the app if there are others
        .min()
}

/// Returns the lowercase name of an app or file without any separators, versions or architectures, so
/// that it is the same for `Test App`, `TestApp_1.2.3_x64` and `testapp (32-bit)`. Also returns
/// whether it had an architecture.
fn comparable_name(name: &str) -> (String, bool) {
    /// Architectures that can be at the end of a word, with those that end with another one first.
    const ARCHITECTURES: [&str; 18] = [
        "aarch64", "arm64ec", "arm64", "amd64", "win64", "win32", "winx64", "winx86", "ia32",
        "i386", "i686", "x64", "x86", "x32", "64bit", "32bit", "64", "32",
    ];

    let mut has_architecture = false;
    let mut is_after_bits = false;
    let name = name
        .to_lowercase()
        .split(|char: char| !char.is_alphanumeric() && char != '.')
        .filter(|word| !is_version(word))
        .flat_map(|word| word.split('.'))
        .map(|word| {
            // This is the end of `64-bit`
            if word == "bit" && is_after_bits {
                return "";
            }
            is_after_bits = word.ends_with("64") || word.ends_with("32");

            // `arm` is also the end of other words, such as alarm
            let without_architecture = if word == "arm" {
                Some("")
            } else {
                ARCHITECTURES
                    .iter()
                    .find_map(|architecture| word.strip_suffix(architecture))
            };
            has_architecture |= without_architecture.is_some();
            without_architecture.unwrap_or(word)
        })
        .collect();
    (name, has_architecture)
}

/// Returns `true` for a version such as `1.2.3` or `v1.2`, but not for a number such as `2`, which can
/// be a part of the app's name.
fn is_version(word: &str) -> bool {
    let word = word.strip_prefix('v').unwrap_or(word);
    word.contains('.')
        && word
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

impl Installers for Nsis {
    fn installers(&self) -> Vec<InstallerAnalysis> {
        let product_code = self.registry.product_code().or_else(|| {
            self.literal_arp_entries
                .iter()
                .next()
                .and_then(|entry| entry.product_code.as_deref())
        });
        let detected_scope = self.registry.product_code_scope();
        let install_directory_scope = self
            .install_directory
            .as_deref()
            .and_then(Scope::from_install_directory);
        let scope = match (detected_scope, install_directory_scope) {
            (Some(detected_scope), Some(install_directory_scope))
                if detected_scope != install_directory_scope =>
            {
                Optional::Unset
            }
            (detected_scope, install_directory_scope) => {
                detected_scope.or(install_directory_scope).into()
            }
        };
        let mut apps_and_features_entries = AppsAndFeaturesEntries::try_from_iter(
            self.registry
                .uninstall_entries()
                .filter_map(|(_, code, values)| {
                    let name = Registry::uninstall_value(values, "DisplayName");
                    let publisher = Registry::uninstall_value(values, "Publisher");
                    let version = Registry::uninstall_value(values, "DisplayVersion");
                    (name.is_some() || publisher.is_some() || version.is_some()).then(|| {
                        AppsAndFeaturesEntry {
                            display_name: name.and_then(|value| value.parse().ok()),
                            publisher: publisher.and_then(|value| value.parse().ok()),
                            display_version: version.and_then(|value| value.parse().ok()),
                            product_code: code.parse().ok(),
                            ..Default::default()
                        }
                    })
                })
                .take(AppsAndFeaturesEntries::MAX_ITEMS),
        )
        .expect("limited to the schema maximum");

        if apps_and_features_entries.is_empty() {
            apps_and_features_entries = self.literal_arp_entries.clone();
        }

        let installer = PartialInstaller {
            locale: LanguageId::from_id(self.primary_language_id)
                .tag()
                .parse::<LanguageTag>()
                .ok(),
            architecture: Some(self.architecture),
            r#type: if self.is_portable {
                Some(InstallerType::Portable)
            } else {
                Some(InstallerType::Nullsoft)
            },
            product_code: product_code.and_then(|value| value.parse().ok()),
            apps_and_features_entries,
            installation_metadata: InstallationMetadata::new_install_location(
                self.install_directory
                    .as_deref()
                    .filter(|path| {
                        let unresolved = path.as_str().contains("$ERROR")
                            || path.components().any(|component| {
                                component.as_str().eq_ignore_ascii_case("$INSTDIR")
                                    || strings::PredefinedVar::all().iter().any(|variable| {
                                        variable.as_str().starts_with('$')
                                            && component.as_str().eq_ignore_ascii_case(variable.as_str())
                                    })
                            })
                            || path.components().next().is_some_and(|component| {
                                !component.as_str().is_empty()
                                    && component.as_str().bytes().all(|byte| byte.is_ascii_digit())
                            });
                        if unresolved {
                            warn!(location = path.as_str(), "Unresolved install location was omitted; dependent metadata requires independent validation");
                            return false;
                        }
                        !path.components().next().is_none_or(|component| {
                            component
                                .as_str()
                                .eq_ignore_ascii_case(RELATIVE_TEMP_FOLDER)
                        })
                    })
                    .and_then(|path| path.as_str().parse().ok()),
            ),
            ..Default::default()
        };

        if let Some(switches) = self.scope_switches.filter(|_| !self.is_portable) {
            switches
                .switches()
                .into_iter()
                .map(|(switch, scope)| PartialInstaller {
                    scope: Some(scope),
                    switches: Switches {
                        custom: Some(switch.parse().unwrap()),
                        ..Default::default()
                    },
                    installation_metadata: if install_directory_scope == Some(scope) {
                        installer.installation_metadata.clone()
                    } else {
                        InstallationMetadata::default()
                    },
                    ..installer.clone()
                })
                .map(InstallerAnalysis::from)
                .collect()
        } else {
            vec![InstallerAnalysis::new(installer, scope, None)]
        }
    }
}

#[cfg(test)]
mod tests {
    use registry::RegRoot;
    use zerocopy::{I32, U64};

    use super::*;

    const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Test.App";

    #[test]
    fn only_an_arm64_payload_changes_the_simulated_native_architecture() {
        let names = [
            r"Plugins\app-ARM64.7z",
            "app-64.7z",
            "example.exe",
            "app-32.7z",
        ];
        let extract = |name| Entry::ExtractFile {
            overwrite_flag: I32::ZERO,
            name: I32::new(name),
            position: I32::ZERO,
            datetime: U64::ZERO,
            allow_ignore: I32::ZERO,
        };
        let detect = |entries: &[Entry]| {
            has_arm64_payload(entries, |offset| names[offset as usize].to_owned())
        };
        assert!(detect(&[extract(0), extract(2)]));
        assert!(!detect(&[extract(0), extract(1)]));
        assert!(!detect(&[extract(3), extract(0)]));
        assert!(!detect(&[extract(2)]));
    }

    fn nsis_with_scope_signals(root: RegRoot, install_directory: &str) -> Nsis {
        let mut registry = Registry::new();
        registry.insert_value(root, UNINSTALL_KEY, "DisplayName", "Test App");

        Nsis {
            architecture: Architecture::X64,
            is_portable: false,
            scope_switches: None,
            registry,
            literal_arp_entries: AppsAndFeaturesEntries::default(),
            primary_language_id: 1033,
            install_directory: Some(Utf8WindowsPathBuf::from(install_directory)),
        }
    }

    #[test]
    fn fallback_arp_does_not_invent_scope_or_replace_executed_identity() {
        let mut nsis =
            nsis_with_scope_signals(RegRoot::HKEY_LOCAL_MACHINE, r"%ProgramFiles%\Test App");
        nsis.registry
            .remove_key(RegRoot::HKEY_LOCAL_MACHINE, UNINSTALL_KEY);
        nsis.install_directory = None;
        nsis.literal_arp_entries = AppsAndFeaturesEntry {
            product_code: "Fallback.App".parse().ok(),
            publisher: "Literal Publisher".parse().ok(),
            ..Default::default()
        }
        .into();
        let installer = nsis.installers().remove(0).into_installer();
        assert_eq!(installer.product_code.as_deref(), Some("Fallback.App"));
        assert_eq!(installer.scope, None);
        assert_eq!(
            installer
                .apps_and_features_entries
                .iter()
                .next()
                .unwrap()
                .display_name
                .as_deref(),
            None
        );
        nsis.registry.insert_value(
            RegRoot::HKEY_LOCAL_MACHINE,
            UNINSTALL_KEY,
            "DisplayName",
            "Executed App",
        );
        let installer = nsis.installers().remove(0).into_installer();
        assert_eq!(installer.product_code.as_deref(), Some("Test.App"));
        assert_eq!(
            installer
                .apps_and_features_entries
                .iter()
                .next()
                .unwrap()
                .display_name
                .as_deref(),
            Some("Executed App")
        );
    }

    #[test]
    fn scope_switches_create_two_entries_with_matching_metadata() {
        let mut nsis = nsis_with_scope_signals(
            RegRoot::HKEY_CURRENT_USER,
            r"%LocalAppData%\Programs\Test App",
        );
        nsis.scope_switches = Some(scope_switches::ScopeSwitches::ElectronBuilder);
        let installers = nsis
            .installers()
            .into_iter()
            .map(InstallerAnalysis::into_installer)
            .collect::<Vec<_>>();
        assert_eq!(installers.len(), 2);
        assert_eq!(installers[0].scope, Some(Scope::User));
        assert_eq!(installers[1].scope, Some(Scope::Machine));
        assert!(!installers[0].installation_metadata.is_empty());
        assert!(installers[1].installation_metadata.is_empty());
        assert_eq!(
            installers[0].switches,
            Switches {
                custom: Some("/currentuser".parse().unwrap()),
                ..Default::default()
            }
        );
        assert_eq!(
            installers[1].switches,
            Switches {
                custom: Some("/allusers".parse().unwrap()),
                ..Default::default()
            }
        );
        nsis.scope_switches = Some(scope_switches::ScopeSwitches::Tauri);
        let installers = nsis
            .installers()
            .into_iter()
            .map(InstallerAnalysis::into_installer)
            .collect::<Vec<_>>();
        assert_eq!(
            installers[0].switches,
            Switches {
                custom: Some("/CurrentUser".parse().unwrap()),
                ..Default::default()
            }
        );
        assert_eq!(
            installers[1].switches,
            Switches {
                custom: Some("/AllUsers".parse().unwrap()),
                ..Default::default()
            }
        );
        nsis.is_portable = true;
        assert_eq!(nsis.installers().len(), 1);
    }

    #[test]
    fn unresolved_locations_do_not_become_installation_metadata() {
        for path in [
            "0",
            "1",
            "1610612752",
            r"0\sunsama",
            r"%ProgramFiles%\Browser\$ERROR",
            r"$EXEDIR",
            r"$EXEDIR\MuMuPlayerARM",
            r"$INSTDIR\App",
        ] {
            let nsis = nsis_with_scope_signals(RegRoot::HKEY_LOCAL_MACHINE, path);
            assert!(
                nsis.installers()[0]
                    .installer
                    .installation_metadata
                    .is_empty(),
                "{path}"
            );
        }
        for path in [
            r"%ProgramFiles%\7-Zip",
            r"C:\123",
            r"%LocalAppData%\Programs\App",
            r"%ProgramFiles%\App\Plugins",
        ] {
            let nsis = nsis_with_scope_signals(RegRoot::HKEY_LOCAL_MACHINE, path);
            assert!(
                !nsis.installers()[0]
                    .installer
                    .installation_metadata
                    .is_empty(),
                "{path}"
            );
        }
    }

    #[test]
    fn arp_values_are_kept_with_their_own_uninstall_key() {
        let mut nsis =
            nsis_with_scope_signals(RegRoot::HKEY_LOCAL_MACHINE, r"%ProgramFiles%\Test App");
        nsis.registry.insert_value(
            RegRoot::HKEY_LOCAL_MACHINE,
            r"Software\A",
            "DisplayName",
            "Wrong App",
        );
        nsis.registry.insert_value(
            RegRoot::HKEY_LOCAL_MACHINE,
            r"Software\A",
            "Publisher",
            "Wrong Publisher",
        );
        nsis.registry.insert_value(
            RegRoot::HKEY_LOCAL_MACHINE,
            UNINSTALL_KEY,
            "DisplayVersion",
            "1.2.3",
        );
        nsis.registry.insert_value(
            RegRoot::HKEY_LOCAL_MACHINE,
            r"software\microsoft\windows\currentversion\uninstall\Other.App",
            "displayname",
            "Other App",
        );
        nsis.registry.insert_value(
            RegRoot::HKEY_LOCAL_MACHINE,
            r"software\microsoft\windows\currentversion\uninstall\Other.App",
            "publisher",
            "Other Publisher",
        );
        let installer = nsis.installers().remove(0).into_installer();
        let entries = installer
            .apps_and_features_entries
            .iter()
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 2);
        let app = entries
            .iter()
            .find(|entry| entry.display_name.as_deref() == Some("Test App"))
            .unwrap();
        assert_eq!(app.publisher.as_deref(), None);
        assert_eq!(
            app.display_version.as_ref().map(ToString::to_string),
            Some("1.2.3".to_owned())
        );
        assert_eq!(app.product_code.as_deref(), Some("Test.App"));
        let other = entries
            .iter()
            .find(|entry| entry.display_name.as_deref() == Some("Other App"))
            .unwrap();
        assert_eq!(other.publisher.as_deref(), Some("Other Publisher"));
        assert_eq!(other.display_version.as_ref(), None);
    }

    #[test]
    fn does_not_report_arp_for_non_uninstall_keys() {
        let mut nsis =
            nsis_with_scope_signals(RegRoot::HKEY_LOCAL_MACHINE, r"%ProgramFiles%\Test App");
        nsis.registry
            .remove_key(RegRoot::HKEY_LOCAL_MACHINE, UNINSTALL_KEY);
        nsis.registry.insert_value(
            RegRoot::HKEY_LOCAL_MACHINE,
            r"Software\Test",
            "DisplayName",
            "Not ARP",
        );
        assert!(
            nsis.installers()[0]
                .installer
                .apps_and_features_entries
                .is_empty()
        );
        assert_eq!(nsis.display_name(), None);
    }

    #[test]
    fn keeps_nsis_scope_when_detected_scope_matches_install_location_scope() {
        let installer =
            nsis_with_scope_signals(RegRoot::HKEY_LOCAL_MACHINE, r"%ProgramFiles%\Test App")
                .installers()
                .remove(0);

        assert_eq!(installer.scope, Optional::Some(Scope::Machine));
    }

    #[test]
    fn does_not_set_nsis_scope_when_detected_scope_conflicts_with_install_location_scope() {
        let installer =
            nsis_with_scope_signals(RegRoot::HKEY_CURRENT_USER, r"%ProgramFiles%\Test App")
                .installers()
                .remove(0);

        assert_eq!(installer.scope, Optional::Unset);
    }
}

#[cfg(test)]
mod payload_tests {
    use std::io::Cursor;

    use rstest::rstest;
    use winget_types::installer::Architecture;

    use super::{
        Nsis,
        header::Compression,
        test_installer::{
            TestInstaller, VARIABLE_0, msix, msix_bundle, msix_without_architecture, pe,
        },
    };
    use crate::analysis::installers::pe::{
        IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
        IMAGE_FILE_MACHINE_UNKNOWN, PE,
    };

    fn analyze(installer: &TestInstaller) -> Nsis {
        let mut reader = Cursor::new(installer.build());
        let pe = PE::read_from(&mut reader).unwrap();
        Nsis::new(reader, &pe, None).unwrap()
    }

    /// <https://github.com/russellbanks/Komac/issues/2037>
    #[test]
    fn continues_after_checking_ns_exec_exit_code() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.push(r#"powershell.exe -File "$PLUGINSDIR\install.ps1""#);
        installer.call_plugin("nsExec.dll", "ExecToStack");
        installer.pop_to_0();
        installer.abort_unless_0_equals("0");
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        let nsis = analyze(&installer);

        assert_eq!(
            nsis.display_name().map(ToString::to_string).as_deref(),
            Some(TestInstaller::APP_NAME)
        );
    }

    /// Installers check the exit codes of commands, but what a command does isn't known. An exit code
    /// of `0` can mean that it succeeded, or that the app is already running or installed.
    #[rstest]
    #[case::succeeds(&[("powershell.exe -File install.ps1", "0")])]
    #[case::finds_nothing(&[(r#"cmd /c tasklist | find "App.exe""#, "1")])]
    #[case::first_fails(&[("first.exe", "1"), ("second.exe", "0")])]
    #[case::second_fails(&[("first.exe", "0"), ("second.exe", "1")])]
    #[case::both_fail(&[("first.exe", "1"), ("second.exe", "1")])]
    #[case::several_fail(&[("a.exe", "0"), ("b.exe", "1"), ("c.exe", "0"), ("d.exe", "1"), ("e.exe", "1")])]
    fn continues_with_either_exit_code(
        #[case] commands: &[(&str, &str)],
        #[values(false, true)] is_checked_after_all: bool,
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        for &(command, exit_code) in commands {
            installer.push(command);
            installer.call_plugin("nsExec.dll", "Exec");
            if !is_checked_after_all {
                installer.pop_to_0();
                installer.abort_unless_0_equals(exit_code);
            }
        }
        if is_checked_after_all {
            for (_, exit_code) in commands.iter().rev() {
                installer.pop_to_0();
                installer.abort_unless_0_equals(exit_code);
            }
        }
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        assert!(analyze(&installer).display_name().is_some());
    }

    #[test]
    fn stops_trying_exit_codes() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file("Test App.exe", &pe(IMAGE_FILE_MACHINE_AMD64));
        for index in 0..100 {
            installer.push(&format!("{index}.exe"));
            installer.call_plugin("nsExec.dll", "Exec");
        }
        installer.pop_to_0();
        installer.abort_unless_0_equals("unknown");
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        let nsis = analyze(&installer);

        assert!(nsis.display_name().is_none());
        assert_eq!(nsis.architecture, Architecture::X64);
    }

    #[rstest]
    #[case::zlib(Compression::Zlib, false)]
    #[case::zlib_solid(Compression::Zlib, true)]
    #[case::lzma(Compression::Lzma(false), false)]
    #[case::lzma_solid(Compression::Lzma(false), true)]
    #[case::uncompressed(Compression::None, false)]
    fn architecture_from_exe(#[case] compression: Compression, #[case] is_solid: bool) {
        for (machine, architecture) in [
            (IMAGE_FILE_MACHINE_AMD64, Architecture::X64),
            (IMAGE_FILE_MACHINE_ARM64, Architecture::Arm64),
            (IMAGE_FILE_MACHINE_I386, Architecture::X86),
        ] {
            let mut installer = TestInstaller::new(compression, is_solid);
            installer.extract_file("readme.txt", b"An unrelated file before the executable");
            installer.extract_file("Test App.exe", &pe(machine));

            assert_eq!(analyze(&installer).architecture, architecture);
        }
    }

    /// If the app is extracted for several architectures, it can be installed on x86 systems if one
    /// of them is x86.
    #[rstest]
    #[case::x64_then_x86([IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386], Architecture::X86)]
    #[case::x86_then_x64([IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_AMD64], Architecture::X86)]
    #[case::x64_then_arm64([IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64], Architecture::X64)]
    #[case::arm64_then_x64([IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_AMD64], Architecture::X64)]
    #[case::unknown_then_x64([IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_AMD64], Architecture::X64)]
    fn architecture_from_exes_with_the_same_name(
        #[case] machines: [u16; 2],
        #[case] expected: Architecture,
        #[values(Compression::Zlib, Compression::Lzma(false))] compression: Compression,
        #[values(false, true)] is_solid: bool,
    ) {
        let mut installer = TestInstaller::new(compression, is_solid);
        for (directory, machine) in ["first", "second"].into_iter().zip(machines) {
            installer.extract_file(format!(r"{directory}\Test App.exe"), &pe(machine));
        }

        assert_eq!(analyze(&installer).architecture, expected);
    }

    #[rstest]
    fn architecture_from_exes_in_different_branches(#[values(false, true)] is_solid: bool) {
        let mut installer = TestInstaller::new(Compression::Zlib, is_solid);
        installer.extract_file_if_running_x64(
            "Test App.exe",
            &pe(IMAGE_FILE_MACHINE_AMD64),
            &pe(IMAGE_FILE_MACHINE_I386),
        );

        assert_eq!(analyze(&installer).architecture, Architecture::X86);
    }

    #[rstest]
    #[case::same_length("TestApp_x64", "TestApp_x86")]
    #[case::different_lengths("TestApp-x64", "TestApp-ia32")]
    #[case::similar("TestApp_x86_64", "TestApp_x86")]
    #[case::without_separator("TestAppX64", "TestAppX86")]
    #[case::bits("TestApp64", "TestApp32")]
    #[case::bits_with_unit("TestApp_64bit", "TestApp_32bit")]
    #[case::windows("TestApp-win64", "TestApp-winx86")]
    #[case::different_cases("TestApp-x64", "testapp-X86")]
    #[case::only_one("Test App (64-bit)", "Test App")]
    #[case::directory(r"amd64\TestApp.amd64", r"i386\TestApp.i386")]
    fn architecture_from_files_named_by_architecture(
        #[case] x64: &str,
        #[case] x86: &str,
        #[values(false, true)] is_msix: bool,
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        if is_msix {
            installer.extract_file(format!("{x64}.msix"), &msix("x64"));
            installer.extract_file(format!("{x86}.msix"), &msix("x86"));
        } else {
            installer.extract_file(format!("{x64}.exe"), &pe(IMAGE_FILE_MACHINE_AMD64));
            installer.extract_file(format!("{x86}.exe"), &pe(IMAGE_FILE_MACHINE_I386));
        }

        assert_eq!(analyze(&installer).architecture, Architecture::X86);
    }

    /// File names aren't case-sensitive on Windows.
    #[test]
    fn architecture_from_exe_in_different_case() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file("TestUI.exe", &pe(IMAGE_FILE_MACHINE_I386));
        installer.extract_file("TESTAPP.exe", &pe(IMAGE_FILE_MACHINE_AMD64));

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    /// An x64 app can include a helper for 32-bit processes.
    #[rstest]
    fn helper_named_after_app_does_not_change_architecture(
        #[values("TestApp32.exe", "TestApp_x86.exe", "TestApp 2.exe")] helper: &str,
        #[values(false, true)] is_helper_first: bool,
    ) {
        let mut files = [
            ("TestApp.exe", IMAGE_FILE_MACHINE_AMD64),
            (helper, IMAGE_FILE_MACHINE_I386),
        ];
        if is_helper_first {
            files.reverse();
        }
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        for (name, machine) in files {
            installer.extract_file(name, &pe(machine));
        }

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    /// File names can include more than the app's name, such as the version that MSIX packages have
    /// by default.
    #[rstest]
    #[case::msix("TestApp_1.2.3.0_x64.msix", &msix("x64"))]
    #[case::version("Test App 1.2.3.exe", &pe(IMAGE_FILE_MACHINE_AMD64))]
    #[case::version_with_prefix("TestApp-v1.23.exe", &pe(IMAGE_FILE_MACHINE_AMD64))]
    #[case::bits("Test App (64-bit).exe", &pe(IMAGE_FILE_MACHINE_AMD64))]
    #[case::arm64ec("TestApp_arm64ec.exe", &pe(IMAGE_FILE_MACHINE_AMD64))]
    #[case::windows("TestApp-winx64.exe", &pe(IMAGE_FILE_MACHINE_AMD64))]
    fn helper_with_shorter_name_does_not_change_architecture(
        #[case] name: &str,
        #[case] app: &[u8],
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file("TestAppUI.exe", &pe(IMAGE_FILE_MACHINE_I386));
        installer.extract_file(name, app);

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    /// Neither name is similar to `Test App`, but they aren't builds of the same app.
    #[test]
    fn unrelated_exe_does_not_change_architecture() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file("qz.exe", &pe(IMAGE_FILE_MACHINE_AMD64));
        installer.extract_file("7z.exe", &pe(IMAGE_FILE_MACHINE_I386));

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    /// The name of a file that wasn't extracted isn't known if it's a variable.
    #[test]
    fn helper_that_was_not_extracted_does_not_change_architecture() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.skip_next_entry();
        installer.extract_exe_named_by_0(&pe(IMAGE_FILE_MACHINE_I386));
        installer.extract_file("TestApp.exe", &pe(IMAGE_FILE_MACHINE_AMD64));
        installer.push(TestInstaller::APP_NAME);
        installer.pop_to_0();

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    #[test]
    fn architecture_from_only_exe_that_was_not_extracted() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.push("setup");
        installer.pop_to_0();
        installer.skip_next_entry();
        installer.extract_exe_named_by_0(&pe(IMAGE_FILE_MACHINE_AMD64));

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    /// Only the directory depends on a variable, so the name of the file is known.
    #[rstest]
    fn architecture_from_exe_in_variable_directory_that_was_not_extracted(
        #[values(r"\Test App.exe", "/Test App.exe")] name: &str,
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file("7z.exe", &pe(IMAGE_FILE_MACHINE_I386));
        installer.skip_next_entry();
        installer.extract_file(
            [VARIABLE_0, name.as_bytes()].concat(),
            &pe(IMAGE_FILE_MACHINE_AMD64),
        );

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    #[test]
    fn architecture_from_exes_in_variable_directory() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file_if_running_x64(
            &*[VARIABLE_0, br"\Test App.exe"].concat(),
            &pe(IMAGE_FILE_MACHINE_AMD64),
            &pe(IMAGE_FILE_MACHINE_I386),
        );

        assert_eq!(analyze(&installer).architecture, Architecture::X86);
    }

    /// An MSIX package without an architecture doesn't contain any executable code.
    #[rstest]
    #[case::with_exe(Some(IMAGE_FILE_MACHINE_AMD64), Architecture::X64)]
    #[case::without_exe(None, Architecture::Neutral)]
    fn msix_without_architecture_is_neutral(
        #[case] exe: Option<u16>,
        #[case] expected: Architecture,
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file("TestApp.msix", &msix_without_architecture());
        if let Some(machine) = exe {
            installer.extract_file("TestApp.exe", &pe(machine));
        }

        assert_eq!(analyze(&installer).architecture, expected);
    }

    #[rstest]
    #[case::exe("Test App.exe", &pe(IMAGE_FILE_MACHINE_AMD64))]
    #[case::msix("TestApp.msix", &msix("x64"))]
    fn helper_does_not_change_architecture(
        #[case] name: &str,
        #[case] app: &[u8],
        #[values(false, true)] is_solid: bool,
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, is_solid);
        installer.extract_file("vc_redist.x64.exe", &pe(IMAGE_FILE_MACHINE_I386));
        installer.extract_file(name, app);
        installer.extract_file("Uninstall.exe", &pe(IMAGE_FILE_MACHINE_I386));

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    /// Variables are often reused, so their final values can be unrelated to the file.
    #[test]
    fn architecture_from_exe_named_by_variable() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.push(TestInstaller::APP_NAME);
        installer.pop_to_0();
        installer.extract_exe_named_by_0(&pe(IMAGE_FILE_MACHINE_AMD64));
        installer.extract_file("Test Helper.exe", &pe(IMAGE_FILE_MACHINE_I386));
        installer.push("vc_redist");
        installer.pop_to_0();

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    #[test]
    fn helper_named_by_variable_does_not_change_architecture() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.push("vc_redist");
        installer.pop_to_0();
        installer.extract_exe_named_by_0(&pe(IMAGE_FILE_MACHINE_I386));
        installer.extract_file("TestApp.exe", &pe(IMAGE_FILE_MACHINE_AMD64));
        installer.push(TestInstaller::APP_NAME);
        installer.pop_to_0();

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    #[rstest]
    #[case::app_first([TestInstaller::APP_NAME, "vc_redist"])]
    #[case::app_last(["vc_redist", TestInstaller::APP_NAME])]
    fn architecture_from_exe_extracted_with_different_names(#[case] names: [&str; 2]) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_exe_for_each_name(names, &pe(IMAGE_FILE_MACHINE_AMD64));
        installer.extract_file("Test Helper.exe", &pe(IMAGE_FILE_MACHINE_I386));

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    #[test]
    fn architecture_from_deleted_msix() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file(r"Temp\TestApp.msix", &msix("x64"));
        installer.remove_directory("Temp");

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    /// 16-bit executables have an `NE` header, and MS-DOS executables don't have either.
    #[rstest]
    #[case::invalid_dos_signature(b"MZ", b"\0\0")]
    #[case::invalid_pe_signature(b"PE\0\0", b"NE\0\0")]
    fn invalid_exe_is_not_used_for_architecture(#[case] signature: &[u8], #[case] invalid: &[u8]) {
        let mut exe = pe(IMAGE_FILE_MACHINE_AMD64);
        let offset = memchr::memmem::find(&exe, signature).unwrap();
        exe[offset..offset + invalid.len()].copy_from_slice(invalid);
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file("Test App.exe", &exe);

        assert_eq!(analyze(&installer).architecture, Architecture::X86);
    }

    #[test]
    fn architecture_from_stored_exe_in_compressed_installer() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_stored_file("Test App.exe", &pe(IMAGE_FILE_MACHINE_AMD64));

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    #[rstest]
    fn uninstaller_is_not_used_for_architecture(#[values(false, true)] is_solid: bool) {
        let mut installer = TestInstaller::new(Compression::Zlib, is_solid);
        installer.write_uninstaller("Uninstall.exe");

        assert_eq!(analyze(&installer).architecture, Architecture::X86);
    }

    #[rstest]
    #[case::default(TestInstaller::write_uninstaller)]
    #[case::finalized(TestInstaller::write_finalized_uninstaller)]
    fn architecture_from_msix_with_uninstaller(
        #[case] write_uninstaller: fn(&mut TestInstaller, &str),
        #[values(false, true)] is_solid: bool,
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, is_solid);
        installer.extract_file("TestApp.msix", &msix("x64"));
        write_uninstaller(&mut installer, "Uninstall.exe");

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    #[rstest]
    #[case::zlib(Compression::Zlib, false)]
    #[case::zlib_solid(Compression::Zlib, true)]
    #[case::lzma(Compression::Lzma(false), false)]
    #[case::lzma_solid(Compression::Lzma(false), true)]
    #[case::uncompressed(Compression::None, false)]
    fn architecture_from_msix(#[case] compression: Compression, #[case] is_solid: bool) {
        let mut installer = TestInstaller::new(compression, is_solid);
        installer.extract_file("Microsoft.VCLibs.appx", &msix("x86"));
        installer.extract_file("TestApp.msix", &msix("x64"));
        installer.extract_file("Microsoft.WindowsAppRuntime.msix", &msix("arm64"));

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }

    /// If the bundle contains the app for several architectures, it can be installed on x86 systems
    /// if one of them is x86.
    #[rstest]
    #[case::x64(&["x64"], Architecture::X64)]
    #[case::x64_and_arm64(&["arm64", "x64"], Architecture::X64)]
    #[case::x86_and_x64(&["x64", "x86"], Architecture::X86)]
    fn architecture_from_msix_bundle(
        #[case] architectures: &[&str],
        #[case] expected: Architecture,
        #[values("msixbundle", "appxbundle")] extension: &str,
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_file("Microsoft.VCLibs.appx", &msix("arm64"));
        installer.extract_file(format!("TestApp.{extension}"), &msix_bundle(architectures));

        assert_eq!(analyze(&installer).architecture, expected);
    }

    #[test]
    fn architecture_from_stored_msix_in_compressed_installer() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.extract_stored_file("TestApp.msix", &msix("x64"));
        installer.extract_file("readme.txt", &vec![0; 1 << 17]);

        assert_eq!(analyze(&installer).architecture, Architecture::X64);
    }
}
