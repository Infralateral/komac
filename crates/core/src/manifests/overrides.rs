use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use winget_types::{
    BoundedString, BoundedVec,
    enumset::EnumSet,
    installer::{
        AppsAndFeaturesEntry, Architecture, Capabilities, DisplayVersion, Installer, InstallerType,
        PartialInstaller,
    },
};

/// Keep presence separate from the typed value so false, null and empty lists can
/// replace inherited values. Clones share the patch across archive entries.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct InstallerOverrides(Option<Arc<Patch>>);

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct Patch {
    fields: BTreeSet<&'static str>,
    values: PartialInstaller,
    entries: BoundedVec<EntryPatch, 128>,
    objects: BTreeMap<&'static str, ObjectFields>,
}

#[derive(Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct ObjectFields {
    supplied: BTreeSet<&'static str>,
}

impl ObjectFields {
    fn parse(
        name: &str,
        allowed: &'static [&'static str],
        value: &mut Value,
    ) -> Result<Self, String> {
        if value.is_null() {
            *value = Value::Object(Map::new());
            return Ok(Self {
                supplied: allowed.iter().copied().collect(),
            });
        }
        let map = value
            .as_object()
            .ok_or_else(|| format!("Invalid {name}: expected an object or null"))?;
        let mut fields = Self::default();
        for key in map.keys() {
            let field = allowed
                .iter()
                .copied()
                .find(|&field| field == key)
                .ok_or_else(|| format!("Unknown {name} field {key:?}"))?;
            fields.supplied.insert(field);
        }
        Ok(fields)
    }
}

/// An omitted field inherits its value. An explicit null removes it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum Change<T> {
    #[default]
    Keep,
    Set(Option<T>),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Change<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::deserialize(deserializer).map(Self::Set)
    }
}

impl<T: Clone> Change<T> {
    fn apply(&self, target: &mut Option<T>) {
        if let Self::Set(value) = self {
            target.clone_from(value);
        }
    }
}

/// Manifest keys, installer fields and their wire types. Both the parser and
/// the Node declarations consume this list. Special fields merge separately.
#[doc(hidden)]
#[macro_export]
macro_rules! installer_override_fields {
    ($emit:ident) => {
        $emit! {
            "Platform" => platform: Vec<Platform>,
            "NestedInstallerFiles" => nested_installer_files: Vec<NestedInstallerFile>,
            "InstallModes" => install_modes: Vec<InstallMode>,
            "Commands" => commands: Vec<String>,
            "Protocols" => protocols: Vec<String>,
            "FileExtensions" => file_extensions: Vec<String>,
            "UnsupportedOSArchitectures" => unsupported_os_architectures: Vec<OSArchitecture>,
            "UnsupportedArguments" => unsupported_arguments: Vec<UnsupportedArgument>,
            nullable {
                "InstallerAbortsTerminal" => aborts_terminal: bool,
                "InstallLocationRequired" => install_location_required: bool,
                "RequireExplicitUpgrade" => require_explicit_upgrade: bool,
                "DisplayInstallWarnings" => display_install_warnings: bool,
                "DownloadCommandProhibited" => download_command_prohibited: bool,
                "ArchiveBinariesDependOnPath" => archive_binaries_depend_on_path: bool,
                "InstallerLocale" => locale: String,
                "MinimumOSVersion" => minimum_os_version: String,
                "InstallerType" => r#type: InstallerType,
                "NestedInstallerType" => nested_installer_type: NestedInstallerType,
                "Scope" => scope: Scope,
                "SignatureSha256" => signature_sha256: String,
                "UpgradeBehavior" => upgrade_behavior: UpgradeBehavior,
                "PackageFamilyName" => package_family_name: String,
                "ProductCode" => product_code: String,
                "Markets" => markets: Markets,
                "ReleaseDate" => release_date: String,
                "ElevationRequirement" => elevation_requirement: ElevationRequirement,
                "RepairBehavior" => repair_behavior: RepairBehavior,
                "Authentication" => authentication: Authentication,
                "DesiredStateConfiguration" => desired_state_configuration: DesiredStateConfiguration,
            }
            objects {
                "InstallerSwitches" => switches: InstallerSwitches {
                    "Silent" => silent: String,
                    "SilentWithProgress" => silent_with_progress: String,
                    "Interactive" => interactive: String,
                    "InstallLocation" => install_location: String,
                    "Log" => log: String,
                    "Upgrade" => upgrade: String,
                    "Custom" => custom: String,
                    "Repair" => repair: String,
                }
                "InstallationMetadata" => installation_metadata: InstallationMetadata {
                    "DefaultInstallLocation" => default_install_location: String,
                    "Files" => files: Vec<InstalledFile>,
                }
                "Dependencies" => dependencies: Dependencies {
                    "WindowsFeatures" => windows_features: Vec<String>,
                    "WindowsLibraries" => windows_libraries: Vec<String>,
                    "PackageDependencies" => packages: Vec<PackageDependency>,
                    "ExternalDependencies" => external: Vec<String>,
                }
            }
            special {
                "Architecture" => architecture: Architecture,
                "InstallerUrl" => url: String,
                "RestrictedCapabilities" => restricted_capabilities: Vec<String>,
                "Capabilities" => capabilities: Vec<String>,
                "AppsAndFeaturesEntries" => apps_and_features_entries: Vec<AppsAndFeaturesEntryOverride>,
                "InstallerSuccessCodes" => installer_success_codes: Vec<i64>,
                "ExpectedReturnCodes" => expected_return_codes: Vec<ExpectedReturnCode>,
            }
            // Entry fields have a native value type and a wire representation.
            entries {
                "DisplayName" => display_name: BoundedString<256> => String,
                "Publisher" => publisher: BoundedString<256> => String,
                "DisplayVersion" => display_version: DisplayVersion => String,
                "ProductCode" => product_code: BoundedString<255> => String,
                "UpgradeCode" => upgrade_code: BoundedString<255> => String,
                "InstallerType" => installer_type: InstallerType => InstallerType,
            }
        }
    };
}

macro_rules! installer_fields {
    (
        $($name:literal => $field:ident: $ty:ty,)*
        nullable { $($nullable:literal => $optional:ident: $optional_ty:ty,)* }
        objects { $($object:literal => $member:ident: $model:ident {
            $($property:literal => $part:ident: $part_ty:ty,)*
        })* }
        special { $($special:literal => $extra:ident: $extra_ty:ty,)* }
        entries { $($key:literal => $entry:ident: $native:ty => $wire:ty,)* }
    ) => {
        const FIELDS: &[&str] = &[$($name,)* $($nullable,)* $($object,)* $($special,)*];
        fn parse_field(installer: &mut PartialInstaller, name: &str, value: Value) -> serde_json::Result<()> {
            match name {
                "Architecture" => installer.architecture = Some(serde_json::from_value(value)?),
                "InstallerUrl" => installer.url = Some(serde_json::from_value(value)?),
                $($name => installer.$field = serde_json::from_value(value)?,)*
                $($nullable => installer.$optional = serde_json::from_value(value)?,)*
                $($object => installer.$member = serde_json::from_value(value)?,)*
                _ => unreachable!("special fields are parsed separately"),
            }
            Ok(())
        }

        fn apply_fields(patch: &Patch, installer: &mut Installer) {
            if let Some(architecture) = patch.values.architecture {
                installer.architecture = architecture;
            }
            if let Some(url) = &patch.values.url {
                installer.url.clone_from(url);
            }
            for field in &patch.fields {
                match *field {
                    $($name => installer.$field.clone_from(&patch.values.$field),)*
                    $($nullable => installer.$optional.clone_from(&patch.values.$optional),)*
                    _ => {}
                }
            }
        }

        fn object_keys(name: &str) -> Option<&'static [&'static str]> {
            match name {
                $($object => Some(&[$($property,)*]),)*
                _ => None,
            }
        }

        fn apply_objects(patch: &Patch, installer: &mut Installer) {
            $(
                if let Some(fields) = patch.objects.get($object) {
                    $(
                        if fields.supplied.contains($property) {
                            installer.$member.$part.clone_from(&patch.values.$member.$part);
                        }
                    )*
                }
            )*
        }

        #[derive(Debug, Default, Deserialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
        #[serde(default, deny_unknown_fields)]
        struct EntryPatch {
            $(
                #[serde(rename = $key)]
                $entry: Change<$native>,
            )*
        }

        impl EntryPatch {
            fn apply(&self, entry: &mut AppsAndFeaturesEntry) {
                $(self.$entry.apply(&mut entry.$entry);)*
            }
        }
    };
}

installer_override_fields!(installer_fields);

impl InstallerOverrides {
    pub(super) fn parse(
        entries: impl IntoIterator<Item = (String, Value)>,
    ) -> Result<Self, String> {
        let mut fields = BTreeSet::new();
        let mut values = PartialInstaller::default();
        let mut codes = Map::new();
        let mut capabilities = Map::new();
        let mut entry_patches = BoundedVec::new();
        let mut objects = BTreeMap::new();
        for (key, mut value) in entries {
            if key.eq_ignore_ascii_case("InstallerSha256") {
                return Err(
                    "InstallerSha256 is computed from the download and cannot be overridden".into(),
                );
            }
            let name = FIELDS
                .iter()
                .copied()
                .find(|name| name.eq_ignore_ascii_case(&key))
                .ok_or_else(|| format!("Unknown installer field {key:?}"))?;
            if !fields.insert(name) {
                return Err(format!("Duplicate installer override {name}"));
            }
            if let Some(allowed) = object_keys(name) {
                objects.insert(name, ObjectFields::parse(name, allowed, &mut value)?);
            }
            if name == "AppsAndFeaturesEntries" {
                entry_patches = serde_json::from_value(value)
                    .map_err(|error| format!("Invalid {name}: {error}"))?;
            } else if matches!(name, "Capabilities" | "RestrictedCapabilities") {
                capabilities.insert(name.to_owned(), value);
            } else if matches!(name, "InstallerSuccessCodes" | "ExpectedReturnCodes") {
                codes.insert(name.to_owned(), value);
            } else {
                parse_field(&mut values, name, value)
                    .map_err(|error| format!("Invalid {name}: {error}"))?;
            }
        }
        if fields.is_empty() {
            return Ok(Self::default());
        }
        if !capabilities.is_empty() {
            values.capabilities = serde_json::from_value(Value::Object(capabilities))
                .map_err(|error| format!("Invalid capabilities: {error}"))?;
        }
        if !codes.is_empty() {
            values.return_codes = serde_json::from_value(Value::Object(codes))
                .map_err(|error| format!("Invalid installer return codes: {error}"))?;
        }
        Ok(Self(Some(Arc::new(Patch {
            fields,
            values,
            entries: entry_patches,
            objects,
        }))))
    }

    #[must_use]
    pub fn architecture(&self) -> Option<Architecture> {
        self.0.as_ref()?.values.architecture
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.0
            .as_ref()
            .is_some_and(|patch| patch.fields.contains(name))
    }

    #[must_use]
    pub fn contains_switch(&self, name: &str) -> bool {
        self.0
            .as_ref()
            .and_then(|patch| patch.objects.get("InstallerSwitches"))
            .is_some_and(|fields| fields.supplied.contains(name))
    }

    /// Use explicit archive paths and type before inspecting the contents.
    #[must_use]
    pub fn analysis_hints(
        &self,
        previous: Option<&Installer>,
    ) -> (Option<InstallerType>, Vec<String>) {
        let installer_type = match self
            .0
            .as_ref()
            .filter(|patch| patch.fields.contains("InstallerType"))
        {
            Some(patch) => patch.values.r#type,
            None => previous.and_then(|installer| installer.r#type),
        };
        let paths = match self
            .0
            .as_ref()
            .filter(|patch| patch.fields.contains("NestedInstallerFiles"))
        {
            Some(patch) => Some(&patch.values.nested_installer_files),
            None => previous.map(|installer| &installer.nested_installer_files),
        }
        .into_iter()
        .flatten()
        .map(|file| file.relative_file_path.to_string())
        .collect();
        (installer_type, paths)
    }

    pub fn apply(&self, installer: &mut Installer) {
        self.apply_before_inheritance(installer);
        self.apply_objects(installer);
    }

    pub(crate) fn apply_objects(&self, installer: &mut Installer) {
        if let Some(patch) = &self.0 {
            apply_objects(patch, installer);
        }
    }

    // WinGet inherits Dependencies as a unit. A partial override applied before
    // inheritance would hide unrelated dependency categories from the manifest.
    pub(crate) fn apply_before_inheritance(&self, installer: &mut Installer) {
        let Some(patch) = &self.0 else { return };
        apply_fields(patch, installer);
        let unrestricted = patch.fields.contains("Capabilities");
        let restricted = patch.fields.contains("RestrictedCapabilities");
        if unrestricted || restricted {
            let inherited = Capabilities::new(
                if unrestricted {
                    EnumSet::empty()
                } else {
                    installer.capabilities.unrestricted()
                },
                if restricted {
                    EnumSet::empty()
                } else {
                    installer.capabilities.restricted()
                },
            );
            installer.capabilities = patch.values.capabilities.or(inherited);
        }
        if patch.fields.contains("AppsAndFeaturesEntries") {
            let entries = &mut installer.apps_and_features_entries;
            if patch.entries.is_empty() {
                entries.clear();
            } else {
                // Keep indexes stable across analysis, manifest merge and normalization.
                while entries.iter().len() < patch.entries.len() {
                    entries
                        .push(AppsAndFeaturesEntry::default())
                        .expect("override count is bounded");
                }
                for (entry, change) in entries.iter_mut().zip(&patch.entries) {
                    change.apply(entry);
                }
            }
        }
        let success = patch.fields.contains("InstallerSuccessCodes");
        let expected = patch.fields.contains("ExpectedReturnCodes");
        if success || expected {
            let mut codes = patch.values.return_codes.clone();
            if !success {
                for code in installer.return_codes.success_codes() {
                    let _ = codes.insert_success_code(*code);
                }
            }
            if !expected {
                for code in installer.return_codes.expected_return_codes() {
                    let _ = codes.insert_expected_return_code(code.clone());
                }
            }
            installer.return_codes = codes;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::json;
    use winget_types::installer::{InstallerManifest, Scope};

    use super::*;
    use crate::{analysis::InstallerUpdate, manifests::Url, traits::InstallerManifestExt};

    #[test]
    fn parses_manifest_values_without_changing_the_download_url() {
        let url: Url = r#"https://example.com/a.exe?key=a=b|arm64|scope=user|InstallerType=exe|InstallerSwitches={"Silent":"/S=1"}|Commands=["app"]|InstallerSuccessCodes=[3010]|ProductCode={ABC}|ReleaseDate=2024-02-29"#.parse().unwrap();
        assert_eq!(
            url.original_url().as_str(),
            "https://example.com/a.exe?key=a=b"
        );
        assert_eq!(url.as_str(), url.original_url().as_str());
        let mut installer = Installer::new(
            Architecture::X64,
            "https://example.com/app.exe".parse().unwrap(),
            [0xAB; 32].into(),
        );
        url.overrides.apply(&mut installer);
        assert_eq!(installer.architecture, Architecture::Arm64);
        assert_eq!(installer.scope, Some(Scope::User));
        assert_eq!(installer.r#type, Some(InstallerType::Exe));
        let value = serde_json::to_value(installer).unwrap();
        assert_eq!(value["InstallerSwitches"]["Silent"], "/S=1");
        assert_eq!(value["Commands"], json!(["app"]));
        assert_eq!(value["InstallerSuccessCodes"], json!([3010]));
        assert_eq!(value["ProductCode"], "{ABC}");
        assert_eq!(value["ReleaseDate"], "2024-02-29");
    }

    #[test]
    fn preserves_explicit_defaults_and_locale_through_manifest_update() {
        let url: Url = "https://example.com/a.exe|Architecture=x64|Scope=null|InstallerLocale=fr-FR|RequireExplicitUpgrade=false|Commands=[]|InstallerType=portable".parse().unwrap();
        let previous = Installer {
            scope: Some(Scope::Machine),
            r#type: Some(InstallerType::Exe),
            commands: ["old".parse().unwrap()].into(),
            ..Installer::new(Architecture::X64, url.inner().clone(), [0xAB; 32].into())
        };
        let mut update = InstallerUpdate::from(previous.clone());
        let digest =
            winget_types::Sha256String::hash_from_reader(&b"downloaded installer"[..]).unwrap();
        update.installer.sha256 = digest;
        update.apply_overrides(&url.overrides);
        let mut manifest = InstallerManifest {
            require_explicit_upgrade: Some(true),
            installers: [previous].into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let patches = manifest
            .update_installers(&[update], &HashMap::new())
            .unwrap();
        manifest.normalize_with_overrides(&crate::manifests::EXAMPLE_LOCALE, &patches);
        manifest.flatten();
        let installer = &manifest.installers[0];
        assert_eq!(installer.locale.as_ref().unwrap().to_string(), "fr-FR");
        assert_eq!(installer.sha256, digest);
        assert_eq!(installer.scope, None);
        assert_eq!(installer.require_explicit_upgrade, Some(false));
        assert!(installer.commands.is_empty());
        assert_eq!(installer.r#type, Some(InstallerType::Portable));
    }

    #[test]
    fn patches_individual_fields_after_inheriting_the_previous_manifest() {
        let url = Url::with_overrides(
            "https://example.com/app.exe",
            [
                (
                    "InstallerSwitches".into(),
                    json!({"Custom": null, "Silent": "/new"}),
                ),
                (
                    "InstallationMetadata".into(),
                    json!({"DefaultInstallLocation": null}),
                ),
                (
                    "Dependencies".into(),
                    json!({
                        "WindowsLibraries": ["new"],
                        "WindowsFeatures": [],
                        "ExternalDependencies": null
                    }),
                ),
            ],
        )
        .unwrap();
        let installer = Installer {
            r#type: Some(InstallerType::Exe),
            ..Installer::new(Architecture::X64, url.inner().clone(), [0xAB; 32].into())
        };
        let mut update = InstallerUpdate::from(Installer {
            switches: serde_json::from_value(json!({"Log": "/log"})).unwrap(),
            ..installer.clone()
        });
        update.apply_overrides(&url.overrides);
        let mut manifest = InstallerManifest {
            switches: serde_json::from_value(json!({
                "Silent": "/old", "SilentWithProgress": "/progress", "Custom": "/remove"
            }))
            .unwrap(),
            installation_metadata: serde_json::from_value(json!({
                "DefaultInstallLocation": "old",
                "Files": [{"RelativeFilePath": "app.exe", "FileType": "launch"}]
            }))
            .unwrap(),
            dependencies: serde_json::from_value(json!({
                "WindowsLibraries": ["old"], "WindowsFeatures": ["old"],
                "ExternalDependencies": ["old"],
                "PackageDependencies": [{"PackageIdentifier": "Example.Library"}]
            }))
            .unwrap(),
            installers: [installer].into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let patches = manifest
            .update_installers(&[update], &HashMap::new())
            .unwrap();
        manifest.normalize_with_overrides(&crate::manifests::EXAMPLE_LOCALE, &patches);
        manifest.flatten();
        let result = serde_json::to_value(&manifest.installers[0]).unwrap();
        assert_eq!(
            result["InstallerSwitches"],
            json!({
                "Silent": "/new", "SilentWithProgress": "/progress", "Log": "/log"
            })
        );
        assert_eq!(
            result["InstallationMetadata"],
            json!({
                "Files": [{"RelativeFilePath": "app.exe", "FileType": "launch"}]
            })
        );
        assert_eq!(
            result["Dependencies"],
            json!({
                "WindowsLibraries": ["new"],
                "PackageDependencies": [{"PackageIdentifier": "Example.Library"}]
            })
        );
    }

    #[test]
    fn nested_url_overrides_keep_omitted_fields_and_clear_explicit_lists() {
        let url: Url = r#"https://example.com/app.exe|InstallerSwitches={"Log":"/log"}|InstallationMetadata={"Files":[]}|Dependencies={}"#.parse().unwrap();
        let installer = Installer {
            switches: serde_json::from_value(json!({"Silent": "/S"})).unwrap(),
            installation_metadata: serde_json::from_value(json!({
                "DefaultInstallLocation": "App", "Files": [{"RelativeFilePath": "old.exe"}]
            }))
            .unwrap(),
            dependencies: serde_json::from_value(json!({"WindowsFeatures": ["One"]})).unwrap(),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };
        assert!(url.overrides.contains_switch("Log"));
        assert!(!url.overrides.contains_switch("Silent"));
        let mut update = InstallerUpdate::from(installer);
        update.apply_overrides(&url.overrides);
        let mut resolved = update.into_installer();
        url.overrides.apply(&mut resolved);
        let result = serde_json::to_value(&resolved).unwrap();
        assert_eq!(
            result["InstallerSwitches"],
            json!({"Silent": "/S", "Log": "/log"})
        );
        assert_eq!(
            result["InstallationMetadata"],
            json!({"DefaultInstallLocation": "App"})
        );
        assert_eq!(result["Dependencies"], json!({"WindowsFeatures": ["One"]}));
        let clear: Url = "https://example.com/app.exe|InstallerSwitches=null|InstallationMetadata=null|Dependencies=null".parse().unwrap();
        assert!(clear.overrides.contains_switch("Silent"));
        clear.overrides.apply(&mut resolved);
        assert!(resolved.switches.is_empty());
        assert!(resolved.installation_metadata.is_empty());
        assert!(resolved.dependencies.is_empty());
    }

    #[test]
    fn clears_only_the_requested_arp_field_through_manifest_update() {
        let url = Url::with_overrides(
            "https://example.com/sumo.msi",
            [(
                "AppsAndFeaturesEntries".into(),
                json!([{ "UpgradeCode": null }]),
            )],
        )
        .unwrap();
        let detected = Installer {
            r#type: Some(InstallerType::Wix),
            product_code: Some("product".parse().unwrap()),
            apps_and_features_entries: serde_json::from_value(json!([
                { "DisplayName": "SUMO", "ProductCode": "product", "UpgradeCode": "shared" },
                { "Publisher": "Other", "UpgradeCode": "unrelated" }
            ]))
            .unwrap(),
            ..Installer::new(Architecture::X64, url.inner().clone(), [0xAB; 32].into())
        };
        let mut update = InstallerUpdate::from(detected.clone());
        update.apply_overrides(&url.overrides);
        let mut manifest = InstallerManifest {
            installers: [detected].into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let patches = manifest
            .update_installers(&[update], &HashMap::new())
            .unwrap();
        manifest.normalize_with_overrides(&crate::manifests::EXAMPLE_LOCALE, &patches);
        manifest.flatten();
        let installer = &manifest.installers[0];
        assert_eq!(installer.product_code.as_deref(), Some("product"));
        assert_eq!(
            serde_json::to_value(&installer.apps_and_features_entries).unwrap(),
            json!([
                { "DisplayName": "SUMO", "ProductCode": "product" },
                { "Publisher": "Other", "UpgradeCode": "unrelated" }
            ])
        );
    }

    #[test]
    fn patches_and_extends_entries_by_index_and_clears_with_an_empty_list() {
        let mut installer = Installer {
            apps_and_features_entries: serde_json::from_value(json!([
                { "DisplayName": "App", "DisplayVersion": "1.0" }
            ]))
            .unwrap(),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };
        let url: Url = r#"https://example.com/app.msi|AppsAndFeaturesEntries=[{"DisplayVersion":"2.0"},{"InstallerType":"msi"}]"#.parse().unwrap();
        url.overrides.apply(&mut installer);
        url.overrides.apply(&mut installer);
        assert_eq!(
            serde_json::to_value(&installer.apps_and_features_entries).unwrap(),
            json!([
                { "DisplayName": "App", "DisplayVersion": "2.0" },
                { "InstallerType": "msi" }
            ])
        );
        let clear: Url = "https://example.com/app.msi|AppsAndFeaturesEntries=[]"
            .parse()
            .unwrap();
        clear.overrides.apply(&mut installer);
        assert!(installer.apps_and_features_entries.is_empty());
    }

    #[test]
    fn clearing_the_last_field_does_not_shift_later_patches() {
        let url: Url = r#"https://example.com/a.msi|AppsAndFeaturesEntries=[{"UpgradeCode":null},{"Publisher":"New"}]"#.parse().unwrap();
        let mut installer = Installer {
            apps_and_features_entries: serde_json::from_value(json!([
                { "UpgradeCode": "shared" },
                { "ProductCode": "other", "Publisher": "Old" }
            ]))
            .unwrap(),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };
        url.overrides.apply(&mut installer);
        let mut manifest = InstallerManifest {
            installers: [installer].into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        manifest.normalize_with_overrides(&crate::manifests::EXAMPLE_LOCALE, &[url.overrides]);
        manifest.flatten();
        assert_eq!(
            serde_json::to_value(&manifest.installers[0].apps_and_features_entries).unwrap(),
            json!([{ "Publisher": "New", "ProductCode": "other" }])
        );
    }

    #[test]
    fn rejects_installer_hash_in_url_and_structured_overrides() {
        let url = "https://example.com/app.exe";
        let hash = "A".repeat(64);
        for result in [
            format!("{url}|InstallerSha256={hash}").parse::<Url>(),
            Url::with_overrides(url, [("installerSha256".into(), hash.into())]),
        ] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("cannot be overridden")
            );
        }
    }

    #[test]
    fn rejects_invalid_or_duplicate_fields() {
        for suffix in [
            "Scope=bad",
            "ReleaseDate=2026-02-29",
            "BadField=true",
            "Scope=",
            "x64|Architecture=x86",
            "Commands=[",
            r#"InstallerSwitches={"Silient":null}"#,
            r#"InstallerSwitches={"Silent":false}"#,
            r#"InstallationMetadata={"Files":{}}"#,
            r#"Dependencies={"WindowsFeatures":123}"#,
            "Dependencies=[]",
            r#"AppsAndFeaturesEntries=[{"UpgradeCode":false}]"#,
            r#"AppsAndFeaturesEntries=[{"Unknown":null}]"#,
            r#"AppsAndFeaturesEntries={"UpgradeCode":null}"#,
            "invalid",
        ] {
            assert!(
                format!("https://example.com/a.exe|{suffix}")
                    .parse::<Url>()
                    .is_err(),
                "{suffix}"
            );
        }
    }
}
