use std::{collections::BTreeSet, sync::Arc};

use compact_str::CompactString;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use winget_types::{
    Version,
    installer::{AppsAndFeaturesEntry, Architecture, Installer, InstallerType},
};

/// Keep presence separate from the typed value so false, null and empty lists can
/// replace inherited values. Clones share the patch across archive entries.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct InstallerOverrides(Option<Arc<Patch>>);

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct Patch {
    fields: BTreeSet<&'static str>,
    values: Installer,
    entries: Vec<EntryPatch>,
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
            "Architecture" => architecture: Architecture,
            "NestedInstallerFiles" => nested_installer_files: Vec<NestedInstallerFile>,
            "InstallerUrl" => url: String,
            "InstallModes" => install_modes: Vec<InstallMode>,
            "InstallerSwitches" => switches: InstallerSwitches,
            "Commands" => commands: Vec<String>,
            "Protocols" => protocols: Vec<String>,
            "FileExtensions" => file_extensions: Vec<String>,
            "Dependencies" => dependencies: Dependencies,
            "Capabilities" => capabilities: Vec<String>,
            "RestrictedCapabilities" => restricted_capabilities: Vec<String>,
            "InstallerAbortsTerminal" => aborts_terminal: bool,
            "InstallLocationRequired" => install_location_required: bool,
            "RequireExplicitUpgrade" => require_explicit_upgrade: bool,
            "DisplayInstallWarnings" => display_install_warnings: bool,
            "UnsupportedOSArchitectures" => unsupported_os_architectures: Vec<OSArchitecture>,
            "UnsupportedArguments" => unsupported_arguments: Vec<UnsupportedArgument>,
            "InstallationMetadata" => installation_metadata: InstallationMetadata,
            "DownloadCommandProhibited" => download_command_prohibited: bool,
            "ArchiveBinariesDependOnPath" => archive_binaries_depend_on_path: bool,
            nullable {
                "InstallerLocale" => locale: String,
                "MinimumOSVersion" => minimum_os_version: String,
                "InstallerType" => r#type: InstallerType,
                "NestedInstallerType" => nested_installer_type: NestedInstallerType,
                "Scope" => scope: Scope,
                "SignatureSha256" => signature_sha_256: String,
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
            special {
                "AppsAndFeaturesEntries" => apps_and_features_entries: Vec<AppsAndFeaturesEntryOverride>,
                "InstallerSuccessCodes" => installer_success_codes: Vec<i64>,
                "ExpectedReturnCodes" => expected_return_codes: Vec<ExpectedReturnCode>,
            }
            // Entry fields have a native value type and a wire representation.
            entries {
                "DisplayName" => display_name: CompactString => String,
                "Publisher" => publisher: CompactString => String,
                "DisplayVersion" => display_version: Version => String,
                "ProductCode" => product_code: String => String,
                "UpgradeCode" => upgrade_code: String => String,
                "InstallerType" => installer_type: InstallerType => InstallerType,
            }
        }
    };
}

macro_rules! installer_fields {
    (
        $($name:literal => $field:ident: $ty:ty,)*
        nullable { $($nullable:literal => $optional:ident: $optional_ty:ty,)* }
        special { $($special:literal => $extra:ident: $extra_ty:ty,)* }
        entries { $($key:literal => $entry:ident: $native:ty => $wire:ty,)* }
    ) => {
        const FIELDS: &[&str] = &[$($name,)* $($nullable,)* $($special,)*];
        installer_fields!(@direct $($name => $field,)* $($nullable => $optional,)*);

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
    (@direct $($name:literal => $field:ident,)+) => {
        fn parse_field(installer: &mut Installer, name: &str, value: Value) -> serde_json::Result<()> {
            match name {
                $($name => installer.$field = serde_json::from_value(value)?,)+
                _ => unreachable!("special fields are parsed separately"),
            }
            Ok(())
        }

        fn apply_fields(patch: &Patch, installer: &mut Installer) {
            for field in &patch.fields {
                match *field {
                    $($name => installer.$field.clone_from(&patch.values.$field),)+
                    _ => {}
                }
            }
        }
    }
}

installer_override_fields!(installer_fields);

impl InstallerOverrides {
    pub(super) fn parse(
        entries: impl IntoIterator<Item = (String, Value)>,
    ) -> Result<Self, String> {
        let mut fields = BTreeSet::new();
        let mut values = Installer::default();
        let mut codes = Map::new();
        let mut entry_patches = Vec::new();
        for (key, value) in entries {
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
            if name == "AppsAndFeaturesEntries" {
                entry_patches = serde_json::from_value(value)
                    .map_err(|error| format!("Invalid {name}: {error}"))?;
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
        if !codes.is_empty() {
            values.return_codes = serde_json::from_value(Value::Object(codes))
                .map_err(|error| format!("Invalid installer return codes: {error}"))?;
        }
        Ok(Self(Some(Arc::new(Patch {
            fields,
            values,
            entries: entry_patches,
        }))))
    }

    #[must_use]
    pub fn architecture(&self) -> Option<Architecture> {
        let patch = self.0.as_ref()?;
        patch
            .fields
            .contains("Architecture")
            .then_some(patch.values.architecture)
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.0
            .as_ref()
            .is_some_and(|patch| patch.fields.contains(name))
    }

    /// Use explicit archive paths and type before inspecting the contents.
    #[must_use]
    pub fn analysis_hints(
        &self,
        previous: Option<&Installer>,
    ) -> (Option<InstallerType>, Vec<String>) {
        let source = |field| {
            if self.contains(field) {
                self.0.as_ref().map(|patch| &patch.values)
            } else {
                previous
            }
        };
        let installer_type = source("InstallerType").and_then(|installer| installer.r#type);
        let paths = source("NestedInstallerFiles")
            .into_iter()
            .flat_map(|installer| &installer.nested_installer_files)
            .map(|file| file.relative_file_path.to_string())
            .collect();
        (installer_type, paths)
    }

    pub fn apply(&self, installer: &mut Installer) {
        let Some(patch) = &self.0 else { return };
        apply_fields(patch, installer);
        if patch.fields.contains("AppsAndFeaturesEntries") {
            let entries = &mut installer.apps_and_features_entries;
            if patch.entries.is_empty() {
                entries.clear();
            } else {
                // Keep indexes stable across analysis, manifest merge and normalization.
                while entries.iter().len() < patch.entries.len() {
                    entries.push(AppsAndFeaturesEntry::default());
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
    use winget_types::{
        installer::{InstallerManifest, Scope},
        locale::DefaultLocaleManifest,
    };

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
        let mut installer = Installer::default();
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
            url: url.inner().clone(),
            architecture: Architecture::X64,
            scope: Some(Scope::Machine),
            r#type: Some(InstallerType::Exe),
            commands: ["old".parse().unwrap()].into(),
            ..Installer::default()
        };
        let mut update = InstallerUpdate::from(previous.clone());
        let digest =
            winget_types::Sha256String::hash_from_reader(&b"downloaded installer"[..]).unwrap();
        update.installer.sha_256 = digest;
        update.apply_overrides(&url.overrides);
        let mut manifest = InstallerManifest {
            require_explicit_upgrade: true,
            installers: vec![previous],
            ..InstallerManifest::default()
        };
        let patches = manifest.update_installers(&[update], &HashMap::new());
        manifest.normalize_with_overrides(&DefaultLocaleManifest::default(), &patches);
        manifest.flatten();
        let installer = &manifest.installers[0];
        assert_eq!(installer.locale.as_ref().unwrap().to_string(), "fr-FR");
        assert_eq!(installer.sha_256, digest);
        assert_eq!(installer.scope, None);
        assert!(!installer.require_explicit_upgrade);
        assert!(installer.commands.is_empty());
        assert_eq!(installer.r#type, Some(InstallerType::Portable));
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
            url: url.inner().clone(),
            architecture: Architecture::X64,
            r#type: Some(InstallerType::Wix),
            product_code: Some("product".into()),
            apps_and_features_entries: serde_json::from_value(json!([
                { "DisplayName": "SUMO", "ProductCode": "product", "UpgradeCode": "shared" },
                { "Publisher": "Other", "UpgradeCode": "unrelated" }
            ]))
            .unwrap(),
            ..Installer::default()
        };
        let mut update = InstallerUpdate::from(detected.clone());
        update.apply_overrides(&url.overrides);
        let mut manifest = InstallerManifest {
            installers: vec![detected],
            ..InstallerManifest::default()
        };
        let patches = manifest.update_installers(&[update], &HashMap::new());
        manifest.normalize_with_overrides(&DefaultLocaleManifest::default(), &patches);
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
            ..Installer::default()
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
            ..Installer::default()
        };
        url.overrides.apply(&mut installer);
        let mut manifest = InstallerManifest {
            installers: vec![installer],
            ..InstallerManifest::default()
        };
        manifest.normalize_with_overrides(&DefaultLocaleManifest::default(), &[url.overrides]);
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
