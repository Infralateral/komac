use std::{collections::BTreeSet, sync::Arc};

use serde_json::{Map, Value};
use winget_types::installer::{Architecture, Installer, InstallerType};

/// Keep presence separate from the typed value so false, null and empty lists can
/// replace inherited values. Clones share the patch across archive entries.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct InstallerOverrides(Option<Arc<Patch>>);

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct Patch {
    fields: BTreeSet<&'static str>,
    values: Installer,
}

macro_rules! installer_fields {
    ($($name:literal => $field:ident),+ $(,)?) => {
        const FIELDS: &[&str] = &[$($name,)+ "InstallerSuccessCodes", "ExpectedReturnCodes"];

        fn parse_field(installer: &mut Installer, name: &str, value: Value) -> serde_json::Result<()> {
            match name {
                $($name => installer.$field = serde_json::from_value(value)?,)+
                _ => unreachable!("return codes are parsed together"),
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

installer_fields! {
    "InstallerLocale" => locale,
    "Platform" => platform,
    "MinimumOSVersion" => minimum_os_version,
    "Architecture" => architecture,
    "InstallerType" => r#type,
    "NestedInstallerType" => nested_installer_type,
    "NestedInstallerFiles" => nested_installer_files,
    "Scope" => scope,
    "InstallerUrl" => url,
    "SignatureSha256" => signature_sha_256,
    "InstallModes" => install_modes,
    "InstallerSwitches" => switches,
    "UpgradeBehavior" => upgrade_behavior,
    "Commands" => commands,
    "Protocols" => protocols,
    "FileExtensions" => file_extensions,
    "Dependencies" => dependencies,
    "PackageFamilyName" => package_family_name,
    "ProductCode" => product_code,
    "Capabilities" => capabilities,
    "RestrictedCapabilities" => restricted_capabilities,
    "Markets" => markets,
    "InstallerAbortsTerminal" => aborts_terminal,
    "ReleaseDate" => release_date,
    "InstallLocationRequired" => install_location_required,
    "RequireExplicitUpgrade" => require_explicit_upgrade,
    "DisplayInstallWarnings" => display_install_warnings,
    "UnsupportedOSArchitectures" => unsupported_os_architectures,
    "UnsupportedArguments" => unsupported_arguments,
    "AppsAndFeaturesEntries" => apps_and_features_entries,
    "ElevationRequirement" => elevation_requirement,
    "InstallationMetadata" => installation_metadata,
    "DownloadCommandProhibited" => download_command_prohibited,
    "RepairBehavior" => repair_behavior,
    "ArchiveBinariesDependOnPath" => archive_binaries_depend_on_path,
    "Authentication" => authentication,
    "DesiredStateConfiguration" => desired_state_configuration,
}

impl InstallerOverrides {
    pub(super) fn parse(
        entries: impl IntoIterator<Item = (String, Value)>,
    ) -> Result<Self, String> {
        let mut fields = BTreeSet::new();
        let mut values = Installer::default();
        let mut codes = Map::new();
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
            if matches!(name, "InstallerSuccessCodes" | "ExpectedReturnCodes") {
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
        Ok(Self(Some(Arc::new(Patch { fields, values }))))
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
