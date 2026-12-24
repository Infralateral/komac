use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    mem,
};

use camino::{Utf8Path, Utf8PathBuf};
use itertools::Itertools;
use winget_types::{
    BoundedSet, Path, TooManyItemsError,
    installer::{
        AppsAndFeaturesEntry, Architecture, InstallationMetadata, Installer, InstallerManifest,
        InstallerType, NestedInstallerFiles, NestedInstallerType, Switches,
    },
    locale::DefaultLocaleManifest,
    url::HttpUrl,
};

use crate::{
    analysis::{InstallerUpdate, Optional, extensions::FileExtension},
    manifests::InstallerOverrides,
    match_installers::{match_installers, unmatched_installers},
};

pub trait InstallerManifestExt {
    fn inherit_manifest_properties(&self) -> impl Iterator<Item = Installer> + '_;

    fn normalize_installers(&mut self, default_locale: &DefaultLocaleManifest) {
        self.normalize_with_overrides(default_locale, &[]);
    }

    fn normalize_with_overrides(
        &mut self,
        default_locale: &DefaultLocaleManifest,
        overrides: &[InstallerOverrides],
    );

    /// Returns the previous installer hints for analyzing a download, including all declared
    /// nested paths for a ZIP shared by multiple entries for the selected architecture.
    fn installer_for_url(
        &self,
        url: &HttpUrl,
        architecture: Option<Architecture>,
    ) -> Option<Installer>;

    fn update_installers(
        &mut self,
        new_installers: &[InstallerUpdate],
        possible_installer_files: &HashMap<HttpUrl, Vec<Utf8PathBuf>>,
    ) -> Result<Vec<InstallerOverrides>, TooManyItemsError>;
}

impl InstallerManifestExt for InstallerManifest {
    fn installer_for_url(
        &self,
        url: &HttpUrl,
        architecture: Option<Architecture>,
    ) -> Option<Installer> {
        let architecture = architecture.or_else(|| Architecture::from_url(url.as_str()));
        let extension = Utf8Path::new(url.path())
            .extension()
            .map(str::to_ascii_lowercase);
        let file_type = FileExtension::from_url(url);
        // New versions usually change the URL. Prefer an exact URL, then the same
        // container extension and architecture, then the closest URL spelling.
        let previous = self
            .installers
            .iter()
            // A newly added format has no previous entry to supply analysis hints.
            // In particular, a ZIP entry must not force an MSI through the ZIP parser.
            // Opaque download URLs can still match using architecture and similarity.
            .filter(
                |installer| match (file_type, FileExtension::from_url(&installer.url)) {
                    (Some(file_type), Some(previous_type)) => file_type == previous_type,
                    _ => true,
                },
            )
            .max_by(|left, right| {
                let rank = |installer: &Installer| {
                    (
                        installer.url == *url,
                        Utf8Path::new(installer.url.path())
                            .extension()
                            .map(str::to_ascii_lowercase)
                            == extension,
                        architecture == Some(installer.architecture),
                    )
                };
                rank(left)
                    .cmp(&rank(right))
                    .then_with(|| {
                        strsim::jaro_winkler(left.url.as_str(), url.as_str())
                            .total_cmp(&strsim::jaro_winkler(right.url.as_str(), url.as_str()))
                    })
                    .then_with(|| {
                        // A package can also be installed by extracting its ZIP payload.
                        // Analyze the native package once; merging retains the ZIP view.
                        let native_package = |installer: &Installer| {
                            matches!(
                                installer.r#type.or(self.r#type),
                                Some(InstallerType::Appx | InstallerType::Msix)
                            )
                        };
                        if left.url == right.url {
                            native_package(left).cmp(&native_package(right))
                        } else {
                            Ordering::Equal
                        }
                    })
            })?;
        let mut installer = previous.clone();
        installer.r#type = installer.r#type.or(self.r#type);
        installer.nested_installer_type = installer
            .nested_installer_type
            .or(self.nested_installer_type);
        if installer.r#type == Some(InstallerType::Zip) {
            let sibling_files = self
                .installers
                .iter()
                .filter(|sibling| {
                    sibling.url == previous.url
                        && sibling.architecture == previous.architecture
                        && sibling.r#type.or(self.r#type) == Some(InstallerType::Zip)
                })
                .flat_map(|sibling| {
                    if sibling.nested_installer_files.is_empty() {
                        &self.nested_installer_files
                    } else {
                        &sibling.nested_installer_files
                    }
                });
            for file in sibling_files {
                if installer
                    .nested_installer_files
                    .insert(file.clone())
                    .is_err()
                {
                    break;
                }
            }
        }
        Some(installer)
    }

    fn inherit_manifest_properties(&self) -> impl Iterator<Item = Installer> + '_ {
        let mut manifest = self.clone();
        manifest.flatten();
        manifest.installers.into_iter()
    }

    fn update_installers(
        &mut self,
        new_installers: &[InstallerUpdate],
        possible_installer_files: &HashMap<HttpUrl, Vec<Utf8PathBuf>>,
    ) -> Result<Vec<InstallerOverrides>, TooManyItemsError> {
        // The previous root release date does not apply to new downloads.
        self.release_date = None;
        let previous_installers = self.inherit_manifest_properties().collect::<Vec<_>>();
        // Resolve updated fields separately so flatten cannot restore an explicit Unset.
        let root_scope = self.scope.take();
        let root_elevation = self.elevation_requirement.take();

        let url_counts = previous_installers
            .iter()
            .map(|installer| &installer.url)
            .counts();

        let matched_installers = match_installers(&previous_installers, new_installers);
        let unmatched_installers = unmatched_installers(&matched_installers, new_installers);
        let (installers, overrides): (Vec<_>, Vec<_>) = matched_installers
            .into_iter()
            .map(|(mut previous_installer, update)| {
                let possible_installer_files = possible_installer_files
                    .get(&update.installer.url)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let previous_nested_files =
                    mem::take(&mut previous_installer.nested_installer_files);
                let duplicate_url = url_counts
                    .get(&previous_installer.url)
                    .is_some_and(|count| *count > 1);
                let overrides = update.overrides.clone();
                let mut installer = merge_installer(previous_installer, update, duplicate_url);

                let nested_files = if !previous_nested_files.is_empty() {
                    previous_nested_files
                } else if !self.nested_installer_files.is_empty() {
                    self.nested_installer_files.clone()
                } else {
                    mem::take(&mut installer.nested_installer_files)
                };
                installer.nested_installer_files =
                    fix_relative_paths(nested_files, possible_installer_files);

                (installer, overrides)
            })
            .chain(unmatched_installers.into_iter().map(|update| {
                let overrides = update.overrides.clone();
                (update.resolve(root_scope, root_elevation), overrides)
            }))
            .unzip();
        self.installers = installers.try_into()?;
        self.flatten();
        for (installer, patch) in self.installers.iter_mut().zip(&overrides) {
            patch.apply(installer);
        }
        Ok(overrides)
    }

    fn normalize_with_overrides(
        &mut self,
        default_locale: &DefaultLocaleManifest,
        overrides: &[InstallerOverrides],
    ) {
        self.flatten();

        let is_archive_or_portable = |installer: &Installer| {
            matches!(
                installer.effective_installer_type().or(installer.r#type),
                Some(InstallerType::Zip | InstallerType::Portable)
            )
        };
        let registered_product_codes = self
            .installers
            .iter()
            .filter(|installer| !is_archive_or_portable(installer))
            .flat_map(|installer| {
                installer.product_code.as_deref().into_iter().chain(
                    installer
                        .apps_and_features_entries
                        .iter()
                        .filter_map(|entry| entry.product_code.as_deref()),
                )
            })
            .map(str::to_owned)
            .collect::<HashSet<_>>();
        for installer in &mut self.installers {
            if installer
                .r#type
                .is_some_and(|installer_type| installer_type != InstallerType::Zip)
            {
                installer.nested_installer_type = None;
                installer.nested_installer_files.clear();
            }
            if installer.effective_installer_type() == Some(InstallerType::Portable) {
                installer.scope = None;
                installer.switches = Switches::default();
                installer.upgrade_behavior = None;
                installer.elevation_requirement = None;
                installer.installation_metadata = InstallationMetadata::default();
            }
            if !matches!(
                installer.r#type,
                Some(InstallerType::Msix | InstallerType::Appx)
            ) {
                installer.platform.clear();
            }
            if is_archive_or_portable(installer) {
                if installer
                    .product_code
                    .as_deref()
                    .is_some_and(|code| registered_product_codes.contains(code))
                {
                    installer.product_code = None;
                }
                for entry in &mut installer.apps_and_features_entries {
                    *entry = AppsAndFeaturesEntry {
                        product_code: entry
                            .product_code
                            .take()
                            .filter(|code| !registered_product_codes.contains(code.as_str())),
                        ..Default::default()
                    };
                }
                remove_empty_entries(installer);
            }
        }

        if self
            .installers
            .iter()
            .filter_map(|installer| installer.locale.as_ref())
            .all_equal()
        {
            for installer in &mut self.installers {
                installer.locale = None;
            }
        }
        for installer in &mut self.installers {
            for entry in &mut installer.apps_and_features_entries {
                entry.deduplicate(default_locale);
            }
        }
        // Restore explicit values after normalization and before sorting or deduplication.
        for (installer, patch) in self.installers.iter_mut().zip(overrides) {
            patch.apply(installer);
            // Removing empty entries earlier would shift indexes on the next patch application.
            if patch.contains("AppsAndFeaturesEntries") {
                remove_empty_entries(installer);
            }
        }
        // Optimization must follow all mutations because it sorts and deduplicates installers.
        self.optimize();
    }
}

fn remove_empty_entries(installer: &mut Installer) {
    let mut entries = mem::take(&mut installer.apps_and_features_entries).into_inner();
    entries.retain(|entry| !entry.is_empty());
    installer.apps_and_features_entries = entries
        .try_into()
        .expect("removing entries cannot exceed the limit");
}

fn merge_installer(
    mut previous_installer: Installer,
    mut update: InstallerUpdate,
    duplicate_url: bool,
) -> Installer {
    if previous_installer.r#type == Some(InstallerType::Zip)
        && matches!(
            update.installer.r#type,
            Some(InstallerType::Appx | InstallerType::Msix)
        )
    {
        // The same APPX/MSIX bytes can back both a native package and a ZIP entry.
        // Only the artifact fields apply to the ZIP view.
        update = Installer {
            r#type: Some(InstallerType::Zip),
            release_date: update.installer.release_date,
            ..Installer::new(
                update.installer.architecture,
                update.installer.url,
                update.installer.sha256,
            )
        }
        .into();
    }
    if duplicate_url {
        // One executable can serve multiple configurations with different switches.
        // Keep their declared scopes over a detected default, but respect explicit removals.
        update.installer.architecture = previous_installer.architecture;
        if previous_installer.scope.is_some() && matches!(update.scope, Optional::Some(_)) {
            update.scope = Optional::None;
        }
    }
    // Consume the defaults so merge_with cannot restore an explicitly removed value.
    let new_installer = update.resolve(
        previous_installer.scope.take(),
        previous_installer.elevation_requirement.take(),
    );
    let installer_type = match (previous_installer.r#type, new_installer.r#type) {
        (Some(InstallerType::Portable), _) | (_, Some(InstallerType::Portable)) => {
            previous_installer.r#type
        }
        _ => new_installer.r#type,
    };
    let nested_installer_type = match (
        previous_installer.nested_installer_type,
        new_installer.nested_installer_type,
    ) {
        (Some(NestedInstallerType::Portable), _) | (_, Some(NestedInstallerType::Portable)) => {
            previous_installer
                .nested_installer_type
                .or(new_installer.nested_installer_type)
        }
        _ => new_installer
            .nested_installer_type
            .or(previous_installer.nested_installer_type),
    };
    let mut installer = new_installer.merge_with(previous_installer);
    installer.r#type = installer_type;
    installer.nested_installer_type = nested_installer_type;
    installer
}

pub(crate) fn fix_relative_paths(
    nested_installer_files: BoundedSet<NestedInstallerFiles, 1024>,
    possible_installer_files: &[Utf8PathBuf],
) -> BoundedSet<NestedInstallerFiles, 1024> {
    if possible_installer_files.is_empty() {
        return nested_installer_files;
    }

    BoundedSet::try_from_iter(nested_installer_files.into_iter().filter_map(
        |nested_installer_file| {
            let relative_path = &nested_installer_file.relative_file_path;
            if possible_installer_files.iter().any(|path| {
                path.as_str() == relative_path.as_str()
                    || Path::new(path.as_str()).normalize() == relative_path.normalize()
            }) {
                Some(nested_installer_file)
            } else {
                possible_installer_files
                    .iter()
                    .filter_map(|path| winget_types::BoundedPath::<512>::new(path.as_str()).ok())
                    .min_by_key(|path| strsim::levenshtein(path.as_str(), relative_path.as_str()))
                    .map(|relative_file_path| NestedInstallerFiles {
                        relative_file_path,
                        ..nested_installer_file
                    })
            }
        },
    ))
    .expect("path matching cannot add files")
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, slice::from_ref};

    use rstest::rstest;
    use winget_types::{
        BoundedSet,
        installer::{
            Architecture, Installer, InstallerManifest, InstallerType, NestedInstallerFiles,
            NestedInstallerType, Scope, Switches, UpgradeBehavior,
        },
        locale::DefaultLocaleManifest,
    };

    use super::{InstallerManifestExt, fix_relative_paths, merge_installer};
    use crate::{
        analysis::{InstallerUpdate, Optional},
        manifests::{EXAMPLE_LOCALE, InstallerOverrides, to_yaml_string},
    };

    fn updates(installers: &[Installer]) -> Vec<InstallerUpdate> {
        installers
            .iter()
            .cloned()
            .map(InstallerUpdate::from)
            .collect()
    }

    #[test]
    fn update_preserves_artifact_variants_and_dependency() {
        let mut manifest = InstallerManifest {
            r#type: Some(InstallerType::Exe),
            installers: [
                Installer::new(
                    Architecture::X86,
                    "https://example.com/v1/app-installer32.exe"
                        .parse()
                        .unwrap(),
                    [0xAB; 32].into(),
                ),
                Installer {
                    dependencies: serde_saphyr::from_str(
                        "PackageDependencies:\n- PackageIdentifier: Example.Runtime",
                    )
                    .unwrap(),
                    ..Installer::new(
                        Architecture::X64,
                        "https://example.com/v1/app-no-runtime.exe".parse().unwrap(),
                        [0xAB; 32].into(),
                    )
                },
            ]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let previous = manifest.inherit_manifest_properties().collect::<Vec<_>>();
        let new_installers = previous
            .iter()
            .map(|installer| Installer {
                r#type: Some(if installer.architecture == Architecture::X64 {
                    InstallerType::Portable
                } else {
                    InstallerType::Exe
                }),
                ..Installer::new(
                    installer.architecture,
                    installer
                        .url
                        .as_str()
                        .replace("/v1/", "/v2/")
                        .parse()
                        .unwrap(),
                    [0xAB; 32].into(),
                )
            })
            .collect::<Vec<_>>();

        manifest
            .update_installers(&updates(&new_installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        let updated = manifest.inherit_manifest_properties().collect::<Vec<_>>();
        assert_eq!(updated.len(), 2);
        for old in &previous {
            let installer = updated
                .iter()
                .find(|installer| installer.architecture == old.architecture)
                .unwrap();
            assert_eq!(
                installer.url.as_str(),
                old.url.as_str().replace("/v1/", "/v2/")
            );
            assert_eq!(installer.r#type, Some(InstallerType::Exe));
            assert_eq!(installer.dependencies, old.dependencies);
        }
    }

    #[test]
    fn normalization_preserves_new_manifest_release_dates_and_is_idempotent() {
        let mut manifest = InstallerManifest {
            release_date: Some("2026-11-07".parse().unwrap()),
            r#type: Some(InstallerType::Inno),
            switches: Switches {
                custom: Some("/install".parse().unwrap()),
                ..Default::default()
            },
            installers: [Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };

        manifest.normalize_installers(&EXAMPLE_LOCALE);
        let first = serde_json::to_value(&manifest).unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.release_date, Some("2026-11-07".parse().unwrap()));
        assert_eq!(serde_json::to_value(&manifest).unwrap(), first);
    }

    #[rstest]
    #[case::uniform(None, Some("en-US"), None, None)]
    #[case::inherited_uniform(Some("en-US"), None, None, None)]
    #[case::distinct(None, Some("en-US"), Some("fr-FR"), Some(["en-US", "fr-FR"]))]
    #[case::inherited_distinct(Some("en-US"), None, Some("fr-FR"), Some(["en-US", "fr-FR"]))]
    fn normalization_removes_uniform_locales_and_preserves_distinct_locales(
        #[case] root: Option<&str>,
        #[case] first: Option<&str>,
        #[case] second: Option<&str>,
        #[case] expected: Option<[&str; 2]>,
    ) {
        let mut manifest = InstallerManifest {
            locale: root.map(|locale| locale.parse().unwrap()),
            installers: [first, second]
                .into_iter()
                .enumerate()
                .map(|(index, locale)| Installer {
                    locale: locale.map(|locale| locale.parse().unwrap()),
                    ..Installer::new(
                        Architecture::X64,
                        format!("https://example.com/app-{index}.exe")
                            .parse()
                            .unwrap(),
                        [0xAB; 32].into(),
                    )
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };

        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.locale, None);
        let locales = manifest
            .inherit_manifest_properties()
            .map(|installer| installer.locale)
            .collect::<Vec<_>>();
        let expected = expected.map_or_else(
            || vec![None, None],
            |locales| {
                locales
                    .into_iter()
                    .map(|locale| Some(locale.parse().unwrap()))
                    .collect()
            },
        );
        assert_eq!(locales, expected);
    }

    #[test]
    fn normalization_deduplicates_inherited_and_local_arp_against_final_locale() {
        let entries = |code: &str| {
            serde_saphyr::from_str(&format!("- DisplayName: Example\n  Publisher: Example Software\n  DisplayVersion: '2.0'\n  ProductCode: {code}")).unwrap()
        };
        let mut manifest = InstallerManifest {
            apps_and_features_entries: entries("inherited"),
            installers: [None, Some("local")]
                .into_iter()
                .enumerate()
                .map(|(index, code)| Installer {
                    r#type: Some(InstallerType::Msi),
                    apps_and_features_entries: code.map(entries).unwrap_or_default(),
                    ..Installer::new(
                        Architecture::X64,
                        format!("https://example.com/app-{index}.msi")
                            .parse()
                            .unwrap(),
                        [0xAB; 32].into(),
                    )
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };

        manifest.normalize_installers(&EXAMPLE_LOCALE);

        for (installer, expected_code) in manifest
            .inherit_manifest_properties()
            .zip(["inherited", "local"])
        {
            assert_eq!(
                serde_json::to_value(&installer.apps_and_features_entries).unwrap(),
                serde_json::json!([{"ProductCode": expected_code}])
            );
        }
    }

    #[rstest]
    #[case(None, Some(InstallerType::Zip), Some(InstallerType::Zip))]
    #[case(Some(InstallerType::Zip), None, Some(InstallerType::Zip))]
    #[case(
        Some(InstallerType::Zip),
        Some(InstallerType::Msix),
        Some(InstallerType::Msix)
    )]
    fn analysis_type_honors_manifest_defaults_and_overrides(
        #[case] root_type: Option<InstallerType>,
        #[case] installer_type: Option<InstallerType>,
        #[case] expected: Option<InstallerType>,
    ) {
        let manifest = InstallerManifest {
            r#type: root_type,
            installers: [Installer {
                r#type: installer_type,
                ..Installer::new(
                    Architecture::X64,
                    "https://example.com/app-1.msix".parse().unwrap(),
                    [0xAB; 32].into(),
                )
            }]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        assert_eq!(
            manifest
                .installer_for_url(&"https://example.com/app-2.msix".parse().unwrap(), None)
                .and_then(|installer| installer.r#type),
            expected
        );
    }

    #[test]
    fn analysis_type_matches_each_download_in_mixed_manifests() {
        let manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            installers: [
                Installer::new(
                    Architecture::X64,
                    "https://example.com/portable-1.msix".parse().unwrap(),
                    [0xAB; 32].into(),
                ),
                Installer {
                    r#type: Some(InstallerType::Msix),
                    ..Installer::new(
                        Architecture::X64,
                        "https://example.com/setup-1.msix".parse().unwrap(),
                        [0xAB; 32].into(),
                    )
                },
                Installer {
                    r#type: Some(InstallerType::Msix),
                    ..Installer::new(
                        Architecture::Arm64,
                        "https://example.com/portable-arm64-1.msix".parse().unwrap(),
                        [0xAB; 32].into(),
                    )
                },
            ]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        for (url, architecture, expected) in [
            (
                "https://example.com/portable-2.msix",
                Architecture::X64,
                InstallerType::Zip,
            ),
            (
                "https://example.com/setup-2.msix",
                Architecture::X64,
                InstallerType::Msix,
            ),
            (
                "https://example.com/portable-2.msix",
                Architecture::Arm64,
                InstallerType::Msix,
            ),
        ] {
            assert_eq!(
                manifest
                    .installer_for_url(&url.parse().unwrap(), Some(architecture))
                    .and_then(|installer| installer.r#type),
                Some(expected)
            );
        }
    }

    #[rstest]
    #[case::msi("app-x64.msi", None)]
    #[case::exe("app-x64.exe", None)]
    #[case::zip("app-x64.ZIP", Some(InstallerType::Zip))]
    #[case::opaque_url("download", Some(InstallerType::Zip))]
    fn analysis_hints_require_compatible_download_formats(
        #[case] file_name: &str,
        #[case] expected: Option<InstallerType>,
    ) {
        let manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            installers: [Installer::new(
                Architecture::X64,
                "https://example.com/v1/app-x64.zip".parse().unwrap(),
                [0xAB; 32].into(),
            )]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let url = format!("https://example.com/v2/{file_name}")
            .parse()
            .unwrap();
        assert_eq!(
            manifest
                .installer_for_url(&url, None)
                .and_then(|installer| installer.r#type),
            expected
        );
    }

    #[rstest]
    #[case(InstallerType::Msi)]
    #[case(InstallerType::Wix)]
    fn new_msi_does_not_inherit_root_archive_payload(#[case] msi_type: InstallerType) {
        let mut manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Portable),
            nested_installer_files: BoundedSet::from([NestedInstallerFiles {
                relative_file_path: "app.exe".parse().unwrap(),
                portable_command_alias: None,
            }]),
            installers: [Installer::new(
                Architecture::X64,
                "https://example.com/v1/app-x64.zip".parse().unwrap(),
                [0xAB; 32].into(),
            )]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let installers =
            [(InstallerType::Zip, "zip"), (msi_type, "msi")].map(|(installer_type, extension)| {
                Installer {
                    r#type: Some(installer_type),
                    ..Installer::new(
                        Architecture::X64,
                        format!("https://example.com/v2/app-x64.{extension}")
                            .parse()
                            .unwrap(),
                        [0xAB; 32].into(),
                    )
                }
            });
        manifest
            .update_installers(&updates(&installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.installers.len(), 2);
        for installer in manifest.inherit_manifest_properties() {
            if installer.r#type == Some(msi_type) {
                assert_eq!(installer.nested_installer_type, None);
                assert!(installer.nested_installer_files.is_empty());
            } else {
                assert_eq!(installer.r#type, Some(InstallerType::Zip));
                assert_eq!(
                    installer.nested_installer_type,
                    Some(NestedInstallerType::Portable)
                );
                assert_eq!(
                    installer
                        .nested_installer_files
                        .first()
                        .unwrap()
                        .relative_file_path
                        .as_str(),
                    "app.exe"
                );
            }
        }
    }

    #[test]
    fn unset_fields_override_root_defaults_for_matched_and_added_installers() {
        use winget_types::installer::ElevationRequirement;
        let updates =
            [Architecture::X64, Architecture::Arm64].map(|architecture| InstallerUpdate {
                installer: Installer {
                    r#type: Some(InstallerType::Inno),
                    ..Installer::new(
                        architecture,
                        format!("https://example.com/app-{architecture}.exe")
                            .parse()
                            .unwrap(),
                        [0xAB; 32].into(),
                    )
                },
                scope: Optional::Unset,
                overrides: InstallerOverrides::default(),
                elevation_requirement: Optional::Unset,
            });
        let mut manifest = InstallerManifest {
            scope: Some(Scope::User),
            elevation_requirement: Some(ElevationRequirement::ElevatesSelf),
            installers: [updates[0].installer.clone()].into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };

        manifest
            .update_installers(&updates, &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.scope, None);
        assert_eq!(manifest.elevation_requirement, None);
        assert_eq!(manifest.installers.len(), 2);
        assert!(
            manifest
                .installers
                .iter()
                .all(|entry| entry.scope.is_none() && entry.elevation_requirement.is_none())
        );
    }

    #[test]
    fn update_removes_installation_settings_from_portables_after_inheritance() {
        let mut manifest = InstallerManifest {
            scope: Some(Scope::Machine),
            switches: Switches {
                custom: Some("/install".parse().unwrap()),
                ..Default::default()
            },
            upgrade_behavior: Some(UpgradeBehavior::Install),
            elevation_requirement: serde_saphyr::from_str("elevatesSelf").unwrap(),
            installation_metadata: serde_saphyr::from_str(
                "DefaultInstallLocation: '%ProgramFiles%\\Test'",
            )
            .unwrap(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let expected_switches = manifest.switches.clone();
        let expected_elevation = manifest.elevation_requirement;
        let expected_metadata = manifest.installation_metadata.clone();
        let installers = [
            (InstallerType::Portable, None, None, "portable.exe"),
            (
                InstallerType::Portable,
                None,
                Some(Scope::User),
                "user-portable.exe",
            ),
            (
                InstallerType::Zip,
                Some(NestedInstallerType::Portable),
                None,
                "portable.zip",
            ),
            (
                InstallerType::Zip,
                Some(NestedInstallerType::Portable),
                Some(Scope::User),
                "user-portable.zip",
            ),
            (InstallerType::Msi, None, None, "app.msi"),
        ]
        .map(
            |(installer_type, nested_installer_type, scope, filename)| Installer {
                r#type: Some(installer_type),
                nested_installer_type,
                scope,
                ..Installer::new(
                    Architecture::X64,
                    format!("https://example.com/{filename}").parse().unwrap(),
                    [0xAB; 32].into(),
                )
            },
        );

        manifest
            .update_installers(&updates(&installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.scope, None);
        assert_eq!(manifest.installers.len(), 5);
        for installer in manifest.inherit_manifest_properties() {
            assert_eq!(
                installer.scope,
                (installer.r#type == Some(InstallerType::Msi)).then_some(Scope::Machine)
            );
            if installer.r#type == Some(InstallerType::Msi) {
                assert_eq!(installer.switches, expected_switches);
                assert_eq!(installer.upgrade_behavior, Some(UpgradeBehavior::Install));
                assert_eq!(installer.elevation_requirement, expected_elevation);
                assert_eq!(installer.installation_metadata, expected_metadata);
            } else {
                assert_eq!(installer.switches, Switches::default());
                assert_eq!(installer.upgrade_behavior, None);
                assert_eq!(installer.elevation_requirement, None);
                assert!(installer.installation_metadata.is_empty());
            }
        }
    }

    #[test]
    fn update_cleans_inherited_platform_and_zip_registration_metadata() {
        let mut manifest = InstallerManifest {
            platform: serde_saphyr::from_str("[Windows.Desktop]").unwrap(),
            product_code: Some("shared-product".parse().unwrap()),
            apps_and_features_entries: serde_saphyr::from_str(indoc::indoc! {"
                - DisplayName: No product code
                - ProductCode: shared-product
                - ProductCode: shared-arp
                - ProductCode: unique-zip-arp
                  DisplayName: Obsolete name
                  Publisher: Obsolete publisher
                  DisplayVersion: '1.0'
                  UpgradeCode: obsolete-upgrade-code
                  InstallerType: inno
            "})
            .unwrap(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let mut installers = [
            InstallerType::Zip,
            InstallerType::Portable,
            InstallerType::Msi,
            InstallerType::Msix,
            InstallerType::Appx,
        ]
        .into_iter()
        .map(|installer_type| Installer {
            r#type: Some(installer_type),
            apps_and_features_entries: if matches!(
                installer_type,
                InstallerType::Zip | InstallerType::Portable
            ) {
                winget_types::installer::AppsAndFeaturesEntries::default()
            } else {
                serde_saphyr::from_str("- ProductCode: shared-arp\n- DisplayName: Native entry")
                    .unwrap()
            },
            ..Installer::new(
                Architecture::X64,
                format!("https://example.com/app.{installer_type}")
                    .parse()
                    .unwrap(),
                [0xAB; 32].into(),
            )
        })
        .collect::<Vec<_>>();
        installers.push(Installer {
            r#type: Some(InstallerType::Zip),
            product_code: Some("unique-zip-product".parse().unwrap()),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/unique.zip".parse().unwrap(),
                [0xAB; 32].into(),
            )
        });

        manifest
            .update_installers(&updates(&installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.installers.len(), 6);
        for installer in manifest.inherit_manifest_properties() {
            assert_eq!(
                installer.platform.is_empty(),
                !matches!(
                    installer.r#type,
                    Some(InstallerType::Msix | InstallerType::Appx)
                )
            );
            if matches!(
                installer.r#type,
                Some(InstallerType::Zip | InstallerType::Portable)
            ) {
                assert_eq!(
                    installer.product_code.as_deref(),
                    installer
                        .url
                        .as_str()
                        .ends_with("unique.zip")
                        .then_some("unique-zip-product")
                );
                assert_eq!(installer.apps_and_features_entries.len(), 1);
                assert_eq!(
                    serde_json::to_value(&installer.apps_and_features_entries).unwrap(),
                    serde_json::json!([{"ProductCode": "unique-zip-arp"}])
                );
                assert_eq!(
                    installer
                        .apps_and_features_entries
                        .iter()
                        .next()
                        .unwrap()
                        .product_code
                        .as_deref(),
                    Some("unique-zip-arp")
                );
            } else {
                assert_eq!(installer.product_code.as_deref(), Some("shared-product"));
                assert_eq!(installer.apps_and_features_entries.len(), 2);
            }
        }
    }

    #[test]
    fn zip_keeps_product_codes_without_a_non_zip_duplicate() {
        let mut manifest = InstallerManifest {
            product_code: Some("zip-product".parse().unwrap()),
            apps_and_features_entries: serde_saphyr::from_str("- ProductCode: zip-arp").unwrap(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let installer = Installer {
            r#type: Some(InstallerType::Zip),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/app.zip".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };

        manifest
            .update_installers(&[installer.into()], &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.product_code.as_deref(), Some("zip-product"));
        assert_eq!(
            manifest
                .apps_and_features_entries
                .iter()
                .next()
                .unwrap()
                .product_code
                .as_deref(),
            Some("zip-arp")
        );
    }

    #[test]
    fn normalization_keeps_registration_on_the_installing_zip() {
        let mut manifest = InstallerManifest {
            package_version: "17.2.10.21".parse().unwrap(),
            r#type: Some(InstallerType::Zip),
            product_code: Some("LoxoneConfig_is1".parse().unwrap()),
            apps_and_features_entries: serde_saphyr::from_str(
                "- DisplayVersion: '17.2'\n  ProductCode: LoxoneConfig_is1",
            )
            .unwrap(),
            installers: [NestedInstallerType::Inno, NestedInstallerType::Portable]
                .into_iter()
                .map(|nested_installer_type| Installer {
                    nested_installer_type: Some(nested_installer_type),
                    ..Installer::new(
                        Architecture::X64,
                        format!("https://example.com/{nested_installer_type}.zip")
                            .parse()
                            .unwrap(),
                        [0xAB; 32].into(),
                    )
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let default_locale = DefaultLocaleManifest {
            package_version: manifest.package_version.clone(),
            ..serde_saphyr::from_str(crate::manifests::EXAMPLE_LOCALE_YAML).unwrap()
        };

        manifest.normalize_installers(&default_locale);

        let installer = |nested_type| {
            manifest
                .inherit_manifest_properties()
                .find(|installer| installer.nested_installer_type == Some(nested_type))
                .unwrap()
        };
        let inno = installer(NestedInstallerType::Inno);
        assert_eq!(inno.product_code.as_deref(), Some("LoxoneConfig_is1"));
        assert_eq!(
            serde_json::to_value(&inno.apps_and_features_entries).unwrap(),
            serde_json::json!([{"DisplayVersion": "17.2", "ProductCode": "LoxoneConfig_is1"}])
        );
        let portable = installer(NestedInstallerType::Portable);
        assert_eq!(portable.product_code, None);
        assert!(portable.apps_and_features_entries.is_empty());
    }

    #[test]
    fn update_removes_missing_old_installers_and_adds_new_inputs() {
        let previous_installers = [
            (Architecture::X86, "app-x86.exe", "/obsolete"),
            (Architecture::X64, "app-x64.exe", "/retained"),
            (Architecture::X64, "app.msi", "/obsolete-msi"),
        ]
        .map(|(architecture, file_name, custom)| Installer {
            switches: Switches {
                custom: Some(custom.parse().unwrap()),
                ..Default::default()
            },
            ..Installer::new(
                architecture,
                format!("https://example.com/v1/{file_name}")
                    .parse()
                    .unwrap(),
                [0xAB; 32].into(),
            )
        });
        let new_installers = [Architecture::X64, Architecture::Arm64].map(|architecture| {
            Installer::new(
                architecture,
                format!("https://example.com/v2/app-{architecture}.exe")
                    .parse()
                    .unwrap(),
                [0xAB; 32].into(),
            )
        });
        let mut manifest = InstallerManifest {
            installers: previous_installers.into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };

        manifest
            .update_installers(&updates(&new_installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.installers.len(), 2);
        for installer in manifest.inherit_manifest_properties() {
            assert!(new_installers.iter().any(|new| new.url == installer.url));
            let expected = if installer.architecture == Architecture::X64 {
                Switches {
                    custom: Some("/retained".parse().unwrap()),
                    ..Default::default()
                }
            } else {
                Switches::default()
            };
            assert_eq!(installer.switches, expected);
        }

        manifest.update_installers(&[], &HashMap::new()).unwrap();
        assert!(manifest.installers.is_empty());
    }

    #[test]
    fn update_clears_stale_root_properties_before_optimization() {
        let mut manifest = InstallerManifest {
            package_identifier: "Test.Package".parse().unwrap(),
            package_version: "2.0".parse().unwrap(),
            channel: Some("stable".parse().unwrap()),
            release_date: Some("2026-09-15".parse().unwrap()),
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Portable),
            nested_installer_files: BoundedSet::from([NestedInstallerFiles {
                relative_file_path: "app.exe".parse().unwrap(),
                portable_command_alias: None,
            }]),
            scope: Some(Scope::Machine),
            installers: [Installer::new(
                Architecture::X64,
                "https://example.com/v1/app.zip".parse().unwrap(),
                [0xAB; 32].into(),
            )]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let new_installer = Installer {
            r#type: Some(InstallerType::Msi),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/v2/app.msi".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };

        manifest
            .update_installers(&[new_installer.into()], &HashMap::new())
            .unwrap();

        assert_eq!(manifest.installers[0].scope, Some(Scope::Machine));
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.package_identifier.as_str(), "Test.Package");
        assert_eq!(manifest.package_version.to_string(), "2.0");
        assert_eq!(manifest.channel.unwrap().to_string(), "stable");
        assert_eq!(manifest.release_date, None);
        assert_eq!(manifest.nested_installer_type, None);
        assert!(manifest.nested_installer_files.is_empty());
        assert_eq!(manifest.r#type, Some(InstallerType::Msi));
        assert_eq!(manifest.scope, Some(Scope::Machine));
    }

    #[test]
    fn update_preserves_applicable_root_installer_properties() {
        let properties: serde_json::Value = serde_saphyr::from_str(indoc::indoc! {r"
            MinimumOSVersion: 10.0.19041.0
            InstallerType: zip
            NestedInstallerType: exe
            NestedInstallerFiles:
            - RelativeFilePath: app.exe
            InstallModes: [interactive, silent, silentWithProgress]
            InstallerSwitches:
              Silent: /silent
              SilentWithProgress: /passive
              Interactive: /interactive
              InstallLocation: /dir=<INSTALLPATH>
              Log: /log=<LOGPATH>
              Upgrade: /upgrade
              Custom: /custom
              Repair: /repair
            InstallerSuccessCodes: [10]
            ExpectedReturnCodes:
            - InstallerReturnCode: 20
              ReturnResponse: cancelledByUser
            UpgradeBehavior: install
            Commands: [app]
            Protocols: [app]
            FileExtensions: [app]
            Dependencies:
              WindowsFeatures: [NetFx3]
              WindowsLibraries: [library]
              PackageDependencies:
              - PackageIdentifier: Test.Dependency
                MinimumVersion: '1.0'
              ExternalDependencies: [external]
            PackageFamilyName: Microsoft.WindowsTerminal_8wekyb3d8bbwe
            ProductCode: '{11111111-1111-1111-1111-111111111111}'
            Capabilities: [internetClient]
            RestrictedCapabilities: [runFullTrust]
            Markets:
              AllowedMarkets: [US]
            InstallerAbortsTerminal: true
            InstallLocationRequired: true
            RequireExplicitUpgrade: true
            DisplayInstallWarnings: true
            UnsupportedOSArchitectures: [x86]
            UnsupportedArguments: [log]
            AppsAndFeaturesEntries:
            - ProductCode: unique-zip-product
            ElevationRequirement: elevatesSelf
            InstallationMetadata:
              DefaultInstallLocation: '%ProgramFiles%\Test'
            DownloadCommandProhibited: true
            RepairBehavior: installer
            ArchiveBinariesDependOnPath: true
            Authentication:
              AuthenticationType: microsoftEntraId
              MicrosoftEntraIdAuthenticationInfo:
                Resource: https://example.com
        "})
        .unwrap();
        let mut value = serde_json::to_value(InstallerManifest {
            package_identifier: "Test.Package".parse().unwrap(),
            package_version: "1.0".parse().unwrap(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        })
        .unwrap();
        value
            .as_object_mut()
            .unwrap()
            .extend(properties.as_object().unwrap().clone());
        let mut manifest: InstallerManifest = serde::Deserialize::deserialize(&value).unwrap();
        manifest
            .installers
            .push(Installer {
                r#type: Some(InstallerType::Zip),
                ..Installer::new(
                    Architecture::X64,
                    "https://example.com/app-1-x64.zip".parse().unwrap(),
                    [0xAB; 32].into(),
                )
            })
            .unwrap();
        // Cover both a matched installer and a newly added architecture.
        let new_installers =
            [Architecture::X64, Architecture::Arm64].map(|architecture| Installer {
                r#type: Some(InstallerType::Zip),
                ..Installer::new(
                    architecture,
                    format!("https://example.com/app-2-{architecture}.zip")
                        .parse()
                        .unwrap(),
                    [0xAB; 32].into(),
                )
            });

        manifest
            .update_installers(&updates(&new_installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.installers.len(), 2);
        for installer in manifest.inherit_manifest_properties() {
            let value = serde_json::to_value(installer).unwrap();
            for (key, expected) in properties.as_object().unwrap() {
                assert_eq!(value.get(key), Some(expected), "{key}");
            }
        }
    }

    #[test]
    fn installer_switches_override_root_switches_individually() {
        let manifest = InstallerManifest {
            switches: Switches {
                silent: Some("/root-silent".parse().unwrap()),
                custom: Some("/root-custom".parse().unwrap()),
                install_location: Some("/root=<INSTALLPATH>".parse().unwrap()),
                log: Some("/log=<LOGPATH>".parse().unwrap()),
                ..Default::default()
            },
            installers: [Installer {
                switches: Switches {
                    silent: Some("/installer-silent".parse().unwrap()),
                    install_location: Some("/installer=<INSTALLPATH>".parse().unwrap()),
                    ..Default::default()
                },
                ..Installer::new(
                    Architecture::X64,
                    "https://example.com/app.exe".parse().unwrap(),
                    [0xAB; 32].into(),
                )
            }]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let inherited = manifest.inherit_manifest_properties().next().unwrap();
        assert_eq!(
            inherited.switches,
            Switches {
                silent: Some("/installer-silent".parse().unwrap()),
                custom: Some("/root-custom".parse().unwrap()),
                install_location: Some("/installer=<INSTALLPATH>".parse().unwrap()),
                log: Some("/log=<LOGPATH>".parse().unwrap()),
                ..Default::default()
            }
        );
    }

    #[test]
    fn mixed_installer_types_preserve_root_properties() {
        let mut manifest = InstallerManifest {
            upgrade_behavior: Some(UpgradeBehavior::Install),
            file_extensions: BoundedSet::from(["slu".parse().unwrap()]),
            release_date: Some("2026-09-15".parse().unwrap()),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let mut new_installers = Vec::new();
        for architecture in [Architecture::X64, Architecture::Arm64] {
            for (installer_type, extension, release_date) in [
                (InstallerType::Nullsoft, "exe", "2026-09-18"),
                (InstallerType::Msix, "Msix", "2026-09-19"),
            ] {
                manifest
                    .installers
                    .push(Installer {
                        r#type: Some(installer_type),
                        ..Installer::new(
                            architecture,
                            format!(
                                "https://example.com/Seelen.UI_2.8.5_{architecture}.{extension}"
                            )
                            .parse()
                            .unwrap(),
                            [0xAB; 32].into(),
                        )
                    })
                    .unwrap();
                let mut new_installer = Installer {
                    r#type: Some(installer_type),
                    release_date: Some(release_date.parse().unwrap()),
                    ..Installer::new(
                        architecture,
                        format!("https://example.com/Seelen.UI_2.8.6_{architecture}.{extension}")
                            .parse()
                            .unwrap(),
                        [0xAB; 32].into(),
                    )
                };
                if installer_type == InstallerType::Msix {
                    new_installer.upgrade_behavior = manifest.upgrade_behavior;
                    new_installer
                        .file_extensions
                        .clone_from(&manifest.file_extensions);
                }
                new_installers.push(new_installer);
            }
        }

        manifest
            .update_installers(&updates(&new_installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.installers.len(), 4);
        assert_eq!(manifest.upgrade_behavior, Some(UpgradeBehavior::Install));
        assert_eq!(
            manifest.file_extensions,
            BoundedSet::from(["slu".parse().unwrap()])
        );
        assert_eq!(manifest.release_date, None);
        for installer in &manifest.installers {
            assert_eq!(installer.upgrade_behavior, None);
            assert!(installer.file_extensions.is_empty());
            let analyzed_installer = new_installers
                .iter()
                .find(|new_installer| new_installer.url == installer.url)
                .unwrap();
            assert_eq!(installer.release_date, analyzed_installer.release_date);
        }
    }

    #[test]
    fn nested_paths_match_windows_separators_on_all_platforms() {
        let nested_file = NestedInstallerFiles {
            relative_file_path: r"app\bin\app.exe".parse().unwrap(),
            portable_command_alias: None,
        };
        let candidates = [camino::Utf8PathBuf::from("app/bin/app.exe")];

        assert_eq!(
            fix_relative_paths(BoundedSet::from([nested_file.clone()]), &candidates),
            BoundedSet::from([nested_file])
        );
    }

    #[rstest]
    #[case::shared_minimum(None, "10.0.19041.0")]
    #[case::installer_override(Some("10.0.22000.0"), "10.0.19041.0")]
    #[case::detected_minimum(None, "10.0.26100.0")]
    fn mixed_archives_and_msix_preserve_minimum_os_version(
        #[case] archive_minimum: Option<&str>,
        #[case] detected_minimum: &str,
    ) {
        let root_minimum = "10.0.19041.0".parse().unwrap();
        let archive_minimum = archive_minimum.map(|minimum| minimum.parse().unwrap());
        let detected_minimum = detected_minimum.parse().unwrap();
        let mut manifest = InstallerManifest {
            minimum_os_version: Some(root_minimum),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let mut new_installers = Vec::new();
        for architecture in [Architecture::X64, Architecture::Arm64] {
            for (installer_type, extension) in [
                (InstallerType::Zip, "zip"),
                (InstallerType::Msix, "msixbundle"),
            ] {
                manifest
                    .installers
                    .push(Installer {
                        r#type: Some(installer_type),
                        minimum_os_version: if installer_type == InstallerType::Zip {
                            archive_minimum
                        } else {
                            Some(root_minimum)
                        },
                        ..Installer::new(
                            architecture,
                            format!("https://example.com/NanaBox_1.6.1498.0.{extension}")
                                .parse()
                                .unwrap(),
                            [0xAB; 32].into(),
                        )
                    })
                    .unwrap();
                new_installers.push(Installer {
                    r#type: Some(installer_type),
                    minimum_os_version: (installer_type == InstallerType::Msix)
                        .then_some(detected_minimum),
                    ..Installer::new(
                        architecture,
                        format!("https://example.com/NanaBox_1.7.1633.0.{extension}")
                            .parse()
                            .unwrap(),
                        [0xAB; 32].into(),
                    )
                });
            }
        }

        manifest
            .update_installers(&updates(&new_installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.installers.len(), 4);
        let archive_minimum = archive_minimum.unwrap_or(root_minimum);
        assert_eq!(
            manifest.minimum_os_version,
            (archive_minimum == detected_minimum).then_some(archive_minimum)
        );
        for installer in &manifest.installers {
            let expected = if installer.r#type == Some(InstallerType::Zip) {
                archive_minimum
            } else {
                detected_minimum
            };
            assert_eq!(
                installer.minimum_os_version.or(manifest.minimum_os_version),
                Some(expected)
            );
        }
    }

    #[rstest]
    #[case::root_defaults(false)]
    #[case::installer_overrides(true)]
    fn inherits_root_properties_without_replacing_installer_values(#[case] overrides: bool) {
        let installer = if overrides {
            Installer {
                r#type: Some(InstallerType::Inno),
                nested_installer_type: Some(NestedInstallerType::Inno),
                scope: Some(Scope::User),
                upgrade_behavior: Some(UpgradeBehavior::UninstallPrevious),
                file_extensions: BoundedSet::from(["custom".parse().unwrap()]),
                ..Installer::new(
                    Architecture::X64,
                    "https://example.com/app.exe".parse().unwrap(),
                    [0xAB; 32].into(),
                )
            }
        } else {
            Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };
        let manifest = InstallerManifest {
            r#type: Some(InstallerType::Nullsoft),
            nested_installer_type: Some(NestedInstallerType::Portable),
            scope: Some(Scope::Machine),
            upgrade_behavior: Some(UpgradeBehavior::Install),
            file_extensions: BoundedSet::from(["slu".parse().unwrap()]),
            installers: [installer.clone()].into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let expected = if overrides {
            installer
        } else {
            Installer {
                r#type: manifest.r#type,
                nested_installer_type: manifest.nested_installer_type,
                scope: manifest.scope,
                upgrade_behavior: manifest.upgrade_behavior,
                file_extensions: manifest.file_extensions.clone(),
                ..Installer::new(
                    Architecture::X64,
                    "https://example.com/app.exe".parse().unwrap(),
                    [0xAB; 32].into(),
                )
            }
        };

        assert_eq!(
            manifest.inherit_manifest_properties().collect::<Vec<_>>(),
            vec![expected]
        );
    }

    #[test]
    fn shared_url_preserves_manifest_architectures() {
        let mut manifest = InstallerManifest {
            installers: [Architecture::X86, Architecture::X64]
                .map(|architecture| {
                    Installer::new(
                        architecture,
                        "https://example.com/app-1.exe".parse().unwrap(),
                        [0xAB; 32].into(),
                    )
                })
                .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let new_installer = Installer::new(
            Architecture::X86,
            "https://example.com/app-2.exe".parse().unwrap(),
            [0xAB; 32].into(),
        );

        manifest
            .update_installers(&updates(from_ref(&new_installer)), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.installers.len(), 2);
        assert_eq!(manifest.installers[0].architecture, Architecture::X86);
        assert_eq!(manifest.installers[1].architecture, Architecture::X64);
        assert!(
            manifest
                .installers
                .iter()
                .all(|installer| installer.url == new_installer.url)
        );
    }

    #[test]
    fn update_keeps_installers_without_previous_matches() {
        let previous_installer = Installer::new(
            Architecture::X64,
            "https://example.com/app-1-x64.exe".parse().unwrap(),
            [0xAB; 32].into(),
        );
        let mut manifest = InstallerManifest {
            installers: [previous_installer].into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let new_installers = [Architecture::X64, Architecture::Arm64].map(|architecture| {
            Installer::new(
                architecture,
                format!("https://example.com/app-2-{architecture}.exe")
                    .parse()
                    .unwrap(),
                [0xAB; 32].into(),
            )
        });
        manifest
            .update_installers(&updates(&new_installers), &HashMap::new())
            .unwrap();
        let installers = manifest.installers;

        assert_eq!(installers.len(), 2);
        assert!(
            new_installers
                .iter()
                .all(|installer| installers.contains(installer))
        );
    }

    #[test]
    fn update_repairs_inherited_nested_paths_and_preserves_aliases() {
        let mut manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Portable),
            nested_installer_files: BoundedSet::from([NestedInstallerFiles {
                relative_file_path: "app-1/bin/app.exe".parse().unwrap(),
                portable_command_alias: Some("app".parse().unwrap()),
            }]),
            installers: [Installer::new(
                Architecture::X64,
                "https://example.com/app-1.zip".parse().unwrap(),
                [0xAB; 32].into(),
            )]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let new_installer = Installer {
            r#type: Some(InstallerType::Zip),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/app-2.zip".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };
        let candidates =
            HashMap::from([(new_installer.url.clone(), vec!["app-2/bin/app.EXE".into()])]);

        manifest
            .update_installers(&[new_installer.into()], &candidates)
            .unwrap();
        let installers = manifest.installers;

        assert_eq!(installers.len(), 1);
        assert_eq!(
            installers[0].nested_installer_type,
            Some(NestedInstallerType::Portable)
        );
        assert_eq!(
            installers[0].nested_installer_files,
            BoundedSet::from([NestedInstallerFiles {
                relative_file_path: "app-2/bin/app.EXE".parse().unwrap(),
                portable_command_alias: Some("app".parse().unwrap()),
            }])
        );
    }

    #[rstest]
    #[case::exe_detected_as_portable(
        Some(NestedInstallerType::Exe),
        Some(NestedInstallerType::Portable),
        Some(NestedInstallerType::Exe)
    )]
    #[case::declared_portable(
        Some(NestedInstallerType::Portable),
        Some(NestedInstallerType::Inno),
        Some(NestedInstallerType::Portable)
    )]
    #[case::detected_installer_type(
        Some(NestedInstallerType::Exe),
        Some(NestedInstallerType::Inno),
        Some(NestedInstallerType::Inno)
    )]
    #[case::unknown_previous(
        None,
        Some(NestedInstallerType::Portable),
        Some(NestedInstallerType::Portable)
    )]
    #[case::unknown_new(Some(NestedInstallerType::Exe), None, Some(NestedInstallerType::Exe))]
    fn update_preserves_nested_installer_type_when_portable(
        #[case] previous_type: Option<NestedInstallerType>,
        #[case] detected_type: Option<NestedInstallerType>,
        #[case] expected_type: Option<NestedInstallerType>,
    ) {
        let mut manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: previous_type,
            installers: [Architecture::X64, Architecture::Arm64]
                .map(|architecture| {
                    Installer::new(
                        architecture,
                        format!("https://example.com/app-1-{architecture}.zip")
                            .parse()
                            .unwrap(),
                        [0xAB; 32].into(),
                    )
                })
                .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let new_installers =
            [Architecture::X64, Architecture::Arm64].map(|architecture| Installer {
                r#type: Some(InstallerType::Zip),
                nested_installer_type: detected_type,
                ..Installer::new(
                    architecture,
                    format!("https://example.com/app-2-{architecture}.zip")
                        .parse()
                        .unwrap(),
                    [0xAB; 32].into(),
                )
            });

        manifest
            .update_installers(&updates(&new_installers), &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.r#type, Some(InstallerType::Zip));
        assert_eq!(manifest.nested_installer_type, expected_type);
        assert_eq!(manifest.installers.len(), 2);
        for installer in &manifest.installers {
            assert_eq!(installer.nested_installer_type, None);
            assert!(new_installers.iter().any(|new_installer| {
                new_installer.architecture == installer.architecture
                    && new_installer.url == installer.url
            }));
        }
    }

    #[test]
    fn shared_installer_preserves_scopes_through_manifest_generation() {
        const INSTALLER_URL: &str = "https://github.com/streamlink/windows-builds/releases/download/8.6.1-1/streamlink-8.6.1-1-py314-x86_64.exe";
        const INSTALLER_SHA_256: &str =
            "C3265138A124D2481AC4B7A82D6E129A8FF52B5487575CF6EADE3EB217BEBDCE";

        let previous_installers = [(Scope::User, "/CURRENTUSER"), (Scope::Machine, "/ALLUSERS")]
            .map(|(scope, custom)| Installer {
                r#type: Some(InstallerType::Nullsoft),
                scope: Some(scope),
                switches: Switches {
                    custom: Some(custom.parse().unwrap()),
                    ..Default::default()
                },
                ..Installer::new(
                    Architecture::X64,
                    "https://example.com/streamlink-8.6.0.exe".parse().unwrap(),
                    [0xAB; 32].into(),
                )
            });
        // Analysis observes the executable's default scope without the manifest's switches.
        let new_installer = Installer {
            r#type: Some(InstallerType::Nullsoft),
            scope: Some(Scope::Machine),
            ..Installer::new(
                Architecture::X64,
                INSTALLER_URL.parse().unwrap(),
                serde_saphyr::from_str(INSTALLER_SHA_256).unwrap(),
            )
        };
        let mut manifest = InstallerManifest {
            installers: previous_installers.into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        manifest
            .update_installers(&[new_installer.into()], &HashMap::new())
            .unwrap();
        manifest.normalize_installers(&EXAMPLE_LOCALE);

        assert_eq!(manifest.scope, None);
        assert_eq!(
            to_yaml_string(&manifest.installers).unwrap(),
            indoc::indoc! {"
                - Architecture: x64
                  Scope: user
                  InstallerUrl: https://github.com/streamlink/windows-builds/releases/download/8.6.1-1/streamlink-8.6.1-1-py314-x86_64.exe
                  InstallerSha256: C3265138A124D2481AC4B7A82D6E129A8FF52B5487575CF6EADE3EB217BEBDCE
                  InstallerSwitches:
                    Custom: /CURRENTUSER
                - Architecture: x64
                  Scope: machine
                  InstallerUrl: https://github.com/streamlink/windows-builds/releases/download/8.6.1-1/streamlink-8.6.1-1-py314-x86_64.exe
                  InstallerSha256: C3265138A124D2481AC4B7A82D6E129A8FF52B5487575CF6EADE3EB217BEBDCE
                  InstallerSwitches:
                    Custom: /ALLUSERS
            "}
        );
    }

    #[rstest]
    #[case::shared_user(true, Some(Scope::User), Some(Scope::Machine), Some(Scope::User))]
    #[case::shared_machine(true, Some(Scope::Machine), Some(Scope::User), Some(Scope::Machine))]
    #[case::unknown_previous(true, None, Some(Scope::Machine), Some(Scope::Machine))]
    #[case::unknown_new(true, Some(Scope::User), None, Some(Scope::User))]
    #[case::separate_url(false, Some(Scope::User), Some(Scope::Machine), Some(Scope::Machine))]
    fn merges_scope_for_shared_and_separate_installers(
        #[case] duplicate_url: bool,
        #[case] previous_scope: Option<Scope>,
        #[case] detected_scope: Option<Scope>,
        #[case] expected_scope: Option<Scope>,
    ) {
        let previous_installer = Installer {
            scope: previous_scope,
            ..Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };
        let new_installer = Installer {
            scope: detected_scope,
            ..Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };
        assert_eq!(
            merge_installer(previous_installer, new_installer.into(), duplicate_url).scope,
            expected_scope
        );
    }
}
