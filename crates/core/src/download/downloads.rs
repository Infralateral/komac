use std::{collections::HashMap, fs::File, mem, num::NonZeroUsize, thread};

use color_eyre::Result;
use futures_util::{StreamExt, TryStreamExt, stream};
use tracing::debug;
use winget_types::installer::InstallerManifest;

use super::DownloadedFile;
use crate::{
    analysis::{Analyzer, FontAnalysis, InstallerUpdate, Zip},
    manifests::Url,
    traits::{InstallerManifestExt, fix_relative_paths},
};

#[derive(Default)]
pub struct Downloads(Vec<DownloadedFile>);

impl Downloads {
    /// Creates a new [`Downloads`] from an iterator of [`DownloadedFile`].
    pub fn new<I>(downloads: I) -> Self
    where
        I: IntoIterator<Item = DownloadedFile>,
    {
        Self(downloads.into_iter().collect())
    }

    /// Removes and returns the last downloaded file, if any.
    pub fn pop(&mut self) -> Option<DownloadedFile> {
        self.0.pop()
    }

    pub async fn analyze(
        &mut self,
        manifest: Option<&InstallerManifest>,
    ) -> Result<HashMap<Url, Analyzer<'_, File, InstallerUpdate>>> {
        self.analyze_with_zip_selection(manifest, |_| Ok(())).await
    }

    pub async fn analyze_with_zip_selection(
        &mut self,
        manifest: Option<&InstallerManifest>,
        select: impl Fn(&mut Zip<&mut File>) -> Result<()> + Copy,
    ) -> Result<HashMap<Url, Analyzer<'_, File, InstallerUpdate>>> {
        stream::iter(self.0.iter_mut().map(
            |DownloadedFile {
                 file,
                 download,
                 sha256,
                 last_modified,
                 ..
             }| async move {
                let architecture = download.architecture();
                let previous_installer = manifest.and_then(|manifest| {
                    manifest.installer_for_url(download.url().inner(), architecture)
                });
                let overrides = &download.url().overrides;
                let (installer_type, nested_installer_files) =
                    overrides.analysis_hints(previous_installer.as_ref());
                let target_architecture = architecture.or_else(|| {
                    previous_installer
                        .as_ref()
                        .map(|installer| installer.architecture)
                });
                let mut file_analyzer = Analyzer::with_installer_type(
                    file,
                    download.file_name(),
                    FontAnalysis::None,
                    installer_type,
                    &nested_installer_files,
                    target_architecture,
                )?;
                // An ambiguous archive may have moved its previous payload to a versioned path.
                if let Some(zip) = &mut file_analyzer.zip
                    && !overrides.contains("NestedInstallerFiles")
                    && let Some(previous) = previous_installer
                    && file_analyzer
                        .installers
                        .iter()
                        .all(|update| update.installer.nested_installer_files.is_empty())
                {
                    let nested_files = fix_relative_paths(
                        previous.nested_installer_files,
                        &zip.possible_installer_files,
                    );
                    let paths = nested_files
                        .iter()
                        .map(|file| file.relative_file_path.to_string())
                        .collect::<Vec<_>>();
                    let matched = zip.analyze_files_with_metadata(&paths)?;
                    if !matched.is_empty() {
                        file_analyzer.installers =
                            matched.into_iter().map(|entry| entry.update).collect();
                    }
                }
                if let Some(zip) = &mut file_analyzer.zip
                    && !overrides.contains("NestedInstallerFiles")
                {
                    select(zip)?;
                    if !zip.installers.is_empty() {
                        file_analyzer.installers = mem::take(&mut zip.installers);
                    }
                }
                debug!("{download}: {architecture:?}");
                let mut file_analyzer = file_analyzer.map_installers(|analysis| {
                    let arch = architecture
                        .or(analysis.installer.architecture)
                        .or(target_architecture);
                    let mut update = analysis.with_download(
                        download.url().inner().clone(),
                        *sha256,
                        *last_modified,
                        arch,
                    )?;
                    update.apply_overrides(overrides);
                    Ok(update)
                })?;
                file_analyzer.file_name = mem::take(&mut download.file_name);
                Ok((download.url().clone(), file_analyzer))
            },
        ))
        .buffer_unordered(thread::available_parallelism().map_or(1, NonZeroUsize::get))
        .try_collect::<HashMap<_, _>>()
        .await
    }
}

impl Extend<DownloadedFile> for Downloads {
    fn extend<T: IntoIterator<Item = DownloadedFile>>(&mut self, iter: T) {
        self.0.extend(iter);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        io::{Cursor, Seek, Write},
    };

    use msi::{Column, Insert, Package, PackageType, Value};
    use winget_types::{
        Sha256String,
        installer::{
            Architecture, Installer, InstallerType, NestedInstallerFiles, NestedInstallerType,
            Scope,
        },
        url::HttpUrl,
    };
    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::*;
    use crate::{analysis::Optional, download::Download};

    fn msi_with_properties(properties: &[(&str, &str)]) -> Result<Package<Cursor<Vec<u8>>>> {
        let mut msi = Package::create(PackageType::Installer, Cursor::new(Vec::new()))?;
        msi.create_table(
            "Property",
            vec![
                Column::build("Property").primary_key().string(72),
                Column::build("Value").string(0),
            ],
        )?;
        msi.insert_rows(
            Insert::into("Property").rows(
                properties
                    .iter()
                    .map(|&(name, value)| vec![Value::from(name), Value::from(value)])
                    .collect(),
            ),
        )?;
        msi.create_table(
            "Directory",
            vec![
                Column::build("Directory").primary_key().string(72),
                Column::build("Directory_Parent").nullable().string(72),
                Column::build("DefaultDir").string(255),
            ],
        )?;
        Ok(msi)
    }

    #[tokio::test]
    async fn preserves_distinct_overrides_for_the_same_url() -> Result<()> {
        let mut files = Downloads::default();
        for scope in ["user", "machine"] {
            let mut file = tempfile::tempfile()?;
            file.write_all(
                &msi_with_properties(&[("ALLUSERS", "1")])?
                    .into_inner()?
                    .into_inner(),
            )?;
            file.rewind()?;
            let sha256 = Sha256String::hash_from_reader(&mut file)?;
            file.rewind()?;
            files.extend([DownloadedFile {
                file,
                download: Download {
                    url: format!("https://example.com/app.msi|Scope={scope}").parse()?,
                    file_name: "app.msi".into(),
                    response: None,
                },
                sha256,
                last_modified: None,
            }]);
        }
        let results = files.analyze(None).await?;
        let scopes = results
            .into_values()
            .map(|analysis| {
                analysis
                    .into_installers()
                    .remove(0)
                    .into_installer()
                    .scope
                    .unwrap()
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(scopes, BTreeSet::from([Scope::User, Scope::Machine]));
        Ok(())
    }

    #[rstest::rstest]
    #[case::user(None, Optional::Unset, None)]
    #[case::machine(Some("1"), Optional::Some(Scope::Machine), Some(Scope::Machine))]
    #[case::unknown(Some("2"), Optional::None, Some(Scope::User))]
    fn wix_scope_updates_previous_entry(
        #[case] all_users: Option<&str>,
        #[case] detected_scope: Optional<Scope>,
        #[case] expected: Option<Scope>,
    ) -> Result<()> {
        let mut properties = vec![("WIXUI_INSTALLDIR", "INSTALLDIR")];
        if let Some(value) = all_users {
            properties.push(("ALLUSERS", value));
        }
        let mut file = msi_with_properties(&properties)?.into_inner()?;
        file.rewind()?;
        let analysis = Analyzer::new(&mut file, "app.msi", FontAnalysis::None)?;
        assert_eq!(analysis.installers[0].scope, detected_scope);
        let url = "https://example.com/app.msi".parse()?;
        let mut manifest = InstallerManifest {
            installers: [Installer {
                r#type: Some(InstallerType::Wix),
                scope: Some(Scope::User),
                ..Installer::new(Architecture::X64, url, [0xAB; 32].into())
            }]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        let analysis = analysis.map_installers(|analysis| {
            analysis.with_download(
                manifest.installers[0].url.clone(),
                manifest.installers[0].sha256,
                None,
                None,
            )
        })?;
        manifest
            .update_installers(&analysis.installers, &HashMap::new())
            .unwrap();
        assert_eq!(manifest.installers[0].r#type, Some(InstallerType::Wix));
        assert_eq!(manifest.installers[0].scope, expected);
        Ok(())
    }

    #[rstest::rstest]
    #[case::x64(Architecture::X64, "x64")]
    #[case::arm64(Architecture::Arm64, "Arm64")]
    #[tokio::test]
    async fn new_msi_does_not_inherit_zip_analysis_hints(
        #[case] architecture: Architecture,
        #[case] msi_architecture: &str,
    ) -> Result<()> {
        let mut msi = Package::create(PackageType::Installer, tempfile::tempfile()?)?;
        msi.summary_info_mut().set_arch(msi_architecture);
        msi.create_table(
            "Property",
            vec![
                Column::build("Property").primary_key().string(72),
                Column::build("Value").string(0),
            ],
        )?;
        msi.create_table(
            "Directory",
            vec![
                Column::build("Directory").primary_key().string(72),
                Column::build("Directory_Parent").nullable().string(72),
                Column::build("DefaultDir").string(255),
            ],
        )?;
        let mut file = msi.into_inner()?;
        file.rewind()?;
        let sha256 = Sha256String::hash_from_reader(&mut file)?;
        file.rewind()?;
        let mut files = Downloads::new([DownloadedFile {
            file,
            download: Download {
                url: format!("https://example.com/v2/app-{architecture}.msi").parse()?,
                file_name: format!("app-{architecture}.msi"),
                response: None,
            },
            sha256,
            last_modified: None,
        }]);
        let manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Portable),
            nested_installer_files: winget_types::BoundedSet::from([NestedInstallerFiles {
                relative_file_path: "app.exe".parse().unwrap(),
                portable_command_alias: None,
            }]),
            installers: [Installer::new(
                architecture,
                format!("https://example.com/v1/app-{architecture}.zip").parse()?,
                [0xAB; 32].into(),
            )]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };

        let results = files.analyze(Some(&manifest)).await?;
        let analyzer = results.values().next().unwrap();
        assert!(analyzer.zip.is_none());
        assert_eq!(
            analyzer.installers[0].installer.r#type,
            Some(InstallerType::Msi)
        );
        assert_eq!(analyzer.installers[0].installer.architecture, architecture);
        assert!(
            analyzer.installers[0]
                .installer
                .nested_installer_files
                .is_empty()
        );
        Ok(())
    }

    #[rstest::rstest]
    #[case::manifest_root(false, None, r"redist\GameInputRedist.msi")]
    #[case::installer_entry(true, None, r"redist\GameInputRedist.msi")]
    #[case::architecture_override(false, Some(Architecture::Arm64), r"redist\GameInputRedist.msi")]
    #[case::moved_payload(false, None, r"redist\3.3.214\GameInputRedist.msi")]
    #[tokio::test]
    async fn ambiguous_archive_analyzes_manifest_nested_installer(
        #[case] entry_overrides: bool,
        #[case] architecture_override: Option<Architecture>,
        #[case] previous_path: &str,
    ) -> Result<()> {
        let product_code = "{738E0982-AF6C-478E-B3DD-D03BD2A49C70}";
        let mut msi = msi_with_properties(&[("ProductCode", product_code)])?;
        msi.summary_info_mut().set_arch("x64");
        let msi_bytes = msi.into_inner()?.into_inner();
        let mut file = tempfile::tempfile()?;
        {
            let mut writer = ZipWriter::new(&mut file);
            for path in [
                "native/bin/arm64/GameInputRawInputProxy.exe",
                "native/bin/x64/GameInputRawInputProxy.exe",
                "native/bin/x86/GameInputRawInputProxy.exe",
                "redist/GameInputRedist.msi",
            ] {
                writer.start_file(path, SimpleFileOptions::default())?;
                writer.write_all(if path == "redist/GameInputRedist.msi" {
                    &msi_bytes
                } else {
                    b"helper executable must not be analyzed"
                })?;
            }
            writer.finish()?;
        }
        file.rewind()?;
        let sha256 = Sha256String::hash_from_reader(&mut file)?;
        file.rewind()?;
        let url = "https://globalcdn.nuget.org/packages/microsoft.gameinput.4.0.300.nupkg";
        let mut files = Downloads::new([DownloadedFile {
            file,
            download: Download {
                url: architecture_override
                    .map_or_else(
                        || url.to_owned(),
                        |architecture| format!("{url}|{architecture}"),
                    )
                    .parse()?,
                file_name: "microsoft.gameinput.4.0.300.nupkg".to_owned(),
                response: None,
            },
            sha256,
            last_modified: None,
        }]);
        let mut manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Wix),
            nested_installer_files: winget_types::BoundedSet::from([NestedInstallerFiles {
                relative_file_path: previous_path.parse().unwrap(),
                portable_command_alias: None,
            }]),
            installers: [Installer {
                product_code: Some("{DE514461-35F8-4F95-AAE9-630369B9E844}".parse().unwrap()),
                ..Installer::new(
                    Architecture::X64,
                    "https://globalcdn.nuget.org/packages/microsoft.gameinput.3.3.214.nupkg"
                        .parse()?,
                    [0xAB; 32].into(),
                )
            }]
            .into(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };
        if entry_overrides {
            manifest.installers[0].nested_installer_files = mem::replace(
                &mut manifest.nested_installer_files,
                winget_types::BoundedSet::from([NestedInstallerFiles {
                    relative_file_path: "native/bin/x86/GameInputRawInputProxy.exe"
                        .parse()
                        .unwrap(),
                    portable_command_alias: None,
                }]),
            );
        }
        let results = files.analyze(Some(&manifest)).await?;
        let (url, analyzer) = results.into_iter().next().unwrap();
        let expected_architecture = architecture_override.unwrap_or(Architecture::X64);
        assert_eq!(
            analyzer.installers[0].installer.architecture,
            expected_architecture
        );
        assert_eq!(
            analyzer.installers[0].installer.nested_installer_type,
            Some(NestedInstallerType::Msi)
        );
        let candidates = HashMap::from([(
            url.inner().clone(),
            analyzer
                .zip
                .as_ref()
                .unwrap()
                .possible_installer_files
                .clone(),
        )]);

        manifest
            .update_installers(&analyzer.installers, &candidates)
            .unwrap();
        manifest.optimize();

        assert_eq!(manifest.installers.len(), 1);
        assert_eq!(manifest.installers[0].architecture, expected_architecture);
        assert_eq!(manifest.installers[0].url, url.into_inner());
        assert_eq!(
            manifest.nested_installer_type,
            Some(NestedInstallerType::Msi)
        );
        assert_eq!(manifest.product_code.as_deref(), Some(product_code));
        assert_eq!(
            manifest
                .nested_installer_files
                .first()
                .unwrap()
                .relative_file_path
                .normalize()
                .as_str(),
            "redist\\GameInputRedist.msi"
        );
        Ok(())
    }

    #[tokio::test]
    async fn selected_zip_payload_supplies_architecture() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        let mut msi = msi_with_properties(&[])?;
        msi.summary_info_mut().set_arch("Arm64");
        let mut writer = ZipWriter::new(&mut file);
        writer.start_file("setup.msi", SimpleFileOptions::default())?;
        writer.write_all(&msi.into_inner()?.into_inner())?;
        writer.start_file("helper.exe", SimpleFileOptions::default())?;
        writer.finish()?;
        file.rewind()?;
        let sha256 = Sha256String::hash_from_reader(&mut file)?;
        file.rewind()?;
        let mut files = Downloads::new([DownloadedFile {
            file,
            download: Download {
                url: "https://example.com/setup.zip".parse()?,
                file_name: "setup.zip".into(),
                response: None,
            },
            sha256,
            last_modified: None,
        }]);
        let results = files
            .analyze_with_zip_selection(None, |zip| {
                zip.select_paths(&["setup.msi".into()], |_| Ok(None))
            })
            .await?;
        let installer = &results.values().next().unwrap().installers[0].installer;
        assert_eq!(installer.architecture, Architecture::Arm64);
        assert_eq!(
            installer.nested_installer_type,
            Some(NestedInstallerType::Msi)
        );
        assert_eq!(installer.sha256, sha256);
        Ok(())
    }

    #[tokio::test]
    async fn shared_zip_refreshes_each_nested_installer_display_version() -> Result<()> {
        let payloads = [("setup.msi", "2.0.0.65535"), ("tools.msi", "3.0.0")];
        let mut file = tempfile::tempfile()?;
        {
            let mut writer = ZipWriter::new(&mut file);
            for (path, version) in payloads {
                let msi = msi_with_properties(&[("ProductVersion", version)])?;
                writer.start_file(path, SimpleFileOptions::default())?;
                writer.write_all(&msi.into_inner()?.into_inner())?;
            }
            writer.start_file("helper.exe", SimpleFileOptions::default())?;
            writer.write_all(b"undeclared executable must not be analyzed")?;
            writer.finish()?;
        }
        file.rewind()?;
        let sha256 = Sha256String::hash_from_reader(&mut file)?;
        file.rewind()?;
        let mut files = Downloads::new([DownloadedFile {
            file,
            download: Download {
                url: "https://example.com/v2/app-x86.zip".parse()?,
                file_name: "app-x86.zip".to_owned(),
                response: None,
            },
            sha256,
            last_modified: None,
        }]);
        let old_url: HttpUrl = "https://example.com/v1/app-x86.zip".parse()?;
        let mut manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Msi),
            installers: payloads
                .iter()
                .map(|&(path, _)| Installer {
                    nested_installer_files: winget_types::BoundedSet::from([
                        NestedInstallerFiles {
                            relative_file_path: path.parse().unwrap(),
                            portable_command_alias: None,
                        },
                    ]),
                    apps_and_features_entries: serde_saphyr::from_str("- DisplayVersion: 1.0.0")
                        .unwrap(),
                    ..Installer::new(Architecture::X86, old_url.clone(), [0xAB; 32].into())
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
        };

        let results = files.analyze(Some(&manifest)).await?;
        let analyzer = results.values().next().unwrap();
        manifest
            .update_installers(&analyzer.installers, &HashMap::new())
            .unwrap();
        assert_eq!(manifest.installers.len(), payloads.len());
        for (path, version) in payloads {
            let installer = manifest
                .installers
                .iter()
                .find(|installer| {
                    installer
                        .nested_installer_files
                        .iter()
                        .any(|file| file.relative_file_path.as_str() == path)
                })
                .unwrap();
            assert_eq!(
                installer
                    .apps_and_features_entries
                    .iter()
                    .next()
                    .unwrap()
                    .display_version
                    .as_ref()
                    .unwrap()
                    .as_str(),
                version
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn manifest_zip_type_extracts_msix_during_download_analysis() -> Result<()> {
        for (root_type, entry_type, expected) in [
            (Some(InstallerType::Zip), None, InstallerType::Zip),
            (None, Some(InstallerType::Zip), InstallerType::Zip),
            (
                Some(InstallerType::Zip),
                Some(InstallerType::Msix),
                InstallerType::Msix,
            ),
        ] {
            let mut file = tempfile::tempfile()?;
            {
                let mut writer = ZipWriter::new(&mut file);
                for (path, contents) in [
                    ("AppxManifest.xml", br#"<Package>
                        <Identity Name="Test.App" Version="1.0.0.0" Publisher="CN=Test" ProcessorArchitecture="x64" />
                        <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" /></Dependencies>
                    </Package>"#.as_slice()),
                    ("AppxSignature.p7x", b"test signature".as_slice()),
                    ("Assets/font.ttf", &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                ] {
                    writer.start_file(path, SimpleFileOptions::default())?;
                    writer.write_all(contents)?;
                }
                writer.finish()?;
            }
            file.rewind()?;
            let sha256 = Sha256String::hash_from_reader(&mut file)?;
            file.rewind()?;
            let mut files = Downloads::new([DownloadedFile {
                file,
                download: Download {
                    url: "https://example.com/app-2.msix".parse()?,
                    file_name: "app-2.msix".to_owned(),
                    response: None,
                },
                sha256,
                last_modified: None,
            }]);
            let mut manifest = InstallerManifest {
                r#type: root_type,
                installers: [Installer {
                    r#type: entry_type,
                    ..Installer::new(
                        Architecture::X64,
                        "https://example.com/app-1.msix".parse()?,
                        [0xAB; 32].into(),
                    )
                }]
                .into(),
                ..InstallerManifest::new("Test.App".parse().unwrap(), "1.0".parse().unwrap())
            };
            let results = files.analyze(Some(&manifest)).await?;
            let analyzer = results.values().next().unwrap();
            assert_eq!(analyzer.installers[0].installer.r#type, Some(expected));
            if expected == InstallerType::Zip {
                assert_eq!(
                    analyzer.installers[0].installer.nested_installer_type,
                    Some(NestedInstallerType::Font)
                );
                assert_eq!(
                    analyzer.zip.as_ref().unwrap().possible_installer_files,
                    ["Assets/font.ttf"]
                );
                manifest
                    .update_installers(&analyzer.installers, &HashMap::new())
                    .unwrap();
                assert_eq!(manifest.installers[0].r#type, Some(InstallerType::Zip));
            } else {
                assert!(analyzer.zip.is_none());
            }
        }
        Ok(())
    }
}
