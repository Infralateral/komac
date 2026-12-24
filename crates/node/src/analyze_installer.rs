use std::{
    collections::{HashMap, hash_map::Entry},
    num::NonZeroUsize,
    sync::Arc,
};

use camino::Utf8PathBuf;
use color_eyre::eyre::{Report, Result, WrapErr, eyre};
use futures_util::{StreamExt, TryStreamExt, stream};
use indexmap::IndexMap;
use komac_core::{
    analysis::{Analyzer, FontAnalysis, InstallerUpdate, MatchedInstaller},
    download::{DownloadedFile, Downloader},
    manifests::Url,
    traits::InstallerManifestExt,
};
use napi::Either;
use tokio::task::spawn_blocking;
use winget_types::{
    Sha256String,
    installer::{Architecture, InstallerManifest, InstallerType, ReleaseDate},
    url::HttpUrl,
};

use super::{
    error::InvalidArgument,
    types::{
        AnalyzedArtifact, AnalyzedInstaller, AppsAndFeaturesEntry, DetectedVersions,
        InstallerSource,
    },
};

#[derive(Clone)]
pub struct ArtifactAnalysis {
    pub url: HttpUrl,
    pub sha256: Sha256String,
    pub release_date: Option<ReleaseDate>,
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub font_version: Option<String>,
    pub installers: Vec<MatchedInstaller<InstallerUpdate>>,
    pub possible_installer_files: Vec<Utf8PathBuf>,
}

pub(super) struct ParsedInstallerSource {
    pub(super) url: Url,
    nested_installer_matches: Vec<String>,
}

pub(super) fn parse_installer_inputs(
    inputs: Vec<Either<String, InstallerSource>>,
) -> Result<Vec<ParsedInstallerSource>> {
    if inputs.is_empty() {
        return Err(InvalidArgument("At least one installer is required".into()).into());
    }

    inputs
        .into_iter()
        .map(|input| {
            let (url, overrides, nested_installer_matches) = match input {
                Either::A(url) => (url, None, None),
                Either::B(source) => (
                    source.url,
                    source.overrides,
                    source.nested_installer_matches,
                ),
            };
            Ok(ParsedInstallerSource {
                url: parse_installer_url(&url, overrides.unwrap_or_default())?,
                nested_installer_matches: nested_installer_matches.unwrap_or_default(),
            })
        })
        .collect()
}

fn parse_installer_url(input: &str, overrides: HashMap<String, serde_json::Value>) -> Result<Url> {
    let url = input.trim();
    if url.is_empty() {
        return Err(InvalidArgument("Installer URLs must not be empty".into()).into());
    }

    Ok(Url::with_overrides(url, overrides)
        .map_err(|error| InvalidArgument(format!("Invalid installer URL {url:?}: {error}")))?)
}

pub(super) async fn analyze_sources(
    downloader: Arc<Downloader>,
    concurrency: NonZeroUsize,
    sources: Vec<ParsedInstallerSource>,
    font_version: bool,
    manifest: Option<&InstallerManifest>,
) -> Result<Vec<ArtifactAnalysis>> {
    let mut unique_urls = IndexMap::new();
    let parsed_sources = sources
        .into_iter()
        .map(|mut source| {
            let previous_installer = manifest.and_then(|manifest| {
                manifest.installer_for_url(source.url.inner(), source.url.override_architecture())
            });
            let (installer_type, nested_installer_files) = source
                .url
                .overrides
                .analysis_hints(previous_installer.as_ref());
            let key = AnalysisKey {
                url: source.url.original_url().to_string(),
                nested_installer_matches: source.nested_installer_matches,
                nested_installer_files,
                target_architecture: source
                    .url
                    .override_architecture()
                    .or_else(|| Architecture::from_url(source.url.inner().as_str()))
                    .or_else(|| {
                        previous_installer
                            .as_ref()
                            .map(|installer| installer.architecture)
                    }),
                installer_type,
            };
            // Only cache the underlying analysis. Explicit overrides belong to each source.
            let overrides = std::mem::take(&mut source.url.overrides);
            unique_urls
                .entry(key.clone())
                .or_insert((source.url, 0_usize))
                .1 += 1;
            (key, overrides)
        })
        .collect::<Vec<_>>();

    // Resolving a GitHub latest link can change the URL stored in the result.
    let mut analyzed_by_url = stream::iter(unique_urls)
        .map(|(source_key, (url, source_count))| {
            let downloader = Arc::clone(&downloader);
            async move {
                let mut files = downloader
                    .download([url])
                    .await
                    .wrap_err("Failed to download installer")?;
                let file = files
                    .pop()
                    .ok_or_else(|| eyre!("Downloader returned no file for {}", source_key.url))?;
                let (source_key, analysis) = spawn_blocking(move || {
                    let analysis = analyze_download(
                        file,
                        &source_key.nested_installer_matches,
                        &source_key.nested_installer_files,
                        font_version,
                        source_key.installer_type,
                        source_key.target_architecture,
                    )?;
                    Ok::<_, Report>((source_key, analysis))
                })
                .await
                .wrap_err("Installer analysis task failed")??;
                Ok::<_, Report>((source_key, (analysis, source_count)))
            }
        })
        .buffer_unordered(concurrency.get())
        .try_collect::<HashMap<_, _>>()
        .await?;

    parsed_sources
        .into_iter()
        .map(|(source_key, overrides)| {
            let mut analysis = match analyzed_by_url.entry(source_key) {
                Entry::Occupied(mut entry) => {
                    if entry.get().1 == 1 {
                        entry.remove().0
                    } else {
                        let (analysis, remaining) = entry.get_mut();
                        *remaining -= 1;
                        analysis.clone()
                    }
                }
                Entry::Vacant(entry) => {
                    return Err(eyre!("No analysis was returned for {}", entry.key().url));
                }
            };
            for matched in &mut analysis.installers {
                matched.update.apply_overrides(&overrides);
            }
            Ok(analysis)
        })
        .collect()
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct AnalysisKey {
    url: String,
    nested_installer_matches: Vec<String>,
    nested_installer_files: Vec<String>,
    installer_type: Option<InstallerType>,
    target_architecture: Option<Architecture>,
}

fn analyze_download(
    mut file: DownloadedFile,
    nested_installer_matches: &[String],
    nested_installer_files: &[String],
    font_version: bool,
    installer_type: Option<InstallerType>,
    target_architecture: Option<Architecture>,
) -> Result<ArtifactAnalysis> {
    let architecture = file.download.architecture();
    let file_name = file.download.file_name().to_owned();
    let mut analyzer = Analyzer::with_installer_type(
        &mut file.file,
        &file_name,
        if font_version {
            FontAnalysis::Version
        } else {
            FontAnalysis::None
        },
        installer_type,
        &[],
        target_architecture.or(architecture),
    )
    .wrap_err_with(|| format!("Failed to analyze {file_name}"))?;

    let matched = if let Some(zip) = &mut analyzer.zip {
        if nested_installer_matches.is_empty() {
            zip.analyze_files_with_metadata(nested_installer_files)
        } else {
            zip.analyze_matches_with_metadata(nested_installer_matches)
        }
        .wrap_err_with(|| format!("Failed to analyze matching installers in {file_name}"))?
    } else {
        Vec::new()
    };

    let installers = if !matched.is_empty()
        || (analyzer.zip.is_some() && !nested_installer_matches.is_empty())
    {
        analyzer.file_version = first_non_empty(
            matched
                .iter()
                .filter_map(|analysis| analysis.file_version.as_deref()),
        )
        .map(str::to_owned)
        .or(analyzer.file_version);
        analyzer.product_version = first_non_empty(
            matched
                .iter()
                .filter_map(|analysis| analysis.product_version.as_deref()),
        )
        .map(str::to_owned)
        .or(analyzer.product_version);
        analyzer.font_version = first_non_empty(
            matched
                .iter()
                .filter_map(|analysis| analysis.font_version.as_deref()),
        )
        .map(str::to_owned)
        .or(analyzer.font_version);
        matched
    } else {
        analyzer
            .installers
            .drain(..)
            .map(|update| MatchedInstaller {
                update,
                file_version: analyzer.file_version.clone(),
                product_version: analyzer.product_version.clone(),
                font_version: analyzer.font_version.clone(),
            })
            .collect()
    };

    let installers = installers
        .into_iter()
        .map(|analysis| {
            let arch = architecture
                .or(analysis.update.installer.architecture)
                .or(target_architecture);
            Ok(MatchedInstaller {
                update: analysis.update.with_download(
                    file.download.url().inner().clone(),
                    file.sha256,
                    file.last_modified,
                    arch,
                )?,
                file_version: analysis.file_version,
                product_version: analysis.product_version,
                font_version: analysis.font_version,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let possible_installer_files = analyzer
        .zip
        .take()
        .map(|zip| zip.possible_installer_files)
        .unwrap_or_default();

    Ok(ArtifactAnalysis {
        url: file.download.into_url().into_inner(),
        sha256: file.sha256,
        release_date: file.last_modified,
        file_version: analyzer.file_version,
        product_version: analyzer.product_version,
        font_version: analyzer.font_version,
        installers,
        possible_installer_files,
    })
}

pub(super) fn first_non_empty<'a>(values: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    values.map(str::trim).find(|value| !value.is_empty())
}

impl From<ArtifactAnalysis> for AnalyzedArtifact {
    fn from(analysis: ArtifactAnalysis) -> Self {
        Self {
            url: analysis.url.to_string(),
            sha256: analysis.sha256.to_string(),
            release_date: analysis.release_date.map(|date| date.to_string()),
            versions: DetectedVersions {
                file: analysis.file_version,
                product: analysis.product_version,
                font: analysis.font_version,
            },
            installers: analysis
                .installers
                .into_iter()
                .map(AnalyzedInstaller::from)
                .collect(),
        }
    }
}

impl From<MatchedInstaller<InstallerUpdate>> for AnalyzedInstaller {
    fn from(analysis: MatchedInstaller<InstallerUpdate>) -> Self {
        let installer = analysis.update.into_installer();
        Self {
            versions: DetectedVersions {
                file: analysis.file_version,
                product: analysis.product_version,
                font: analysis.font_version,
            },
            locale: installer.locale.map(|locale| locale.to_string()),
            architecture: installer.architecture.to_string(),
            installer_type: installer
                .r#type
                .map(|installer_type| installer_type.to_string()),
            nested_installer_type: installer
                .nested_installer_type
                .map(|installer_type| installer_type.to_string()),
            nested_installer_files: installer
                .nested_installer_files
                .into_iter()
                .map(|file| file.relative_file_path.to_string())
                .collect(),
            apps_and_features_entries: installer
                .apps_and_features_entries
                .into_iter()
                .filter(|entry| !entry.is_empty())
                .map(|entry| AppsAndFeaturesEntry {
                    display_name: entry.display_name.map(|value| value.into_inner().into()),
                    publisher: entry.publisher.map(|value| value.into_inner().into()),
                    display_version: entry.display_version.as_ref().map(ToString::to_string),
                    product_code: entry.product_code.map(|value| value.into_inner().into()),
                    upgrade_code: entry.upgrade_code.map(|value| value.into_inner().into()),
                    installer_type: entry
                        .installer_type
                        .map(|installer_type| installer_type.to_string()),
                })
                .collect(),
            scope: installer.scope.map(|scope| scope.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use winget_types::installer::{Architecture, Installer, InstallerType};

    use super::{AnalysisKey, MatchedInstaller, parse_installer_url};
    use crate::types::AnalyzedInstaller;

    #[test]
    fn combines_node_overrides_with_the_url_suffix() {
        let inputs = super::parse_installer_inputs(vec![napi::Either::B(super::InstallerSource {
            url: "https://example.com/app.exe|x86|Scope=user".into(),
            overrides: Some(
                [
                    ("Architecture".into(), "arm64".into()),
                    ("InstallerLocale".into(), "fr-FR".into()),
                ]
                .into(),
            ),
            nested_installer_matches: None,
        })])
        .unwrap();
        let mut installer = Installer::new(
            Architecture::X86,
            inputs[0].url.inner().clone(),
            [0xAB; 32].into(),
        );
        inputs[0].url.overrides.apply(&mut installer);
        assert_eq!(installer.architecture.to_string(), "arm64");
        assert_eq!(installer.scope.unwrap().to_string(), "user");
        assert_eq!(installer.locale.unwrap().to_string(), "fr-FR");
    }

    #[test]
    fn keeps_architecture_out_of_the_url() {
        let url = parse_installer_url("https://example.com/app.exe", HashMap::new()).unwrap();

        assert_eq!(url.as_str(), "https://example.com/app.exe");
        assert_eq!(url.override_architecture(), None);
    }

    #[test]
    fn nested_match_rules_are_part_of_the_analysis_cache_key() {
        let url = "https://example.com/archive.zip".to_owned();
        let first = AnalysisKey {
            url: url.clone(),
            nested_installer_matches: vec!["first.exe".to_owned()],
            nested_installer_files: Vec::new(),
            installer_type: None,
            target_architecture: None,
        };
        let second = AnalysisKey {
            url,
            nested_installer_matches: vec!["second.exe".to_owned()],
            nested_installer_files: Vec::new(),
            installer_type: None,
            target_architecture: None,
        };

        assert_ne!(first, second);
    }

    #[test]
    fn manifest_installer_type_is_part_of_the_analysis_cache_key() {
        let msix = AnalysisKey {
            url: "https://example.com/app.msix".to_owned(),
            nested_installer_matches: Vec::new(),
            nested_installer_files: Vec::new(),
            installer_type: Some(InstallerType::Msix),
            target_architecture: None,
        };
        let zip = AnalysisKey {
            installer_type: Some(InstallerType::Zip),
            ..msix.clone()
        };
        assert_ne!(msix, zip);
    }

    #[test]
    fn manifest_nested_files_are_part_of_the_analysis_cache_key() {
        let first = AnalysisKey {
            url: "https://example.com/archive.zip".to_owned(),
            nested_installer_matches: Vec::new(),
            nested_installer_files: vec!["x64/setup.msi".to_owned()],
            installer_type: Some(InstallerType::Zip),
            target_architecture: None,
        };
        let second = AnalysisKey {
            nested_installer_files: vec!["arm64/setup.msi".to_owned()],
            ..first.clone()
        };

        assert_ne!(first, second);
    }

    #[test]
    fn installer_analysis_preserves_its_detected_versions() {
        let installer = AnalyzedInstaller::from(MatchedInstaller {
            update: Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
            .into(),
            file_version: Some("1.2.3.4".to_owned()),
            product_version: Some("1.2.3".to_owned()),
            font_version: Some("Version 1.234".to_owned()),
        });

        assert_eq!(installer.versions.file.as_deref(), Some("1.2.3.4"));
        assert_eq!(installer.versions.product.as_deref(), Some("1.2.3"));
        assert_eq!(installer.versions.font.as_deref(), Some("Version 1.234"));
    }
}
