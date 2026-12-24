use std::collections::{HashMap, HashSet};

use winget_types::installer::{Architecture, ElevationRequirement, Installer, Scope};

use crate::analysis::{InstallerUpdate, extensions::FileExtension};

fn locale_score(previous_installer: &Installer, new_installer: &Installer) -> f64 {
    let Some(previous_locale) = previous_installer.locale.as_ref() else {
        return 0.0;
    };

    // Compare directly if installer analysis can detect a locale
    if let Some(new_locale) = new_installer.locale.as_ref() {
        if new_locale == previous_locale {
            return 3.0;
        }
        if new_locale.language() == previous_locale.language() {
            return 2.0;
        }
        return 0.0;
    }

    // Otherwise fall back to inferring locale from the URL
    let url = new_installer.url.as_str().to_ascii_lowercase();
    let url_tokens: Vec<&str> = url
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let has_token = |s: &str| url_tokens.contains(&s.to_ascii_lowercase().as_str());
    let mut score = 0.0;

    if has_token(previous_locale.language().as_str()) {
        score += 2.0;
    }
    if let Some(script) = previous_locale.script()
        && has_token(script.as_str())
    {
        score += 1.0;
    }
    if let Some(region) = previous_locale.region()
        && has_token(region.as_str())
    {
        score += 1.0;
    }
    score
}

fn url_similarity_score(previous_url: &str, new_url: &str) -> f64 {
    let previous_url = previous_url.to_ascii_lowercase();
    let new_url = new_url.to_ascii_lowercase();

    strsim::jaro_winkler(&previous_url, &new_url) * 3.0
}

fn duplicate_elevation_scope(installer: &Installer, installers: &[Installer]) -> Option<Scope> {
    let mut matching_installers = installers.iter().filter(|candidate| {
        candidate.url == installer.url && candidate.architecture == installer.architecture
    });
    let first_installer = matching_installers.next()?;
    let second_installer = matching_installers.next()?;

    if matching_installers.next().is_some()
        || first_installer.scope.is_some()
        || second_installer.scope.is_some()
    {
        return None;
    }

    let elevation_requirements = [
        first_installer.elevation_requirement,
        second_installer.elevation_requirement,
    ];

    if !elevation_requirements.contains(&None)
        || !elevation_requirements.contains(&Some(ElevationRequirement::ElevationRequired))
    {
        return None;
    }

    match installer.elevation_requirement {
        None => Some(Scope::User),
        Some(ElevationRequirement::ElevationRequired) => Some(Scope::Machine),
        _ => None,
    }
}

pub fn match_installers(
    previous_installers: &[Installer],
    new_installers: &[InstallerUpdate],
) -> HashMap<Installer, InstallerUpdate> {
    // A URL can be supplied more than once with different explicit values.
    // Only use filename hints for fields the caller left to detection.
    let candidates = new_installers
        .iter()
        .map(|update| {
            let url = update.installer.url.as_str();
            let architecture = if update.overrides.contains("Architecture") {
                None
            } else {
                Architecture::from_url(url)
            };
            let scope = if update.overrides.contains("Scope") {
                None
            } else {
                Scope::find_in(url)
            };
            (update, architecture, scope)
        })
        .collect::<Vec<_>>();
    let any_architecture = candidates.iter().any(|(_, arch, _)| arch.is_some());
    let any_scope = candidates.iter().any(|(_, _, scope)| scope.is_some());

    previous_installers
        .iter()
        .cloned()
        .filter_map(|mut previous_installer| {
            if previous_installer.scope.is_none() {
                previous_installer.scope =
                    duplicate_elevation_scope(&previous_installer, previous_installers);
            }

            // Nested installer metadata can change when an archive moves between one and multiple
            // executable candidates, so prefer an architecture match with the same file extension.
            // Do not apply this to regular installers: universal executables are often repeated
            // under several manifest architectures, while their PE architecture can differ by
            // installer type (for example, an x86 NSIS stub and an x64 portable executable).
            let previous_extension = FileExtension::from_url(&previous_installer.url);
            let has_matching_nested_architecture =
                previous_installer.nested_installer_type.is_some()
                    && new_installers.iter().any(|update| {
                        let new_installer = &update.installer;
                        new_installer.architecture == previous_installer.architecture
                            && FileExtension::from_url(&new_installer.url) == previous_extension
                    });
            let mut max_score = 0.0;
            let mut best_identity_match = (false, false);
            let mut best_match = None;

            for &(update, url_architecture, url_scope) in &candidates {
                let new_installer = &update.installer;
                let installer_url = &new_installer.url;
                // A different format or an explicitly different URL variant cannot
                // replace this entry. Unknown variants remain eligible for shared
                // installers whose stub architecture or default scope may differ.
                if FileExtension::from_url(installer_url) != previous_extension
                    || url_architecture.is_some_and(|architecture| {
                        architecture != Architecture::Neutral
                            && previous_installer.architecture != Architecture::Neutral
                            && architecture != previous_installer.architecture
                    })
                    || url_scope.is_some_and(|scope| {
                        previous_installer
                            .scope
                            .is_some_and(|previous| previous != scope)
                    })
                {
                    continue;
                }
                if has_matching_nested_architecture
                    && new_installer.architecture != previous_installer.architecture
                {
                    continue;
                }

                let mut score = 0.0;
                if new_installer.architecture == previous_installer.architecture {
                    score += 1.0;
                }
                if url_architecture == Some(previous_installer.architecture) {
                    score += 1.0;
                }
                if new_installer.r#type == previous_installer.r#type {
                    score += 3.0;
                }
                if new_installer.nested_installer_type == previous_installer.nested_installer_type {
                    score += 3.0;
                }
                if update.scope.resolve(None) == previous_installer.scope {
                    score += 1.0;
                }
                score += locale_score(&previous_installer, new_installer);
                score += url_similarity_score(
                    previous_installer.url.as_str(),
                    new_installer.url.as_str(),
                );

                let is_new_architecture = any_architecture && url_architecture.is_none();
                let is_new_scope = any_scope && url_scope.is_none();

                // Release directories can change while artifact names stay stable. Preserve
                // that identity even when generic EXE analysis changes the detected type.
                let filename_match = FileExtension::filename_from_url(&previous_installer.url)
                    .is_some_and(|filename| {
                        Some(filename) == FileExtension::filename_from_url(installer_url)
                    });
                let nested_path_match =
                    previous_installer.nested_installer_files.iter().any(|old| {
                        let old = old.relative_file_path.normalize();
                        new_installer.nested_installer_files.iter().any(|new| {
                            old.as_str()
                                .eq_ignore_ascii_case(new.relative_file_path.normalize().as_str())
                        })
                    });
                let identity_match = (filename_match, nested_path_match);
                if best_match.is_none()
                    || identity_match > best_identity_match
                    || (identity_match == best_identity_match
                        && (score > max_score
                            || (score.total_cmp(&max_score).is_eq()
                                && (is_new_architecture || is_new_scope))))
                {
                    max_score = score;
                    best_identity_match = identity_match;
                    best_match = Some(update);
                }
            }

            best_match
                .cloned()
                .map(|installer| (previous_installer, installer))
        })
        .collect::<HashMap<_, _>>()
}

pub fn unmatched_installers(
    matched_installers: &HashMap<Installer, InstallerUpdate>,
    new_installers: &[InstallerUpdate],
) -> Vec<InstallerUpdate> {
    if new_installers.is_empty() {
        return Vec::new();
    }
    if matched_installers.is_empty() {
        return new_installers.to_vec();
    }

    let matched_installers = matched_installers
        .values()
        .cloned()
        .map(|mut update| {
            update.installer.nested_installer_files.clear();
            update
        })
        .collect::<HashSet<_>>();

    new_installers
        .iter()
        .filter(|update| {
            let mut update = InstallerUpdate::clone(update);
            update.installer.nested_installer_files.clear();
            !matched_installers.contains(&update)
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, slice::from_ref, str::FromStr};

    use rstest::rstest;
    use winget_types::{
        installer::{
            Architecture, ElevationRequirement, Installer, InstallerType, NestedInstallerType,
            Scope,
        },
        url::HttpUrl,
    };

    use crate::{
        analysis::InstallerUpdate,
        match_installers::{match_installers, unmatched_installers},
    };

    #[test]
    fn explicit_overrides_supersede_conflicting_filename_hints() {
        let previous = Installer {
            scope: Some(Scope::Machine),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };
        let url: crate::manifests::Url = "https://example.com/app-user-x86.exe|x64|Scope=machine"
            .parse()
            .unwrap();
        let mut update = InstallerUpdate::from(Installer::new(
            Architecture::X64,
            url.inner().clone(),
            [0xAB; 32].into(),
        ));
        update.apply_overrides(&url.overrides);
        assert_eq!(
            match_installers(from_ref(&previous), from_ref(&update)).get(&previous),
            Some(&update)
        );
    }

    #[rstest]
    #[case::wrapper_to_direct("app.exe/download", "app.exe")]
    #[case::direct_to_wrapper("app.exe", "app.exe/download")]
    #[case::wrapper_to_wrapper("app.exe/download", "app.exe/download")]
    fn matches_artifact_name_through_download_wrappers(
        #[case] previous_path: &str,
        #[case] new_path: &str,
        #[values(false, true)] reverse: bool,
    ) {
        let previous = Installer {
            r#type: Some(InstallerType::Exe),
            ..Installer::new(
                Architecture::X64,
                format!("https://example.com/v1/{previous_path}")
                    .parse()
                    .unwrap(),
                [0xAB; 32].into(),
            )
        };
        let expected = Installer {
            url: format!("https://example.com/v2/{new_path}")
                .parse()
                .unwrap(),
            ..previous.clone()
        };
        let portable = Installer {
            r#type: Some(InstallerType::Portable),
            ..Installer::new(
                Architecture::X86,
                "https://example.com/v2/app-portable.exe/download"
                    .parse()
                    .unwrap(),
                [0xAB; 32].into(),
            )
        };
        let mut candidates = vec![InstallerUpdate::from(expected.clone()), portable.into()];
        if reverse {
            candidates.reverse();
        }
        assert_eq!(
            match_installers(from_ref(&previous), &candidates),
            HashMap::from([(previous, expected.into())]),
        );
    }

    #[test]
    fn test_vscodium() {
        let installer_x86 = Installer::new(
            Architecture::X86,
            HttpUrl::from_str("https://www.example.com/file-x86.exe").unwrap(),
            [0xAB; 32].into(),
        );
        let installer_user_x86 = Installer {
            scope: Some(Scope::User),
            url: HttpUrl::from_str("https://www.example.com/fileUser-x86.exe").unwrap(),
            ..installer_x86.clone()
        };
        let installer_x64 = Installer::new(
            Architecture::X64,
            HttpUrl::from_str("https://www.example.com/file-x64.exe").unwrap(),
            [0xAB; 32].into(),
        );
        let installer_user_x64 = Installer {
            scope: Some(Scope::User),
            url: HttpUrl::from_str("https://www.example.com/fileUser-x64.exe").unwrap(),
            ..installer_x64.clone()
        };
        let previous_machine_x86 = Installer {
            scope: Some(Scope::Machine),
            ..installer_x86.clone()
        };
        let previous_machine_x64 = Installer {
            scope: Some(Scope::Machine),
            ..installer_x64.clone()
        };
        let previous_installers = vec![
            installer_user_x86.clone(),
            previous_machine_x86.clone(),
            installer_user_x64.clone(),
            previous_machine_x64.clone(),
        ];
        let new_installers = [
            installer_user_x86.clone(),
            installer_x86.clone(),
            installer_user_x64.clone(),
            installer_x64.clone(),
        ]
        .map(InstallerUpdate::from);
        let expected = HashMap::from([
            (installer_user_x86.clone(), installer_user_x86.into()),
            (previous_machine_x86, installer_x86.into()),
            (installer_user_x64.clone(), installer_user_x64.into()),
            (previous_machine_x64, installer_x64.into()),
        ]);
        assert_eq!(
            match_installers(&previous_installers, &new_installers),
            expected
        );
    }

    #[test]
    fn unmatched_scope_variant_is_removed_without_consuming_new_input() {
        let previous = Installer {
            scope: Some(Scope::Machine),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/v1/app-machine-x64.exe"
                    .parse()
                    .unwrap(),
                [0xAB; 32].into(),
            )
        };
        let new = Installer {
            scope: Some(Scope::User),
            ..Installer::new(
                Architecture::X64,
                "https://example.com/v2/app-user-x64.exe".parse().unwrap(),
                [0xAB; 32].into(),
            )
        };

        let new = InstallerUpdate::from(new);
        let matched = match_installers(from_ref(&previous), from_ref(&new));

        assert!(matched.is_empty());
        assert_eq!(unmatched_installers(&matched, from_ref(&new)), vec![new]);
    }

    #[test]
    fn identifies_new_installers_without_a_previous_match() {
        let previous_x64 = Installer::new(
            Architecture::X64,
            HttpUrl::from_str("https://example.com/app-1.0-x64.exe").unwrap(),
            [0xAB; 32].into(),
        );
        let new_x64 = Installer::new(
            Architecture::X64,
            HttpUrl::from_str("https://example.com/app-2.0-x64.exe").unwrap(),
            [0xAB; 32].into(),
        );
        let new_arm64 = Installer::new(
            Architecture::Arm64,
            HttpUrl::from_str("https://example.com/app-2.0-arm64.exe").unwrap(),
            [0xAB; 32].into(),
        );
        let new_x64 = InstallerUpdate::from(new_x64);
        let new_arm64 = InstallerUpdate::from(new_arm64);
        let new_installers = vec![new_x64.clone(), new_arm64.clone()];

        let matched_installers = match_installers(from_ref(&previous_x64), &new_installers);

        assert_eq!(
            matched_installers.values().collect::<Vec<_>>(),
            vec![&new_x64]
        );
        assert_eq!(
            unmatched_installers(&matched_installers, &new_installers),
            vec![new_arm64]
        );
    }

    #[test]
    fn nested_files_do_not_create_an_unmatched_installer() {
        use winget_types::installer::{NestedInstallerFiles, NestedInstallerType};

        let nested_file = |path: &str| NestedInstallerFiles {
            relative_file_path: path.parse().unwrap(),
            portable_command_alias: None,
        };
        let regular = Installer {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Font),
            nested_installer_files: winget_types::BoundedSet::from([nested_file("regular.ttf")]),
            ..Installer::new(
                Architecture::Neutral,
                HttpUrl::from_str("https://example.com/fonts.zip").unwrap(),
                [0xAB; 32].into(),
            )
        };
        let bold = Installer {
            nested_installer_files: winget_types::BoundedSet::from([nested_file("bold.ttf")]),
            ..regular.clone()
        };
        let matched = HashMap::from([(
            Installer::new(
                Architecture::X64,
                "https://example.com/app.exe".parse().unwrap(),
                [0xAB; 32].into(),
            ),
            regular.into(),
        )]);

        assert!(unmatched_installers(&matched, &[bold.into()]).is_empty());
    }

    #[test]
    fn matches_shared_portable_zip_alongside_msixbundle() {
        let new_zip = Installer {
            r#type: Some(InstallerType::Zip),
            ..Installer::new(
                Architecture::Neutral,
                HttpUrl::from_str("https://example.com/NanaBox_2.0_Binaries.zip").unwrap(),
                [0xAB; 32].into(),
            )
        };
        let mut previous = Vec::new();
        let mut new = vec![InstallerUpdate::from(new_zip.clone())];
        let mut expected = HashMap::new();
        for architecture in [Architecture::X64, Architecture::Arm64] {
            let previous_zip = Installer {
                architecture,
                nested_installer_type: Some(NestedInstallerType::Portable),
                url: HttpUrl::from_str("https://example.com/NanaBox_1.0_Binaries.zip").unwrap(),
                ..new_zip.clone()
            };
            let previous_msix = Installer {
                r#type: Some(InstallerType::Msix),
                ..Installer::new(
                    architecture,
                    HttpUrl::from_str("https://example.com/NanaBox_1.0.msixbundle").unwrap(),
                    [0xAB; 32].into(),
                )
            };
            let new_msix = Installer {
                url: HttpUrl::from_str("https://example.com/NanaBox_2.0.msixbundle").unwrap(),
                ..previous_msix.clone()
            };
            previous.extend([previous_zip.clone(), previous_msix.clone()]);
            new.push(InstallerUpdate::from(new_msix.clone()));
            expected.extend([
                (previous_zip, new_zip.clone().into()),
                (previous_msix, new_msix.into()),
            ]);
        }

        let matched = match_installers(&previous, &new);
        assert_eq!(matched, expected);
        assert!(unmatched_installers(&matched, &new).is_empty());
    }

    #[test]
    fn prefers_matching_architecture_over_nested_installer_type() {
        let previous_x64 = Installer {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Portable),
            ..Installer::new(
                Architecture::X64,
                HttpUrl::from_str("https://example.com/coreutils-0.9.0-x86_64-pc-windows-msvc.zip")
                    .unwrap(),
                [0xAB; 32].into(),
            )
        };
        let new_x86 = Installer {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Portable),
            ..Installer::new(
                Architecture::X86,
                HttpUrl::from_str("https://example.com/coreutils-0.10.0-i686-pc-windows-msvc.zip")
                    .unwrap(),
                [0xAB; 32].into(),
            )
        };
        let new_x64 = Installer {
            r#type: Some(InstallerType::Zip),
            ..Installer::new(
                Architecture::X64,
                HttpUrl::from_str(
                    "https://example.com/coreutils-0.10.0-x86_64-pc-windows-msvc.zip",
                )
                .unwrap(),
                [0xAB; 32].into(),
            )
        };

        assert_eq!(
            match_installers(
                from_ref(&previous_x64),
                &[new_x86.into(), new_x64.clone().into()],
            ),
            HashMap::from([(previous_x64, new_x64.into())])
        );
    }

    #[test]
    fn matches_non_nested_installers_by_type_before_detected_architecture() {
        let previous_portable_x86 = Installer {
            r#type: Some(InstallerType::Portable),
            ..Installer::new(
                Architecture::X86,
                HttpUrl::from_str("https://example.com/App-Portable-1.0.exe").unwrap(),
                [0xAB; 32].into(),
            )
        };
        let previous_nsis_x64 = Installer {
            r#type: Some(InstallerType::Nullsoft),
            scope: Some(Scope::User),
            ..Installer::new(
                Architecture::X64,
                HttpUrl::from_str("https://example.com/App-Installer-1.0.exe").unwrap(),
                [0xAB; 32].into(),
            )
        };
        let new_nsis_x86 = Installer {
            r#type: Some(InstallerType::Nullsoft),
            scope: Some(Scope::User),
            ..Installer::new(
                Architecture::X86,
                HttpUrl::from_str("https://example.com/App-Installer-2.0.exe").unwrap(),
                [0xAB; 32].into(),
            )
        };
        let new_portable_x64 = Installer {
            r#type: Some(InstallerType::Portable),
            ..Installer::new(
                Architecture::X64,
                HttpUrl::from_str("https://example.com/App-Portable-2.0.exe").unwrap(),
                [0xAB; 32].into(),
            )
        };

        assert_eq!(
            match_installers(
                &[previous_portable_x86.clone(), previous_nsis_x64.clone()],
                &[new_nsis_x86.clone().into(), new_portable_x64.clone().into()],
            ),
            HashMap::from([
                (previous_portable_x86, new_portable_x64.into()),
                (previous_nsis_x64, new_nsis_x86.into()),
            ])
        );
    }

    #[rstest]
    #[case::x64(
        Architecture::X64,
        "https://example.com/installer-1.0.exe",
        "https://example.com/installer-2.0.exe"
    )]
    #[case::arm64(
        Architecture::Arm64,
        "https://example.com/installer-1.0-arm64.exe",
        "https://example.com/installer-2.0-arm64.exe"
    )]
    fn old_scope_regression_shape_generates_scope_values_after_matching(
        #[case] architecture: Architecture,
        #[case] previous_url: &str,
        #[case] new_url: &str,
    ) {
        let previous_url = HttpUrl::from_str(previous_url).unwrap();
        let previous_installers = vec![
            Installer::new(architecture, previous_url.clone(), [0xAB; 32].into()),
            Installer {
                elevation_requirement: Some(ElevationRequirement::ElevationRequired),
                ..Installer::new(architecture, previous_url, [0xAB; 32].into())
            },
        ];
        let new_installers = vec![InstallerUpdate::from(Installer::new(
            architecture,
            HttpUrl::from_str(new_url).unwrap(),
            [0xAB; 32].into(),
        ))];

        let mut installers = match_installers(&previous_installers, &new_installers)
            .into_iter()
            .map(|(previous_installer, new_installer)| {
                new_installer
                    .into_installer()
                    .merge_with(previous_installer)
            })
            .collect::<Vec<_>>();
        installers.sort_unstable();

        assert_eq!(
            installers
                .iter()
                .map(|installer| installer.scope)
                .collect::<Vec<_>>(),
            vec![Some(Scope::User), Some(Scope::Machine)]
        );
    }

    #[rstest]
    #[case::exact_english(
        "en-US",
        "https://www.example.com/downloads/installer_2eae0ed.exe",
        "en-US",
        "https://www.example.com/downloads/installer_419b1e8.exe",
        "fr-FR",
        "https://www.example.com/downloads/installer_aba97fd.exe"
    )]
    #[case::exact_french(
        "fr-FR",
        "https://www.example.com/downloads/installer_8a4a542.exe",
        "fr-FR",
        "https://www.example.com/downloads/installer_aba97fd.exe",
        "en-US",
        "https://www.example.com/downloads/installer_419b1e8.exe"
    )]
    #[case::language_only_english(
        "en-US",
        "https://www.example.com/downloads/installer_2eae0ed.exe",
        "en-GB",
        "https://www.example.com/downloads/installer_419b1e8.exe",
        "fr-CA",
        "https://www.example.com/downloads/installer_aba97fd.exe"
    )]
    #[case::language_only_french(
        "fr-FR",
        "https://www.example.com/downloads/installer_8a4a542.exe",
        "fr-CA",
        "https://www.example.com/downloads/installer_aba97fd.exe",
        "en-GB",
        "https://www.example.com/downloads/installer_419b1e8.exe"
    )]
    fn matches_locales_by_direct_analysis(
        #[case] previous_locale: &str,
        #[case] previous_url: &str,
        #[case] expected_locale: &str,
        #[case] expected_url: &str,
        #[case] competing_locale: &str,
        #[case] competing_url: &str,
    ) {
        let previous_installer = Installer {
            locale: Some(previous_locale.parse().unwrap()),
            ..Installer::new(
                Architecture::X64,
                HttpUrl::from_str(previous_url).unwrap(),
                [0xAB; 32].into(),
            )
        };
        let expected_installer = Installer {
            locale: Some(expected_locale.parse().unwrap()),
            ..Installer::new(
                Architecture::X64,
                HttpUrl::from_str(expected_url).unwrap(),
                [0xAB; 32].into(),
            )
        };
        let competing_installer = Installer {
            locale: Some(competing_locale.parse().unwrap()),
            ..Installer::new(
                Architecture::X64,
                HttpUrl::from_str(competing_url).unwrap(),
                [0xAB; 32].into(),
            )
        };

        assert_eq!(
            match_installers(
                from_ref(&previous_installer),
                &[
                    competing_installer.into(),
                    expected_installer.clone().into()
                ],
            ),
            HashMap::from([(previous_installer, expected_installer.into())])
        );
    }

    #[rstest]
    #[case::icu_english(
        "en-US",
        "https://www.example.com/app-1.0.en-US.exe",
        "https://www.example.com/app-2.0.en-US.exe"
    )]
    #[case::icu_french(
        "fr-FR",
        "https://www.example.com/app-1.0.fr-FR.exe",
        "https://www.example.com/app-2.0.fr-FR.exe"
    )]
    #[case::icu_german(
        "de-DE",
        "https://www.example.com/app-1.0.de-DE.exe",
        "https://www.example.com/app-2.0.de.exe"
    )]
    #[case::icu_portuguese(
        "pt-BR",
        "https://www.example.com/app-1.0.pt-BR.exe",
        "https://www.example.com/app-2.0.pt-BR.exe"
    )]
    #[case::icu_simplified_chinese(
        "zh-CN",
        "https://www.example.com/app-1.0.zh.exe",
        "https://www.example.com/app-2.0.zh.exe"
    )]
    #[case::icu_traditional_chinese(
        "zh-TW",
        "https://www.example.com/app-1.0.zh-TW.exe",
        "https://www.example.com/app-2.0.zh-TW.exe"
    )]
    #[case::similarity_english(
        "en-GB",
        "https://www.example.com/downloads/app_2_8_English.exe",
        "https://www.example.com/downloads/app_2_9_English.exe"
    )]
    #[case::similarity_french(
        "fr-FR",
        "https://www.example.com/downloads/app_2_8_French.exe",
        "https://www.example.com/downloads/app_2_9_French.exe"
    )]
    #[case::similarity_italian(
        "it-IT",
        "https://www.example.com/downloads/app_2_8_Italian.exe",
        "https://www.example.com/downloads/app_2_9_Italian.exe"
    )]
    #[case::similarity_portuguese(
        "pt-PT",
        "https://www.example.com/downloads/app_2_8_Portuguese.exe",
        "https://www.example.com/downloads/app_2_9_Portuguese.exe"
    )]
    #[case::similarity_russian(
        "ru-RU",
        "https://www.example.com/downloads/app_2_8_Russian.exe",
        "https://www.example.com/downloads/app_2_9_Russian.exe"
    )]
    #[case::similarity_spanish(
        "es-AR",
        "https://www.example.com/downloads/app_2_8_Espanol.exe",
        "https://www.example.com/downloads/app_2_9_Espanol.exe"
    )]
    #[case::similarity_turkish(
        "tr-TR",
        "https://www.example.com/downloads/app_2_8_Turkish.exe",
        "https://www.example.com/downloads/app_2_9_Turkish.exe"
    )]
    #[case::similarity_german(
        "de-DE",
        "https://www.example.com/downloads/app_2_8_Deutsch.exe",
        "https://www.example.com/downloads/app_2_9_Deutsch.exe"
    )]
    #[case::similarity_simplified_chinese(
        "zh-CN",
        "https://www.example.com/downloads/app_2_8_SCN.exe",
        "https://www.example.com/downloads/app_2_9_SCN.exe"
    )]
    fn matches_locale_by_url(
        #[case] locale: &str,
        #[case] previous_url: &str,
        #[case] expected_url: &str,
    ) {
        let previous_installer = Installer {
            locale: Some(locale.parse().unwrap()),
            ..Installer::new(
                Architecture::X64,
                HttpUrl::from_str(previous_url).unwrap(),
                [0xAB; 32].into(),
            )
        };
        let expected_installer = Installer::new(
            Architecture::X64,
            HttpUrl::from_str(expected_url).unwrap(),
            [0xAB; 32].into(),
        );
        let competing_installer = Installer::new(
            Architecture::X64,
            HttpUrl::from_str("https://www.example.com/downloads/installer_419b1e8.exe").unwrap(),
            [0xAB; 32].into(),
        );
        assert_eq!(
            match_installers(
                from_ref(&previous_installer),
                &[
                    competing_installer.into(),
                    expected_installer.clone().into()
                ],
            ),
            HashMap::from([(previous_installer, expected_installer.into())])
        );
    }
}
