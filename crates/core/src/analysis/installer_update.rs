use winget_types::{
    Sha256String,
    installer::{
        Architecture, ElevationRequirement, Installer, PartialInstaller, ReleaseDate, Scope,
    },
    url::HttpUrl,
};

use crate::manifests::InstallerOverrides;

/// An unknown value can inherit a manifest default. An explicit removal cannot.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Optional<T> {
    #[default]
    None,
    Some(T),
    Unset,
}

impl<T> From<T> for Optional<T> {
    fn from(value: T) -> Self {
        Self::Some(value)
    }
}

impl<T> From<Option<T>> for Optional<T> {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::None, Self::Some)
    }
}

impl<T> Optional<T> {
    #[must_use]
    pub fn resolve(self, previous: Option<T>) -> Option<T> {
        match self {
            Self::None => previous,
            Self::Some(value) => Some(value),
            Self::Unset => None,
        }
    }
}

/// Analysis keeps explicit removals until the previous manifest values are known.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct InstallerUpdate {
    pub installer: Installer,
    pub overrides: InstallerOverrides,
    pub scope: Optional<Scope>,
    pub elevation_requirement: Optional<ElevationRequirement>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallerAnalysis {
    pub installer: PartialInstaller,
    pub scope: Optional<Scope>,
    pub elevation_requirement: Optional<ElevationRequirement>,
}

impl From<PartialInstaller> for InstallerAnalysis {
    fn from(installer: PartialInstaller) -> Self {
        let scope = installer.scope;
        let elevation = installer.elevation_requirement;
        Self::new(installer, scope, elevation)
    }
}

impl InstallerAnalysis {
    pub(crate) fn new(
        mut installer: PartialInstaller,
        scope: impl Into<Optional<Scope>>,
        elevation_requirement: impl Into<Optional<ElevationRequirement>>,
    ) -> Self {
        installer.scope = None;
        installer.elevation_requirement = None;
        Self {
            installer,
            scope: scope.into(),
            elevation_requirement: elevation_requirement.into(),
        }
    }

    #[must_use]
    pub fn into_installer(mut self) -> PartialInstaller {
        if self.installer.architecture == Some(Architecture::Neutral) {
            self.installer.architecture = None;
        }
        self.installer.scope = self.scope.resolve(None);
        self.installer.elevation_requirement = self.elevation_requirement.resolve(None);
        self.installer
    }

    pub fn with_download(
        self,
        url: HttpUrl,
        sha256: Sha256String,
        release_date: Option<ReleaseDate>,
        architecture: Option<Architecture>,
    ) -> color_eyre::Result<InstallerUpdate> {
        let architecture = architecture.or(self.installer.architecture).ok_or_else(|| {
            color_eyre::eyre::eyre!(
                "Could not determine the architecture for {url}. Specify an Architecture override."
            )
        })?;
        let mut installer = self.installer.complete(architecture, url, sha256);
        installer.release_date = release_date;
        Ok(InstallerUpdate {
            installer,
            scope: self.scope,
            elevation_requirement: self.elevation_requirement,
            overrides: InstallerOverrides::default(),
        })
    }
}

impl From<Installer> for InstallerUpdate {
    fn from(mut installer: Installer) -> Self {
        Self {
            scope: installer.scope.take().into(),
            elevation_requirement: installer.elevation_requirement.take().into(),
            installer,
            overrides: InstallerOverrides::default(),
        }
    }
}

impl InstallerUpdate {
    pub fn apply_overrides(&mut self, overrides: &InstallerOverrides) {
        self.overrides = overrides.clone();
        overrides.apply_before_inheritance(&mut self.installer);
        if overrides.contains("Scope") {
            self.scope = self
                .installer
                .scope
                .take()
                .map_or(Optional::Unset, Optional::Some);
        }
        if overrides.contains("ElevationRequirement") {
            self.elevation_requirement = self
                .installer
                .elevation_requirement
                .take()
                .map_or(Optional::Unset, Optional::Some);
        }
    }

    #[must_use]
    pub fn into_installer(self) -> Installer {
        let overrides = self.overrides.clone();
        let mut installer = self.resolve(None, None);
        overrides.apply_objects(&mut installer);
        installer
    }

    pub(crate) fn resolve(
        mut self,
        scope: Option<Scope>,
        elevation: Option<ElevationRequirement>,
    ) -> Installer {
        self.installer.scope = self.scope.resolve(scope);
        self.installer.elevation_requirement = self.elevation_requirement.resolve(elevation);
        self.overrides.apply_before_inheritance(&mut self.installer);
        self.installer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_none_inherits_a_previous_value() {
        let previous = Some(Scope::User);
        assert_eq!(Optional::from(None::<Scope>).resolve(previous), previous);
        assert_eq!(
            Optional::from(Some(Scope::Machine)).resolve(previous),
            Some(Scope::Machine)
        );
        assert_eq!(Optional::Unset.resolve(previous), None);
    }

    #[test]
    fn explicit_updates_replace_existing_fields_for_both_scopes() {
        let installer = PartialInstaller {
            scope: Some(Scope::Machine),
            elevation_requirement: Some(ElevationRequirement::ElevationRequired),
            ..Default::default()
        };
        for scope in [Scope::Machine, Scope::User] {
            let update = InstallerAnalysis::new(
                installer.clone(),
                scope,
                ElevationRequirement::ElevatesSelf,
            );
            assert_eq!(update.installer.scope, None);
            assert_eq!(update.installer.elevation_requirement, None);
            let resolved = update.into_installer();
            assert_eq!(resolved.scope, Some(scope));
            assert_eq!(
                resolved.elevation_requirement,
                Some(ElevationRequirement::ElevatesSelf)
            );
        }
    }
}
