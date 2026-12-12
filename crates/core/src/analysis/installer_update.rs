use winget_types::installer::{ElevationRequirement, Installer, Scope};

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
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct InstallerUpdate {
    pub installer: Installer,
    pub scope: Optional<Scope>,
    pub elevation_requirement: Optional<ElevationRequirement>,
}

pub(crate) trait InstallerExt {
    /// Replace the installer's scope and elevation with explicit analysis decisions.
    #[must_use]
    fn update(
        self,
        scope: impl Into<Optional<Scope>>,
        elevation_requirement: impl Into<Optional<ElevationRequirement>>,
    ) -> InstallerUpdate;
}

impl InstallerExt for Installer {
    fn update(
        mut self,
        scope: impl Into<Optional<Scope>>,
        elevation_requirement: impl Into<Optional<ElevationRequirement>>,
    ) -> InstallerUpdate {
        self.scope = None;
        self.elevation_requirement = None;
        InstallerUpdate {
            installer: self,
            scope: scope.into(),
            elevation_requirement: elevation_requirement.into(),
        }
    }
}

impl From<Installer> for InstallerUpdate {
    fn from(installer: Installer) -> Self {
        let scope = installer.scope;
        let elevation = installer.elevation_requirement;
        installer.update(scope, elevation)
    }
}

impl InstallerUpdate {
    #[must_use]
    pub fn into_installer(self) -> Installer {
        self.resolve(None, None)
    }

    pub(crate) fn resolve(
        mut self,
        scope: Option<Scope>,
        elevation: Option<ElevationRequirement>,
    ) -> Installer {
        self.installer.scope = self.scope.resolve(scope);
        self.installer.elevation_requirement = self.elevation_requirement.resolve(elevation);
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
        let installer = Installer {
            scope: Some(Scope::Machine),
            elevation_requirement: Some(ElevationRequirement::ElevationRequired),
            ..Installer::default()
        };
        for scope in [Scope::Machine, Scope::User] {
            let update = installer
                .clone()
                .update(scope, ElevationRequirement::ElevatesSelf);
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
