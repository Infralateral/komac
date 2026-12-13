//! Rust wire types for the generated installer override declarations.
//! The runtime accepts the original map so the core parser can validate unknown
//! keys and distinguish omitted fields from explicit nulls.

use napi::{Either, bindgen_prelude::Null};
use napi_derive::napi;

macro_rules! object {
    ($(#[$meta:meta])* $name:ident { $($key:literal => $field:ident: $ty:ty,)* }) => {
        $(#[$meta])*
        #[napi(object, object_from_js = false, object_to_js = false)]
        pub struct $name {
            $(
                #[napi(js_name = $key)]
                pub $field: $ty,
            )*
        }
    };
}

macro_rules! declare_overrides {
    (
        $($name:literal => $field:ident: $ty:ty,)*
        nullable { $($nullable:literal => $optional:ident: $optional_ty:ty,)* }
        special { $($special:literal => $extra:ident: $extra_ty:ty,)* }
        entries { $($key:literal => $entry:ident: $native:ty => $wire:ty,)* }
    ) => {
        object! {
            /// `WinGet` installer fields. Komac computes `InstallerSha256` from the download.
            InstallerOverrides {
                $($name => $field: Option<$ty>,)*
                $($nullable => $optional: Option<Either<$optional_ty, Null>>,)*
                $($special => $extra: Option<$extra_ty>,)*
            }
        }
        object! {
            /// Entries are patched by index. Omit a field to keep it or pass null to remove it.
            /// An empty array clears the entire list.
            AppsAndFeaturesEntryOverride {
                $($key => $entry: Option<Either<$wire, Null>>,)*
            }
        }
    };
}

komac_core::installer_override_fields!(declare_overrides);

object! {
    NestedInstallerFile {
        "RelativeFilePath" => relative_file_path: String,
        "PortableCommandAlias" => portable_command_alias: Option<Either<String, Null>>,
    }
}

object! {
    InstallerSwitches {
        "Silent" => silent: Option<Either<String, Null>>,
        "SilentWithProgress" => silent_with_progress: Option<Either<String, Null>>,
        "Interactive" => interactive: Option<Either<String, Null>>,
        "InstallLocation" => install_location: Option<Either<String, Null>>,
        "Log" => log: Option<Either<String, Null>>,
        "Upgrade" => upgrade: Option<Either<String, Null>>,
        "Custom" => custom: Option<Either<String, Null>>,
        "Repair" => repair: Option<Either<String, Null>>,
    }
}

object! {
    ExpectedReturnCode {
        "InstallerReturnCode" => installer_return_code: i64,
        "ReturnResponse" => return_response: ReturnResponse,
        "ReturnResponseUrl" => return_response_url: Option<Either<String, Null>>,
    }
}

object! {
    Dependencies {
        "WindowsFeatures" => windows_features: Option<Vec<String>>,
        "WindowsLibraries" => windows_libraries: Option<Vec<String>>,
        "PackageDependencies" => package_dependencies: Option<Vec<PackageDependency>>,
        "ExternalDependencies" => external_dependencies: Option<Vec<String>>,
    }
}

object! {
    PackageDependency {
        "PackageIdentifier" => package_identifier: String,
        "MinimumVersion" => minimum_version: Option<Either<String, Null>>,
    }
}

#[napi]
pub type Markets = Either<AllowedMarkets, ExcludedMarkets>;

#[napi(object, object_from_js = false, object_to_js = false)]
pub struct AllowedMarkets {
    #[napi(js_name = "AllowedMarkets")]
    pub allowed_markets: Vec<String>,
    #[napi(js_name = "ExcludedMarkets", ts_type = "never")]
    pub excluded_markets: Option<()>,
}

#[napi(object, object_from_js = false, object_to_js = false)]
pub struct ExcludedMarkets {
    #[napi(js_name = "ExcludedMarkets")]
    pub excluded_markets: Vec<String>,
    #[napi(js_name = "AllowedMarkets", ts_type = "never")]
    pub allowed_markets: Option<()>,
}

object! {
    InstallationMetadata {
        "DefaultInstallLocation" => default_install_location: Option<Either<String, Null>>,
        "Files" => files: Option<Vec<InstalledFile>>,
    }
}

object! {
    InstalledFile {
        "RelativeFilePath" => relative_file_path: String,
        "FileSha256" => file_sha_256: Option<Either<String, Null>>,
        "FileType" => file_type: Option<Either<InstalledFileType, Null>>,
        "InvocationParameter" => invocation_parameter: Option<Either<String, Null>>,
        "DisplayName" => display_name: Option<Either<String, Null>>,
    }
}

object! {
    Authentication {
        "AuthenticationType" => authentication_type: AuthenticationType,
        "MicrosoftEntraIdAuthenticationInfo" => info: Option<MicrosoftEntraIdAuthenticationInfo>,
    }
}

object! {
    MicrosoftEntraIdAuthenticationInfo {
        "Resource" => resource: Option<Either<String, Null>>,
        "Scope" => scope: Option<Either<String, Null>>,
    }
}

object! {
    DesiredStateConfiguration {
        "PowerShell" => power_shell: Option<Vec<PowerShellModule>>,
        "DSCv3" => dsc_v3: Option<DscV3>,
    }
}

object! {
    PowerShellModule {
        "RepositoryUrl" => repository_url: String,
        "ModuleName" => module_name: String,
        "Resources" => resources: Vec<PowerShellResource>,
    }
}

object! { PowerShellResource { "Name" => name: String, } }
object! { DscV3 { "Resources" => resources: Option<Vec<DscV3Resource>>, } }
object! { DscV3Resource { "Type" => r#type: String, } }

#[napi(string_enum)]
pub enum Platform {
    #[napi(value = "Windows.Desktop")]
    Desktop,
    #[napi(value = "Windows.Universal")]
    Universal,
}

macro_rules! string_enum {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[napi(string_enum = "camelCase")]
        pub enum $name { $($variant),+ }
    };
}

string_enum!(Architecture {
    X86,
    X64,
    Arm,
    Arm64,
    Neutral
});
string_enum!(OSArchitecture {
    X86,
    X64,
    Arm,
    Arm64
});
string_enum!(Scope { User, Machine });
string_enum!(InstallMode {
    Interactive,
    Silent,
    SilentWithProgress
});
string_enum!(UpgradeBehavior {
    Install,
    UninstallPrevious,
    Deny
});
string_enum!(UnsupportedArgument { Log, Location });
string_enum!(ElevationRequirement {
    ElevationRequired,
    ElevationProhibited,
    ElevatesSelf
});
string_enum!(RepairBehavior {
    Modify,
    Uninstaller,
    Installer
});
string_enum!(InstalledFileType {
    Launch,
    Uninstall,
    Other
});
string_enum!(AuthenticationType {
    None,
    MicrosoftEntraId,
    MicrosoftEntraIdForAzureBlobStorage
});
string_enum!(ReturnResponse {
    PackageInUse,
    PackageInUseByApplication,
    InstallInProgress,
    FileInUse,
    MissingDependency,
    DiskFull,
    InsufficientMemory,
    InvalidParameter,
    NoNetwork,
    ContactSupport,
    RebootRequiredToFinish,
    RebootRequiredForInstall,
    RebootInitiated,
    CancelledByUser,
    AlreadyInstalled,
    Downgrade,
    BlockedByPolicy,
    SystemNotSupported,
    Custom,
});

macro_rules! installer_types {
    ($($variant:ident),+) => {
        #[napi(string_enum = "lowercase")]
        pub enum InstallerType { $($variant,)+ Pwa, Zip }

        #[napi(string_enum = "lowercase")]
        pub enum NestedInstallerType { $($variant),+ }
    };
}

installer_types!(
    Msix,
    Msi,
    Appx,
    Exe,
    Inno,
    Nullsoft,
    Wix,
    Burn,
    AdvancedInstaller,
    Squirrel,
    Velopack,
    Portable,
    Font
);
