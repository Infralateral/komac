use std::{
    fmt,
    ops::{Deref, DerefMut},
    str::FromStr,
};

use serde::{Deserialize, Deserializer, de};
use serde_json::Value;
use winget_types::{installer::Architecture, url::DecodedUrl};

use super::InstallerOverrides;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error(transparent)]
    Url(#[from] url::ParseError),
    #[error("{0}")]
    Overrides(String),
}

#[derive(Clone, Debug, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Url {
    inner: DecodedUrl,
    original: url::Url,
    pub overrides: InstallerOverrides,
}

impl Url {
    #[inline]
    #[must_use]
    pub fn override_architecture(&self) -> Option<Architecture> {
        self.overrides.architecture()
    }

    #[inline]
    #[must_use]
    pub const fn inner(&self) -> &DecodedUrl {
        &self.inner
    }

    #[inline]
    pub const fn inner_mut(&mut self) -> &mut DecodedUrl {
        &mut self.inner
    }

    #[inline]
    #[must_use]
    pub fn into_inner(self) -> DecodedUrl {
        self.inner
    }

    #[inline]
    #[must_use]
    pub const fn original_url(&self) -> &url::Url {
        &self.original
    }

    #[inline]
    pub const fn original_url_mut(&mut self) -> &mut url::Url {
        &mut self.original
    }

    pub fn use_original_url(&mut self) {
        *self.inner = self.original.clone();
    }
}

impl Deref for Url {
    type Target = DecodedUrl;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for Url {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl fmt::Display for Url {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner().fmt(f)
    }
}

impl FromStr for Url {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::with_overrides(s, [])
    }
}

impl Url {
    pub fn with_overrides(
        s: &str,
        extra: impl IntoIterator<Item = (String, Value)>,
    ) -> Result<Self, ParseError> {
        let mut parts = s.split('|');
        let url = parts.next().unwrap_or_default();
        let mut entries = Vec::new();
        for part in parts {
            let (key, raw) = part.split_once('=').unwrap_or(("Architecture", part));
            let value = if key.eq_ignore_ascii_case("Architecture") {
                let arch = raw.parse::<Architecture>().map_err(|_| {
                    ParseError::Overrides(format!("Invalid installer architecture {raw:?}"))
                })?;
                Value::String(arch.to_string())
            } else if raw.is_empty() {
                return Err(ParseError::Overrides(format!("Missing value for {key}")));
            } else if key.eq_ignore_ascii_case("ProductCode") && raw.starts_with('{') {
                Value::String(raw.to_owned())
            } else if raw.starts_with(['[', '{', '"']) || matches!(raw, "false" | "true" | "null") {
                serde_json::from_str(raw)
                    .map_err(|e| ParseError::Overrides(format!("Invalid {key}: {e}")))?
            } else {
                Value::String(raw.to_owned())
            };
            entries.push((key.to_owned(), value));
        }
        // Structured Node inputs take precedence over URL suffixes.
        for (key, value) in extra {
            entries.retain(|(name, _)| !name.eq_ignore_ascii_case(&key));
            entries.push((key, value));
        }
        Ok(Self {
            inner: url.parse()?,
            original: url.parse()?,
            overrides: InstallerOverrides::parse(entries).map_err(ParseError::Overrides)?,
        })
    }
}

impl<'de> Deserialize<'de> for Url {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

impl From<DecodedUrl> for Url {
    fn from(url: DecodedUrl) -> Self {
        let original = (*url).clone();
        Self {
            inner: url,
            original,
            overrides: InstallerOverrides::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_original_url_as_fallback() {
        const ENCODED: &str = "https://example.com/OpenSans%5Bwdth%2Cwght%5D.ttf";
        const DECODED: &str = "https://example.com/OpenSans%5Bwdth,wght%5D.ttf";

        let mut url = ENCODED.parse::<Url>().unwrap();

        assert_eq!(url.original_url().as_str(), ENCODED);
        assert_eq!(url.inner().as_str(), DECODED);

        url.use_original_url();

        assert_eq!(url.inner().as_str(), ENCODED);
    }

    #[test]
    fn deserializes_from_string() {
        const URL: &str = "https://example.com/installer.exe|x64";

        let url = serde_json::from_str::<Url>(&format!("\"{URL}\"")).unwrap();

        assert_eq!(
            url.original_url().as_str(),
            "https://example.com/installer.exe"
        );
        assert_eq!(url.override_architecture(), Some(Architecture::X64));
    }
}
