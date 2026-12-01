//! Application configuration loading and precedence handling.
//! Resolves vault paths, clipboard/backups/generator defaults from CLI/env/config/defaults.

use crate::domain::{ProfileName, VaultPath};
use crate::vault::backup_count;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use thiserror::Error;

pub struct Defaults;

impl Defaults {
    pub const CLIPBOARD_TTL: Option<u64> = None;
    pub const BACKUPS: usize = backup_count::DEFAULT;
    pub const GENERATOR_LENGTH: Option<u16> = None;
    pub const GENERATOR_WORDS: Option<u16> = None;
    pub const GENERATOR_SEP: Option<&'static str> = None;
    pub const AVOID_AMBIGUOUS: Option<bool> = Some(false);
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("profile \"{0}\" is not defined in config.toml")]
    UnknownProfile(String),
    #[error("profile \"{0}\" is missing a vault_path")]
    InvalidProfile(String),
}

/// A failure to resolve configuration with [`Config::try_create`].
///
/// Storage and parse failures do not expose configuration paths or contents.
#[derive(Debug, Error)]
pub enum ConfigLoadError {
    #[error(transparent)]
    Profile(#[from] ConfigError),
    #[error("{}", super::persistence::MIGRATION)]
    UnsafeConfig,
    #[error("{}", super::persistence::MALFORMED)]
    MalformedConfig,
    #[error("Kevi config location is unavailable; set KEVI_CONFIG_DIR")]
    NoConfigDirectory,
    #[error("no default vault location is available; specify --path or set KEVI_VAULT_PATH")]
    NoVaultLocation,
    #[error("{0}")]
    InvalidBackups(&'static str),
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct FileConfig {
    pub vault_path: Option<String>,
    pub clipboard_ttl: Option<u64>,
    pub backups: Option<usize>,
    // Generator defaults (optional)
    pub generator_length: Option<u16>,
    pub generator_words: Option<u16>,
    pub generator_sep: Option<String>,
    pub avoid_ambiguous: Option<bool>,

    // Profile management
    pub default_profile: Option<String>,
    pub profiles: Option<HashMap<String, FileProfileConfig>>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FileProfileConfig {
    pub vault_path: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Config {
    pub vault_path: VaultPath,
    pub clipboard_ttl: Option<u64>,
    pub backups: Option<usize>,
    // Generator defaults (optional)
    pub generator_length: Option<u16>,
    pub generator_words: Option<u16>,
    pub generator_sep: Option<String>,
    pub avoid_ambiguous: Option<bool>,

    pub default_profile: Option<ProfileName>,
    pub profiles: HashMap<ProfileName, ProfileConfig>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ProfileConfig {
    pub vault_path: VaultPath,
}

impl Config {
    /// Resolves configuration using the legacy [`ConfigError`] type.
    ///
    /// Non-profile failures are returned as [`ConfigError::InvalidProfile`]
    /// for compatibility. Its historical `Display` describes a profile even
    /// for those failures. Use [`Self::try_create`] for accurate diagnostics
    /// and error categories.
    pub fn create(path: Option<PathBuf>, profile: Option<String>) -> Result<Self, ConfigError> {
        Self::try_create(path, profile).map_err(|error| match error {
            ConfigLoadError::Profile(error) => error,
            other => ConfigError::InvalidProfile(other.to_string()),
        })
    }

    /// Resolves configuration without writing it, reporting typed errors for
    /// unsafe or malformed storage, unavailable locations, invalid backup
    /// counts, and profile selection failures. A missing file may use defaults.
    pub fn try_create(
        path: Option<PathBuf>,
        profile: Option<String>,
    ) -> Result<Self, ConfigLoadError> {
        let env_backups = backup_count::from_env().map_err(ConfigLoadError::InvalidBackups)?;
        // 1) Load config file if present
        let file_cfg = match super::persistence::config_path()? {
            Some(config_path) => super::persistence::load(&config_path)?,
            None if path.is_none() && profile.is_some() => {
                return Err(ConfigLoadError::NoConfigDirectory)
            }
            None => FileConfig::default(),
        };

        // 2) Resolve vault path precedence
        let vault_path = resolve_vault_path(path, profile.as_deref(), &file_cfg)?;

        // 3) Resolve clipboard TTL precedence: env > config file > None (use command default)
        let clipboard_ttl = env::var("KEVI_CLIP_TTL")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .or(file_cfg.clipboard_ttl)
            .or(Defaults::CLIPBOARD_TTL);

        // 4) Resolve backups precedence: env > config file > library default
        let backups = env_backups
            .or(file_cfg.backups)
            .unwrap_or(Defaults::BACKUPS);
        let backups =
            Some(backup_count::validate(backups).map_err(ConfigLoadError::InvalidBackups)?);

        // 5) Generator defaults precedence: env > config file > None
        let gen_len = env::var("KEVI_GEN_LENGTH")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .or(file_cfg.generator_length)
            .or(Defaults::GENERATOR_LENGTH);
        let gen_words = env::var("KEVI_GEN_WORDS")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .or(file_cfg.generator_words)
            .or(Defaults::GENERATOR_WORDS);
        let gen_sep = env::var("KEVI_GEN_SEP")
            .ok()
            .or(file_cfg.generator_sep)
            .or_else(|| Defaults::GENERATOR_SEP.map(String::from));
        let avoid_amb = env::var("KEVI_AVOID_AMBIGUOUS")
            .ok()
            .and_then(|s| s.parse::<bool>().ok())
            .or(file_cfg.avoid_ambiguous)
            .or(Defaults::AVOID_AMBIGUOUS);

        let profiles = file_cfg
            .profiles
            .unwrap_or_default()
            .into_iter()
            .map(|(name, p)| {
                (
                    ProfileName::from(name),
                    ProfileConfig {
                        vault_path: VaultPath::from(PathBuf::from(p.vault_path)),
                    },
                )
            })
            .collect();

        Ok(Config {
            vault_path,
            clipboard_ttl,
            backups,
            generator_length: gen_len,
            generator_words: gen_words,
            generator_sep: gen_sep,
            avoid_ambiguous: avoid_amb,
            default_profile: file_cfg.default_profile.map(ProfileName::from),
            profiles,
        })
    }
}

fn resolve_vault_path(
    cli_path: Option<PathBuf>,
    cli_profile: Option<&str>,
    file_cfg: &FileConfig,
) -> Result<VaultPath, ConfigLoadError> {
    if let Some(p) = cli_path {
        return Ok(VaultPath::from(p));
    }

    if let Some(name) = cli_profile {
        if let Some(profiles) = file_cfg.profiles.as_ref() {
            if let Some(prof) = profiles.get(name) {
                return Ok(VaultPath::from(PathBuf::from(&prof.vault_path)));
            }
        }
        return Err(ConfigError::UnknownProfile(name.to_string()).into());
    }

    if let Ok(p) = env::var("KEVI_VAULT_PATH") {
        return Ok(VaultPath::from(PathBuf::from(p)));
    }

    if let Some(default_name) = file_cfg.default_profile.as_deref() {
        if let Some(profs) = file_cfg.profiles.as_ref() {
            if let Some(prof) = profs.get(default_name) {
                return Ok(VaultPath::from(PathBuf::from(&prof.vault_path)));
            }
        }
        // If default_profile points to a missing profile, ignore it and fall through
    }

    if let Some(p) = file_cfg.vault_path.as_ref() {
        return Ok(VaultPath::from(PathBuf::from(p)));
    }

    default_vault_path()
}

/// Legacy infallible loader. Defaults cannot distinguish a missing config from
/// an unsafe, unreadable, or malformed file; the path is not proof of validation.
/// It validates storage and parses the file but does not resolve or validate the
/// effective backup count, vault location, or profile selection.
/// An unavailable location returns an empty path, which cannot be saved.
/// Use [`Config::try_create`] for typed diagnostics; `save_file_config` checks
/// storage independently.
pub fn load_file_config_with_path() -> (PathBuf, FileConfig) {
    let Ok(Some(path)) = super::persistence::config_path() else {
        return (PathBuf::new(), FileConfig::default());
    };
    let cfg = super::persistence::load(&path).unwrap_or_default();
    (path, cfg)
}

#[allow(
    clippy::ptr_arg,
    reason = "preserve the exact public kevi::api signature"
)]
pub async fn save_file_config(path: &PathBuf, cfg: &FileConfig) -> std::io::Result<()> {
    super::persistence::save(path, cfg)
}

fn default_vault_path() -> Result<VaultPath, ConfigLoadError> {
    // Prefer platform data_dir, allow override via KEVI_DATA_DIR, fallback to ~/.kevi/vault.ron
    if let Some(base) = env::var_os("KEVI_DATA_DIR") {
        if base.is_empty() {
            return Err(ConfigLoadError::NoVaultLocation);
        }
        return Ok(VaultPath::from(
            PathBuf::from(base).join("kevi").join("vault.ron"),
        ));
    }
    if let Some(mut p) = dirs::data_dir().filter(|path| path.is_absolute()) {
        p.push("kevi");
        p.push("vault.ron");
        return Ok(VaultPath::from(p));
    }
    let home = dirs::home_dir()
        .filter(|path| path.is_absolute())
        .ok_or(ConfigLoadError::NoVaultLocation)?;
    Ok(VaultPath::from(home.join(".kevi").join("vault.ron")))
}
