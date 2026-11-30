use super::app_config::{ConfigLoadError, FileConfig};
use crate::filesystem::replacement::{Destination, ParentPolicy};
use crate::vault::backup_count;
use std::env;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub(super) const MIGRATION: &str = "cannot safely access Kevi config; use a trusted owner-only directory (0700) and regular file (0600), or set KEVI_CONFIG_DIR to a trusted location";
const SYMLINK: &str = "config file must not be a symbolic link";
pub(super) const MALFORMED: &str = "Kevi config is not valid TOML for this application";

pub(crate) fn config_path() -> Result<Option<PathBuf>, ConfigLoadError> {
    let base = match env::var_os("KEVI_CONFIG_DIR") {
        Some(base) if base.is_empty() => return Err(ConfigLoadError::UnsafeConfig),
        Some(base) => Some(base.into()),
        None => dirs::config_dir().filter(|path| path.is_absolute()),
    };
    Ok(base.map(|base| base.join("kevi").join("config.toml")))
}

pub(crate) fn load(path: &Path) -> Result<FileConfig, ConfigLoadError> {
    let destination = Destination::open(path, false, ParentPolicy::Config)
        .map_err(|_| ConfigLoadError::UnsafeConfig)?;
    match destination {
        Some(destination) => read(&destination),
        None => Ok(FileConfig::default()),
    }
}

pub(super) fn save(path: &Path, config: &FileConfig) -> io::Result<()> {
    if let Some(count) = config.backups {
        backup_count::validate(count)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    }
    let serialized = toml::to_string_pretty(config)
        .map_err(|_| io::Error::other("could not serialize Kevi config"))?;
    // Refuse to replace unsafe, unreadable, or malformed existing configuration.
    let destination = Destination::open(path, true, ParentPolicy::Config)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, MIGRATION))?
        .ok_or_else(|| io::Error::other("missing Kevi config destination"))?;
    read(&destination).map_err(io::Error::other)?;
    let prepared = destination.prepare(|file| file.write_all(serialized.as_bytes()))?;
    prepared.commit(destination.name())
}

fn read(destination: &Destination) -> Result<FileConfig, ConfigLoadError> {
    let Some(mut file) = destination
        .open_regular(destination.name(), true, SYMLINK)
        .map_err(|_| ConfigLoadError::UnsafeConfig)?
    else {
        return Ok(FileConfig::default());
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| ConfigLoadError::UnsafeConfig)?;
    let contents = std::str::from_utf8(&bytes).map_err(|_| ConfigLoadError::MalformedConfig)?;
    toml::from_str(contents).map_err(|_| ConfigLoadError::MalformedConfig)
}
