//! Secret files handed over in the environment, for a platform that can pass
//! a container secrets only as environment variables (ADR-0010).
//!
//! The settings that name credential material take a path to a
//! permission-checked file, never the material. Where nothing can mount one,
//! `GATEWAY_SECRET_FILES` carries the files instead: before any
//! configuration is read, [`hand_off_if_requested`] writes them owner-only
//! beneath `GATEWAY_SECRET_FILES_DIR` and replaces the process with the same
//! command, both variables removed. The process that reads configuration and
//! serves therefore never has the material in its environment, and every
//! setting, reader and check it uses is the one a mounted file gets.
//!
//! No refusal quotes the value or a file's contents.
use std::{collections::BTreeMap, fmt, path::Path};

use base64::Engine as _;
use gateway_config::compiler::source::{GATEWAY_SECRET_FILES, GATEWAY_SECRET_FILES_DIR};
use serde::{
    de::{Error as _, MapAccess, Visitor},
    Deserialize, Deserializer,
};

const MAX_FILES: usize = 16;
const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_NAME_BYTES: usize = 64;

/// Why the handoff was refused. Every reason is fixed text, so none can
/// carry what the variable held.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SecretFilesError {
    setting: &'static str,
    reason: &'static str,
}

impl fmt::Display for SecretFilesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.setting, self.reason)
    }
}

impl std::error::Error for SecretFilesError {}

fn files_error(reason: &'static str) -> SecretFilesError {
    SecretFilesError {
        setting: GATEWAY_SECRET_FILES,
        reason,
    }
}

fn directory_error(reason: &'static str) -> SecretFilesError {
    SecretFilesError {
        setting: GATEWAY_SECRET_FILES_DIR,
        reason,
    }
}

/// Write the files the environment hands over and start again without them.
/// Returns only when the environment hands over none, or with the refusal.
pub(crate) fn hand_off_if_requested() -> Result<(), SecretFilesError> {
    let files = match std::env::var(GATEWAY_SECRET_FILES) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(files_error("the value is not valid UTF-8"));
        }
    };
    let directory = match std::env::var(GATEWAY_SECRET_FILES_DIR) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(directory_error("the value is not valid UTF-8"));
        }
    };
    match (files, directory) {
        (None, None) => Ok(()),
        (Some(_), None) => Err(directory_error(
            "it is required when GATEWAY_SECRET_FILES is set",
        )),
        (None, Some(_)) => Err(files_error(
            "it is required when GATEWAY_SECRET_FILES_DIR is set",
        )),
        (Some(files), Some(directory)) => {
            let files = parse(&files)?;
            platform::write(Path::new(&directory), &files)?;
            Err(platform::start_again())
        }
    }
}

type Files = BTreeMap<String, Vec<u8>>;

/// One file's contents: text as it stands, or base64 for binary material
/// such as a 32-byte keyring key.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Contents {
    Text(String),
    Base64(String),
}

/// The entries in document order, so a repeated name is refused rather than
/// resolved to whichever came last.
struct Entries(Vec<(String, Contents)>);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntriesVisitor;

        impl<'de> Visitor<'de> for EntriesVisitor {
            type Value = Entries;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object of files by name")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entries, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    if entries.len() == MAX_FILES {
                        return Err(A::Error::custom("too many files"));
                    }
                    entries.push(entry);
                }
                Ok(Entries(entries))
            }
        }

        deserializer.deserialize_map(EntriesVisitor)
    }
}

fn parse(value: &str) -> Result<Files, SecretFilesError> {
    // The parser's own message can quote the value, so it is dropped.
    let Entries(entries) = serde_json::from_str(value).map_err(|_| {
        files_error(
            "the value must be a JSON object of at most 16 files, each \
             {\"text\": \"...\"} or {\"base64\": \"...\"}",
        )
    })?;
    if entries.is_empty() {
        return Err(files_error("the value names no file"));
    }
    let mut files = Files::new();
    for (name, contents) in entries {
        if !is_valid_name(&name) {
            return Err(files_error(
                "a file name must be 1 to 64 letters, digits, dots, dashes or \
                 underscores, starting with a letter or digit",
            ));
        }
        let bytes = match contents {
            Contents::Text(text) => text.into_bytes(),
            Contents::Base64(encoded) => base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| files_error("a base64 value is not standard padded base64"))?,
        };
        if bytes.is_empty() {
            return Err(files_error("a file is empty"));
        }
        if bytes.len() > MAX_FILE_BYTES {
            return Err(files_error("a file is larger than 64 KiB"));
        }
        if files.insert(name, bytes).is_some() {
            return Err(files_error("a file name appears more than once"));
        }
    }
    Ok(files)
}

fn is_valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES
        && name.starts_with(|first: char| first.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[cfg(unix)]
mod platform {
    use std::{
        fs,
        io::{ErrorKind, Write as _},
        os::unix::{
            fs::{DirBuilderExt as _, MetadataExt as _},
            process::CommandExt as _,
        },
        path::Path,
        process::Command,
    };

    use cap_std::{
        ambient_authority,
        fs::{Dir, OpenOptions, OpenOptionsExt as _},
    };

    use super::{
        directory_error, files_error, Files, SecretFilesError, GATEWAY_SECRET_FILES,
        GATEWAY_SECRET_FILES_DIR,
    };

    /// Write each file, mode `0400`, beneath `directory`: made `0700` when
    /// absent, and otherwise this account's own and closed to every other.
    /// A file already there, from this container's previous start, is
    /// replaced whole.
    pub(super) fn write(directory: &Path, files: &Files) -> Result<(), SecretFilesError> {
        if !directory.is_absolute() {
            return Err(directory_error("the path must be absolute"));
        }
        match fs::DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return Err(directory_error("the directory could not be created")),
        }
        if !fs::symlink_metadata(directory).is_ok_and(|metadata| metadata.is_dir()) {
            return Err(directory_error("the path is not a directory"));
        }
        let unusable = |_| directory_error("the directory could not be opened");
        let root = Dir::open_ambient_dir(directory, ambient_authority()).map_err(unusable)?;
        let metadata = root
            .try_clone()
            .and_then(|root| root.into_std_file().metadata())
            .map_err(unusable)?;
        if metadata.mode() & 0o077 != 0 {
            return Err(directory_error(
                "the directory grants group or other access; it must be mode 0700",
            ));
        }

        for (name, contents) in files {
            // The leading dot keeps a staged file out of the names a handoff
            // may use; the process ID keeps two starts apart.
            let staged = format!(".{name}.{}", std::process::id());
            let result = write_one(&root, &staged, name, contents, metadata.uid());
            if result.is_err() {
                let _ = root.remove_file(&staged);
            }
            result?;
        }
        Ok(())
    }

    fn write_one(
        root: &Dir,
        staged: &str,
        name: &str,
        contents: &[u8],
        directory_owner: u32,
    ) -> Result<(), SecretFilesError> {
        let failed = |_| files_error("a file could not be written");
        match root.remove_file(staged) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(failed(error)),
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o400);
        let mut file = root.open_with(staged, &options).map_err(failed)?.into_std();
        // The new file is this account's, so it says whose the directory
        // has to be: any other owner could swap what is written there.
        if file.metadata().map_err(failed)?.uid() != directory_owner {
            return Err(directory_error("the directory belongs to another account"));
        }
        file.write_all(contents).map_err(failed)?;
        root.rename(staged, root, name).map_err(failed)
    }

    /// Replace this process with the same command, without the variables.
    /// Returns only when that failed.
    pub(super) fn start_again() -> SecretFilesError {
        let Ok(program) = std::env::current_exe() else {
            return files_error("the gateway could not find its own program to start again");
        };
        let mut arguments = std::env::args_os();
        let mut command = Command::new(program);
        if let Some(name) = arguments.next() {
            command.arg0(name);
        }
        let _ = command
            .args(arguments)
            .env_remove(GATEWAY_SECRET_FILES)
            .env_remove(GATEWAY_SECRET_FILES_DIR)
            .exec();
        files_error("the gateway could not start again without the variable")
    }
}

#[cfg(not(unix))]
mod platform {
    use std::path::Path;

    use super::{files_error, Files, SecretFilesError};

    pub(super) fn write(_: &Path, _: &Files) -> Result<(), SecretFilesError> {
        Err(files_error(
            "handing secret files over in the environment needs a Unix host; \
             name mounted files instead",
        ))
    }

    pub(super) fn start_again() -> SecretFilesError {
        files_error("the gateway could not start again without the variable")
    }
}

#[cfg(test)]
#[path = "secret_files_tests.rs"]
mod tests;
