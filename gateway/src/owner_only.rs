//! Creates the gateway's own record files readable by its account only.
//!
//! The audit log and the SQLite stores name the people who use a deployment,
//! what they called and what they were refused, and hold token hashes and
//! sealed credentials. Created with the process's umask, they are usually
//! readable by every account of the host.

use std::{
    fs::OpenOptions,
    io,
    path::{Path, PathBuf},
};

use crate::config::Config;

/// Open options that create a missing file `0600` on Unix. An existing file
/// keeps the mode its operator gave it.
pub(crate) fn options() -> OpenOptions {
    #[allow(unused_mut)]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Creates `path`, and any missing parent, as a directory that is `0700` on
/// Unix. What is written inside it is out of reach of the host's other
/// accounts whatever its own mode. Only the import, which writes to
/// PostgreSQL, needs one.
#[cfg(any(feature = "postgres", test))]
pub(crate) fn create_directory(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Creates each SQLite store `config` names and does not find, empty and
/// owner-only, before anything opens one. SQLite reads an empty file as a new
/// database, and gives a database's `-wal` and `-shm` files its own mode.
///
/// A file that cannot be created is left for the store's own open to report.
pub(crate) fn create_missing_stores(config: &Config) {
    for path in [
        &config.audit_sqlite_path,
        &config.connections_sqlite_path,
        &config.discovery_sqlite_path,
        &config.principal_sqlite_path,
        &config.service_token_sqlite_path,
    ]
    .into_iter()
    .flatten()
    .map(PathBuf::from)
    // Beside the policy file when it is not named.
    .chain(crate::policy_history_sqlite_path(config))
    .filter(|path| names_a_file(path))
    {
        if let Err(error) = create_missing(&path) {
            tracing::debug!(error = %error, "a SQLite store could not be created ahead of its open");
        }
    }
}

/// SQLite also takes `:memory:`, an empty name and `file:` URIs, none of which
/// is a path to create.
fn names_a_file(path: &Path) -> bool {
    let path = path.as_os_str().as_encoded_bytes();
    !path.is_empty() && !path.starts_with(b":") && !path.starts_with(b"file:")
}

fn create_missing(path: &Path) -> io::Result<()> {
    match options().write(true).create_new(true).open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("file should exist")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn a_created_directory_is_owner_only() {
        let directory =
            std::env::temp_dir().join(format!("gateway-owner-only-{}", uuid::Uuid::new_v4()));
        create_directory(&directory).expect("directory should be created");
        assert_eq!(mode(&directory), 0o700);
        std::fs::remove_dir(&directory).expect("directory should be removed");
    }

    #[test]
    fn missing_stores_and_their_journals_are_owner_only_and_existing_ones_are_untouched() {
        let directory =
            std::env::temp_dir().join(format!("gateway-owner-only-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).expect("scratch directory");
        let missing = directory.join("audit.sqlite");
        let existing = directory.join("discovery.sqlite");
        std::fs::write(&existing, "").expect("existing store");
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o640))
            .expect("operator's mode");

        let mut config = Config::test_defaults();
        config.audit_sqlite_path = Some(missing.display().to_string());
        config.discovery_sqlite_path = Some(existing.display().to_string());
        config.principal_sqlite_path = Some(":memory:".to_owned());
        config.policy_file = Some(directory.join("policy.json").display().to_string());
        create_missing_stores(&config);

        assert_eq!(mode(&missing), 0o600);
        assert_eq!(mode(&existing), 0o640);
        assert_eq!(mode(&directory.join("policy.json.history.sqlite")), 0o600);
        assert!(!Path::new(":memory:").exists());

        let connection = rusqlite::Connection::open(&missing).expect("store should open");
        connection
            .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(x); INSERT INTO t VALUES(1);")
            .expect("store should be usable");
        assert_eq!(mode(&directory.join("audit.sqlite-wal")), 0o600);
        drop(connection);
        std::fs::remove_dir_all(&directory).expect("scratch directory should be removed");
    }
}
