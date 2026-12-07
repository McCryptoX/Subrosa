//! Two fixed profile slots inside one data directory.
//!
//! Every installation holds exactly [`SLOT_COUNT`] files under `profiles/`. Each is either an
//! encrypted `SQLCipher` database or a placeholder of random bytes. Both look like random data
//! without the right key, so the folder does not reveal whether a second profile exists.
//! Unlocking tries the derived key on every slot; a wrong password and an empty slot fail the
//! same way. Older versions kept a single `subrosa.db` next to the salt; [`prepare`] moves it
//! into a random slot.

use std::path::{Path, PathBuf};

use rand::{Rng, RngExt};

use crate::error::Result;

/// Number of profile slots per data directory.
pub const SLOT_COUNT: usize = 2;

const SLOT_DIR: &str = "profiles";
const SALT_FILE: &str = "keystore.salt";
const LEGACY_DB: &str = "subrosa.db";
const SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];
const PAGE: usize = 4096;
/// Placeholder size range in pages (512 KiB to 2 MiB), similar to a young profile.
const FILLER_PAGES: std::ops::RangeInclusive<usize> = 128..=512;

/// Path of the shared Argon2id salt.
#[must_use]
pub fn salt_path(dir: &Path) -> PathBuf {
    dir.join(SALT_FILE)
}

/// Path of the database file for `slot`.
#[must_use]
pub fn slot_path(dir: &Path, slot: usize) -> PathBuf {
    dir.join(SLOT_DIR).join(format!("slot-{slot}.db"))
}

/// All slot paths in order.
#[must_use]
pub fn slot_paths(dir: &Path) -> Vec<PathBuf> {
    (0..SLOT_COUNT).map(|slot| slot_path(dir, slot)).collect()
}

/// The slot that is not `slot`.
#[must_use]
pub const fn other_slot(slot: usize) -> usize {
    (slot + 1) % SLOT_COUNT
}

/// Whether any profile data exists, in the slot layout or the legacy single file.
#[must_use]
pub fn exists(dir: &Path) -> bool {
    salt_path(dir).is_file()
        && (dir.join(LEGACY_DB).is_file() || slot_paths(dir).iter().any(|p| p.is_file()))
}

/// Picks a random slot for a brand-new installation.
#[must_use]
pub fn random_slot() -> usize {
    rand::rng().random_range(0..SLOT_COUNT)
}

/// Moves a legacy `subrosa.db` into a random slot and fills every empty slot with a
/// placeholder. Existing slot files are never touched.
///
/// # Errors
/// Returns an I/O error if moving or writing fails.
pub fn prepare(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir.join(SLOT_DIR))?;
    let legacy = dir.join(LEGACY_DB);
    if legacy.is_file() {
        let empty: Vec<PathBuf> = slot_paths(dir).into_iter().filter(|p| !p.exists()).collect();
        if !empty.is_empty() {
            let target = &empty[rand::rng().random_range(0..empty.len())];
            move_with_sidecars(&legacy, target)?;
        }
    }
    for path in slot_paths(dir) {
        if !path.exists() {
            write_placeholder(&path)?;
        }
    }
    Ok(())
}

/// Removes a slot file and its `SQLite` sidecars so a new database can be created there.
///
/// # Errors
/// Returns an I/O error if a file exists but cannot be removed.
pub fn clear(path: &Path) -> Result<()> {
    for file in std::iter::once(path.to_path_buf()).chain(sidecars(path)) {
        match std::fs::remove_file(&file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Writes a placeholder of random pages, atomically via a temporary file.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn write_placeholder(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let pages = rand::rng().random_range(FILLER_PAGES);
    let mut bytes = vec![0u8; pages * PAGE];
    rand::rng().fill_bytes(&mut bytes);
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn sidecars(path: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    SIDECARS.iter().map(move |suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    })
}

fn move_with_sidecars(from: &Path, to: &Path) -> Result<()> {
    for (src, dst) in std::iter::once((from.to_path_buf(), to.to_path_buf()))
        .chain(sidecars(from).zip(sidecars(to)))
    {
        if src.exists() {
            std::fs::rename(&src, &dst)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_moves_legacy_and_fills_other_slot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(salt_path(dir.path()), [7u8; 32])?;
        std::fs::write(dir.path().join(LEGACY_DB), b"legacy")?;
        std::fs::write(dir.path().join("subrosa.db-wal"), b"wal")?;
        prepare(dir.path())?;

        assert!(!dir.path().join(LEGACY_DB).exists());
        let contents: Vec<Vec<u8>> = slot_paths(dir.path())
            .iter()
            .map(std::fs::read)
            .collect::<std::io::Result<_>>()?;
        assert_eq!(contents.iter().filter(|c| c.as_slice() == b"legacy").count(), 1);
        let filler = contents
            .iter()
            .find(|c| c.as_slice() != b"legacy")
            .ok_or(crate::error::SubrosaError::Storage("no placeholder".into()))?;
        assert_eq!(filler.len() % PAGE, 0);
        assert!(FILLER_PAGES.contains(&(filler.len() / PAGE)));
        let wal_moved = slot_paths(dir.path())
            .iter()
            .filter_map(|p| sidecars(p).next())
            .any(|wal| std::fs::read(wal).is_ok_and(|b| b == b"wal"));
        assert!(wal_moved);
        assert!(exists(dir.path()));

        // A second run leaves both slots untouched.
        prepare(dir.path())?;
        let again: Vec<Vec<u8>> = slot_paths(dir.path())
            .iter()
            .map(std::fs::read)
            .collect::<std::io::Result<_>>()?;
        assert_eq!(again, contents);
        Ok(())
    }
}
