// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Writing a file a registrar cannot do without (D-151).
//!
//! A file written in place is empty for a moment and half written for another, and a stop in either leaves nothing that
//! a next start can read. So the new bytes go into a file beside it, are synced, and take the name in one step; then
//! the folder is synced too, because the name is only on the disk once the folder is. Whoever gets `Ok` back can
//! answer that it is kept. Whoever gets an error still has the old file, whole.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

/// The ending of the file that is being written, beside the one it will replace. One left behind by a stop is
/// written over by the next save, and nothing ever reads it.
pub const NEW: &str = ".new";

/// Replace `path` by `bytes`, or leave it as it was. `private` files are readable by their owner only, from the first
/// byte on; any other keeps the permissions it had.
pub fn replace_file(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    // A state file may be a link to one that lives elsewhere: that one is replaced, and the link stays.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(NEW);
    let new = path.with_file_name(name);
    let mut how = OpenOptions::new();
    how.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        how.mode(0o600);
    }
    let mut file = how.open(&new)?;
    #[cfg(unix)]
    if private {
        // Also when a file of this name was there already, with other permissions.
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    } else if let Ok(old) = std::fs::metadata(&path) {
        file.set_permissions(old.permissions())?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&new, &path)?;
    sync_folder_of(&path)
}

/// Make the names in the folder of `path` durable: a file that was made, renamed or removed is so only after this.
pub fn sync_folder_of(path: &Path) -> std::io::Result<()> {
    let folder = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(folder)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ainra-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_file_is_replaced_whole_or_not_at_all() {
        let d = folder("whole");
        let f = d.join("state.json");
        replace_file(&f, b"one", false).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"one");
        // What a stop in the middle of an earlier write left behind is written over.
        std::fs::write(d.join("state.json.new"), b"half of someth").unwrap();
        replace_file(&f, b"two", false).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"two");
        assert!(!d.join("state.json.new").exists());
        // A folder of that name is a disk that refuses the write, for any user.
        std::fs::create_dir(d.join("state.json.new")).unwrap();
        assert!(replace_file(&f, b"three", false).is_err());
        assert_eq!(std::fs::read(&f).unwrap(), b"two", "the old file is whole");
    }

    #[cfg(unix)]
    #[test]
    fn a_private_file_is_private_and_another_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let d = folder("mode");
        let secret = d.join("secret");
        std::fs::write(d.join("secret.new"), b"").unwrap();
        replace_file(&secret, b"s", true).unwrap();
        assert_eq!(mode(&secret), 0o600);
        let state = d.join("state");
        replace_file(&state, b"s", false).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o640)).unwrap();
        replace_file(&state, b"t", false).unwrap();
        assert_eq!(mode(&state), 0o640);
        // A link to a state file that lives elsewhere stays a link.
        let there = d.join("there");
        std::fs::write(&there, b"old").unwrap();
        std::os::unix::fs::symlink(&there, d.join("link")).unwrap();
        replace_file(&d.join("link"), b"new", false).unwrap();
        assert_eq!(std::fs::read(&there).unwrap(), b"new");
        assert!(d.join("link").is_symlink());
    }
}
