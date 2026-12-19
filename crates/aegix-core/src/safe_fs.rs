// Copyright 2026 Aegix Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bounded, symlink-safe filesystem reads shared by every scanning engine.
//!
//! Scanners must never follow a symlink out of the scan root, block forever on
//! a FIFO, or read an unbounded file into memory. Every direct file read goes
//! through this module:
//!
//! - `O_NOFOLLOW` on Unix and `FILE_FLAG_OPEN_REPARSE_POINT` on Windows reject
//!   symlinks/reparse points at open time instead of following them.
//! - Only regular files are accepted; devices, sockets, and FIFOs are rejected.
//! - Reads are capped at the caller's limit even if the file grows after the
//!   initial metadata check.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Default ceiling for a single source/config file (10 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

fn invalid_data(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Open a file for reading without following a final-component symlink.
///
/// The returned handle is guaranteed to refer to a regular file. On Unix the
/// file is opened with `O_NOFOLLOW | O_NONBLOCK`, so symlinks and FIFOs are
/// rejected atomically instead of after a racy `symlink_metadata` check.
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    #[cfg(not(unix))]
    {
        // Best-effort on platforms without O_NOFOLLOW: reject symlinks before
        // opening. The post-open metadata check below still validates the type.
        let link_meta = std::fs::symlink_metadata(path)?;
        if link_meta.file_type().is_symlink() {
            return Err(invalid_data(format!(
                "refusing to follow symlink: {}",
                path.display()
            )));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open the reparse point itself instead of its target. A link swapped
        // in after the pre-open check therefore cannot redirect the read; the
        // post-open metadata check rejects it as a non-regular file.
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(invalid_data(format!(
            "refusing to read non-regular file: {}",
            path.display()
        )));
    }

    Ok(file)
}

/// Read a file as bytes with a hard size ceiling.
pub fn read_bytes_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_regular_nofollow(path)?;
    let declared = file.metadata()?.len();
    if declared > max_bytes {
        return Err(invalid_data(format!(
            "file '{}' is {} bytes, exceeding the {} byte limit",
            path.display(),
            declared,
            max_bytes
        )));
    }

    // Read at most max_bytes + 1 so a growing file cannot bypass the cap and
    // so we can distinguish an exact-limit file from an oversize one.
    let mut buffer = Vec::with_capacity(declared.min(max_bytes) as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buffer)?;

    if buffer.len() as u64 > max_bytes {
        return Err(invalid_data(format!(
            "file '{}' exceeded the {} byte limit while reading",
            path.display(),
            max_bytes
        )));
    }

    Ok(buffer)
}

/// Read a file as UTF-8 text with a hard size ceiling.
pub fn read_to_string_bounded(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_bytes_bounded(path, max_bytes)?;
    String::from_utf8(bytes)
        .map_err(|_| invalid_data(format!("file '{}' is not valid UTF-8", path.display())))
}

/// Resolve `.` and `..` lexically, without touching the filesystem.
fn lexical_clean(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut cleaned = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => cleaned.push(prefix.as_os_str()),
            Component::RootDir => cleaned.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cleaned.pop() {
                    cleaned.push("..");
                }
            }
            Component::Normal(part) => cleaned.push(part),
        }
    }
    cleaned
}

/// Write `contents` to `path` without following a symlink that redirects the
/// write out of the scan target's tree.
///
/// The deepest existing ancestor of the destination is resolved once, so
/// system aliases such as macOS `/tmp -> /private/tmp` are accepted while a
/// repository-supplied `tests -> /elsewhere` link is not: the resolved
/// ancestor must contain, or be contained by, `root`. Missing directories are
/// then created one component at a time with `create_dir`, which fails instead
/// of reusing an entry that appeared concurrently. A symlink at the
/// destination itself is unlinked and replaced by a regular file; its target
/// is never opened. On Unix the final open carries `O_NOFOLLOW`, so a symlink
/// swapped in after the metadata check still cannot be followed.
///
/// `root` is the scan target (or its parent for a single-file target). Writes
/// to the target's ancestors are allowed because generated Rust tests
/// intentionally live at the enclosing crate root.
pub fn write_file_within(root: &Path, path: &Path, contents: &[u8]) -> io::Result<()> {
    let root_canonical = std::fs::canonicalize(root)?;
    let current_dir = std::env::current_dir()?;
    let absolute = lexical_clean(&if path.is_absolute() {
        path.to_path_buf()
    } else {
        current_dir.join(path)
    });

    let parent = absolute.parent().ok_or_else(|| {
        invalid_data(format!(
            "output path has no parent directory: {}",
            path.display()
        ))
    })?;
    let file_name = absolute
        .file_name()
        .ok_or_else(|| invalid_data(format!("output path has no file name: {}", path.display())))?;

    // Find the deepest existing ancestor of the destination. A dangling
    // symlink counts as existing so `canonicalize` reports it instead of
    // silently creating the target path beside it.
    let mut base = parent;
    let mut missing = Vec::new();
    loop {
        match std::fs::symlink_metadata(base) {
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let name = base.file_name().ok_or_else(|| {
                    invalid_data(format!(
                        "cannot resolve output directory '{}'",
                        base.display()
                    ))
                })?;
                missing.push(name.to_os_string());
                base = base.parent().ok_or_else(|| {
                    invalid_data(format!(
                        "cannot resolve output directory '{}'",
                        base.display()
                    ))
                })?;
            }
            Err(error) => return Err(error),
        }
    }

    let base_canonical = std::fs::canonicalize(base)?;
    if !base_canonical.starts_with(&root_canonical) && !root_canonical.starts_with(&base_canonical)
    {
        return Err(invalid_data(format!(
            "refusing to write outside the scan target through '{}': resolved '{}' to '{}'",
            path.display(),
            base.display(),
            base_canonical.display()
        )));
    }

    let mut destination = base_canonical;
    for name in missing.into_iter().rev() {
        destination.push(name);
        // `create_dir` creates a real directory and fails if the name was
        // created concurrently, so a swapped-in symlink cannot be followed.
        std::fs::create_dir(&destination)?;
    }
    destination.push(file_name);

    match std::fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            // Remove the link itself; never write through it.
            remove_symlink(&destination)?;
        }
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(invalid_data(format!(
                "refusing to overwrite non-regular output file: {}",
                destination.display()
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // A link swapped in after the metadata check must not redirect the
        // truncating open to its target; open the reparse point itself.
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = options.open(&destination)?;
    let metadata = file.metadata()?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(invalid_data(format!(
            "refusing to write non-regular output file: {}",
            destination.display()
        )));
    }
    file.write_all(contents)?;
    Ok(())
}

/// Removes a symlink, directory symlink, or Windows junction itself without
/// touching its target. Returns an error if `path` is not a symlink.
pub fn remove_symlink(path: &Path) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_symlink() {
        return Err(invalid_data(format!(
            "refusing to remove non-symlink: {}",
            path.display()
        )));
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) => {
            // Windows removes directory symlinks and junctions with
            // `remove_dir`; trying it only for links keeps a real directory
            // from ever being removed here.
            #[cfg(windows)]
            {
                match std::fs::remove_dir(path) {
                    Ok(()) => Ok(()),
                    Err(_) => Err(error),
                }
            }
            #[cfg(not(windows))]
            Err(error)
        }
    }
}

/// Atomically replace `destination` with `source` on the same filesystem.
///
/// Unix `rename(2)` replaces an existing regular file atomically. Windows
/// rename replacement varies by Rust version and filesystem, so if the direct
/// rename fails the existing destination is moved aside, restored if the swap
/// fails, and removed only after the new file is in place. Callers must keep
/// both paths in the same directory/filesystem.
pub fn replace_file(source: &Path, destination: &Path) -> io::Result<()> {
    #[cfg(not(windows))]
    {
        std::fs::rename(source, destination)
    }

    #[cfg(windows)]
    {
        match std::fs::rename(source, destination) {
            Ok(()) => Ok(()),
            Err(first_error) => {
                let metadata = match std::fs::symlink_metadata(destination) {
                    Ok(metadata) => metadata,
                    Err(_) => return Err(first_error),
                };
                if metadata.is_dir() {
                    return Err(first_error);
                }

                let parent = destination.parent().unwrap_or_else(|| Path::new("."));
                let name = destination
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("file");
                let mut backup = None;
                for attempt in 0..100u32 {
                    let candidate = parent.join(format!(
                        ".{name}.replace.{}.{attempt}.tmp",
                        std::process::id()
                    ));
                    if std::fs::symlink_metadata(&candidate).is_err() {
                        backup = Some(candidate);
                        break;
                    }
                }
                let backup = match backup {
                    Some(path) => path,
                    None => return Err(first_error),
                };

                std::fs::rename(destination, &backup)?;
                match std::fs::rename(source, destination) {
                    Ok(()) => {
                        let _ =
                            std::fs::remove_file(&backup).or_else(|_| std::fs::remove_dir(&backup));
                        Ok(())
                    }
                    Err(error) => {
                        let _ = std::fs::rename(&backup, destination);
                        Err(error)
                    }
                }
            }
        }
    }
}

/// Returns true only for a regular file that is not a symlink.
pub fn is_regular_file_no_follow(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

/// Returns the size of a regular, non-symlink file.
pub fn regular_file_len_no_follow(path: &Path) -> Option<u64> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|meta| meta.file_type().is_file())
        .map(|meta| meta.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aegix-safe-fs-{}-{}", name, nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reads_regular_file_within_limit() {
        let dir = temp_dir("ok");
        let path = dir.join("a.txt");
        std::fs::write(&path, "hello").unwrap();
        assert_eq!(read_to_string_bounded(&path, 64).unwrap(), "hello");
        assert!(is_regular_file_no_follow(&path));
        assert_eq!(regular_file_len_no_follow(&path), Some(5));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_file_over_limit() {
        let dir = temp_dir("large");
        let path = dir.join("a.txt");
        let mut file = File::create(&path).unwrap();
        file.write_all(&[b'x'; 128]).unwrap();
        drop(file);

        let err = read_to_string_bounded(&path, 32).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_to_readable_file() {
        let dir = temp_dir("symlink");
        let target = dir.join("target.txt");
        std::fs::write(&target, "secret").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(!is_regular_file_no_follow(&link));
        let err = read_to_string_bounded(&link, 64).unwrap_err();
        assert!(
            err.raw_os_error().is_some(),
            "symlink must be rejected: {err}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_character_device() {
        let err = read_bytes_bounded(Path::new("/dev/null"), 64).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_non_utf8_content() {
        let dir = temp_dir("utf8");
        let path = dir.join("a.bin");
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        let err = read_to_string_bounded(&path, 64).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn writes_regular_file_and_creates_missing_dirs() {
        let dir = temp_dir("write");
        let path = dir.join("nested/tests/out.py");
        write_file_within(&dir, &path, b"generated").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "generated");
        assert!(is_regular_file_no_follow(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn allows_writes_at_the_enclosing_crate_root() {
        let dir = temp_dir("write-crate-root");
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let path = dir.join("tests/out.rs");
        write_file_within(&src, &path, b"generated").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "generated");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replaces_destination_symlink_without_touching_target() {
        let dir = temp_dir("write-symlink");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "original").unwrap();
        let link = dir.join("tests/test_out.py");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        write_file_within(&dir, &link, b"generated test").unwrap();

        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original");
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "generated test");
        assert!(!std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_output_directory() {
        let base = temp_dir("write-dir-symlink");
        let root = base.join("root");
        let external = base.join("external");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&external).unwrap();
        let link_dir = root.join("tests");
        std::os::unix::fs::symlink(&external, &link_dir).unwrap();

        let err = write_file_within(&root, &link_dir.join("out.py"), b"generated").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!external.join("out.py").exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_parent_component() {
        let base = temp_dir("write-parent-symlink");
        let root = base.join("root");
        let external = base.join("external");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&external).unwrap();
        let link_dir = root.join("linked");
        std::os::unix::fs::symlink(&external, &link_dir).unwrap();

        let err =
            write_file_within(&root, &link_dir.join("nested/out.py"), b"generated").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!external.join("nested").exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn accepts_scan_root_reached_through_system_alias() {
        // Simulates macOS `/tmp -> /private/tmp`: the operator path contains a
        // symlink above the target, but the resolved root is the same tree.
        let base = temp_dir("write-root-alias");
        let real = base.join("real");
        std::fs::create_dir_all(real.join("repo")).unwrap();
        let alias = base.join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        let root = alias.join("repo");
        let path = root.join("tests/out.py");
        write_file_within(&root, &path, b"generated").unwrap();

        assert_eq!(
            std::fs::read_to_string(real.join("repo/tests/out.py")).unwrap(),
            "generated"
        );
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn replace_file_replaces_existing_destination() {
        let dir = temp_dir("replace");
        let source = dir.join("source.tmp");
        let destination = dir.join("destination.json");
        std::fs::write(&source, b"new").unwrap();
        std::fs::write(&destination, b"old").unwrap();

        replace_file(&source, &destination).unwrap();

        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
        assert!(!source.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replace_file_creates_missing_destination() {
        let dir = temp_dir("replace-new");
        let source = dir.join("source.tmp");
        let destination = dir.join("destination.json");
        std::fs::write(&source, b"new").unwrap();

        replace_file(&source, &destination).unwrap();

        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
        assert!(!source.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn remove_symlink_removes_link_only() {
        let dir = temp_dir("remove-link");
        let target_file = dir.join("target.txt");
        std::fs::write(&target_file, b"keep").unwrap();
        let file_link = dir.join("file-link");
        std::os::unix::fs::symlink(&target_file, &file_link).unwrap();

        remove_symlink(&file_link).unwrap();
        assert!(std::fs::symlink_metadata(&file_link).is_err());
        assert_eq!(std::fs::read(&target_file).unwrap(), b"keep");

        let target_dir = dir.join("target-dir");
        std::fs::create_dir_all(&target_dir).unwrap();
        let dir_link = dir.join("dir-link");
        std::os::unix::fs::symlink(&target_dir, &dir_link).unwrap();

        remove_symlink(&dir_link).unwrap();
        assert!(std::fs::symlink_metadata(&dir_link).is_err());
        assert!(target_dir.is_dir());

        assert!(remove_symlink(&target_file).is_err());
        assert!(target_file.is_file());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_non_file_destination() {
        let dir = temp_dir("write-dir-dest");
        let path = dir.join("dest");
        std::fs::create_dir_all(&path).unwrap();
        let err = write_file_within(&dir, &path, b"generated").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
