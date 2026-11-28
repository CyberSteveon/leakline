//! Resolve each component relative to an open directory, without following links.
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::{Dir, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};

pub fn open_root(path: &Path) -> io::Result<Dir> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected absolute root",
        ));
    }
    let mut base = PathBuf::new();
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => base.push(component),
            Component::Normal(name) => names.push(name),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid root component",
                ))
            }
        }
    }
    let mut directory = Dir::open_ambient_dir(base, cap_std::ambient_authority())?;
    for name in names {
        directory = directory.open_dir_nofollow(name)?;
    }
    Ok(directory)
}

pub fn open_file(root: &Dir, relative: &Path) -> io::Result<File> {
    let mut directory = root.try_clone()?;
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid file component",
            ));
        };
        if components.peek().is_some() {
            directory = directory.open_dir_nofollow(name)?;
        } else {
            let mut options = OpenOptions::new();
            options.read(true).follow(FollowSymlinks::No).nonblock(true);
            let file = directory.open_with(name, &options)?;
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Not a regular file",
                ));
            }
            return Ok(file);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "Empty file path",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_parent_escape_and_reads_regular_files() {
        let fixture = tempfile::tempdir().unwrap();
        fs::write(fixture.path().join("test.txt"), "fixture").unwrap();
        let root = open_root(&fs::canonicalize(fixture.path()).unwrap()).unwrap();
        assert!(open_file(&root, Path::new("test.txt")).is_ok());
        assert!(open_file(&root, Path::new("../test.txt")).is_err());
        assert!(open_file(&root, Path::new(".")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_file_and_parent_symlink_replacements() {
        use std::os::unix::fs::symlink;
        let fixture = tempfile::tempdir().unwrap();
        fs::create_dir(fixture.path().join("original")).unwrap();
        fs::write(fixture.path().join("original/file.txt"), "fixture").unwrap();
        let root = open_root(&fs::canonicalize(fixture.path()).unwrap()).unwrap();
        symlink("original/file.txt", fixture.path().join("link.txt")).unwrap();
        symlink("original", fixture.path().join("linked-dir")).unwrap();
        assert!(open_file(&root, Path::new("link.txt")).is_err());
        assert!(open_file(&root, Path::new("linked-dir/file.txt")).is_err());
    }
}
