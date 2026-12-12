//! Unix file operations for private state and public TLS material.
#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use zeroize::Zeroizing;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
pub(crate) const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);

fn invalid() -> io::Error {
    io::Error::other("unsafe_state_path")
}

pub(crate) fn parent_leaf(path: &Path) -> io::Result<(&Path, &OsStr)> {
    Ok((
        path.parent().ok_or_else(invalid)?,
        path.file_name().ok_or_else(invalid)?,
    ))
}

/// Resolve each component relative to its already opened parent. In particular,
/// never normalize away a parent traversal or follow an intermediate symlink.
pub(crate) fn open_dir_no_symlinks(path: &Path) -> io::Result<File> {
    let absolute;
    let path = if path.is_absolute() {
        path
    } else {
        absolute = std::env::current_dir()?.join(path);
        &absolute
    };
    let mut dir = fs::open("/", DIRECTORY, Mode::empty())?;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => dir = fs::openat(&dir, name, DIRECTORY, Mode::empty())?,
            _ => return Err(invalid()),
        }
    }
    Ok(dir.into())
}

fn check_directory(dir: File, uid: u32) -> io::Result<File> {
    let meta = dir.metadata()?;
    if meta.uid() != uid {
        return Err(invalid());
    }
    if meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::other("permissions_invalid"));
    }
    Ok(dir)
}

/// Create only a missing final directory. Never repair existing permissions.
pub(crate) fn ensure_private_dir(path: &Path, uid: u32) -> io::Result<File> {
    let (parent, name) = parent_leaf(path)?;
    let parent = open_dir_no_symlinks(parent)?;
    let open = || fs::openat(&parent, name, DIRECTORY, Mode::empty());
    let dir = match open() {
        Err(Errno::NOENT) => {
            match fs::mkdirat(&parent, name, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            open()?
        }
        result => result?,
    };
    check_directory(dir.into(), uid)
}

pub(crate) fn stat_at(dir: &File, name: &OsStr) -> io::Result<Stat> {
    Ok(fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?)
}

pub(crate) fn same_file(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

pub(crate) fn check_file_0600(meta: &Stat, uid: u32) -> io::Result<()> {
    if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile
        || meta.st_uid != uid
        || meta.st_nlink != 1
    {
        return Err(invalid());
    }
    if Mode::from_raw_mode(meta.st_mode) != PRIVATE {
        return Err(io::Error::other("permissions_invalid"));
    }
    Ok(())
}

pub(crate) fn create_private_file(dir: &File, name: &OsStr) -> io::Result<File> {
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    Ok(fs::openat(dir, name, flags, PRIVATE)?.into())
}

/// Return mode from the opened file so JSON state can require exactly 0600
/// while a read-only private key and public certificates use different policies.
pub(crate) struct FileContents {
    pub bytes: Zeroizing<Vec<u8>>,
    pub mode: u32,
}

pub(crate) fn read_private_file_bounded(
    path: &Path,
    max_bytes: usize,
    owner_uid: u32,
    require_private_mode: bool,
) -> io::Result<FileContents> {
    let (parent, name) = parent_leaf(path)?;
    let dir = open_dir_no_symlinks(parent)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(fs::openat(&dir, name, flags, Mode::empty())?);
    let meta = file.metadata()?;
    if !meta.is_file()
        || (require_private_mode
            && (meta.uid() != owner_uid || meta.nlink() != 1 || meta.mode() & 0o077 != 0))
        || meta.len() > max_bytes as u64
    {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(invalid());
    }
    Ok(FileContents {
        bytes,
        mode: meta.mode() & 0o7777,
    })
}

pub(crate) fn write_atomic_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    let (parent, name) = parent_leaf(path)?;
    let dir = check_directory(open_dir_no_symlinks(parent)?, uid)?;
    match stat_at(&dir, name) {
        Ok(meta) => check_file_0600(&meta, uid)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let temp = format!(".state-{}", hex::encode(rand::random::<[u8; 16]>()));
    let temp = OsStr::new(&temp);
    let mut file = create_private_file(&dir, temp)?;
    let result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        let meta = stat_at(&dir, temp)?;
        check_file_0600(&meta, uid)?;
        if !same_file(&meta, &fs::fstat(&file)?) {
            return Err(invalid());
        }
        fs::renameat(&dir, temp, &dir, name)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::unlinkat(&dir, temp, AtFlags::empty());
    }
    result?;
    dir.sync_all()
}
