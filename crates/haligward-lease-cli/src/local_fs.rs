use rustix::fs::{self, AtFlags, CWD, FileType, Mode, OFlags};
use rustix::io::Errno;
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path},
};

pub(crate) fn open_parent(path: &Path, create: Option<Mode>) -> io::Result<(File, &OsStr)> {
    open_parent_impl(path, create, true)
}

pub(crate) fn open_state_parent(path: &Path) -> io::Result<(File, &OsStr)> {
    open_parent_impl(path, Some(Mode::RWXU), false)
}

fn open_parent_impl(
    path: &Path,
    create: Option<Mode>,
    allow_os_aliases: bool,
) -> io::Result<(File, &OsStr)> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.ends_with(b"/")
        || bytes.ends_with(b"/.")
        || path.components().any(|c| c == Component::ParentDir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid file path",
        ));
    }
    let leaf = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing file name"))?;
    let parent = path.parent().unwrap_or(Path::new("."));
    let mut dir = open_dir(&CWD, OsStr::new(if path.is_absolute() { "/" } else { "." }))?;
    let mut allow_alias = allow_os_aliases && path.is_absolute();
    for part in parent.components() {
        if let Component::Normal(name) = part {
            dir = match open_dir(&dir, name) {
                Err(Errno::NOTDIR | Errno::LOOP)
                    if allow_alias && matches!(name.to_str(), Some("etc" | "tmp" | "var")) =>
                {
                    open_os_alias(&dir, name)?
                }
                Err(Errno::NOENT) => {
                    let Some(mode) = create else {
                        return Err(Errno::NOENT.into());
                    };
                    ensure_dir_at(&dir, name, mode)?
                }
                result => result?,
            };
            allow_alias = false;
        }
    }
    Ok((dir, leaf))
}

fn open_dir(dir: &impl rustix::fd::AsFd, name: &OsStr) -> rustix::io::Result<File> {
    Ok(fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}

fn open_os_alias(root: &File, name: &OsStr) -> io::Result<File> {
    let stat = fs::statat(root, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let refused = || io::Error::other("refusing untrusted directory alias");
    if stat.st_uid != 0 || FileType::from_raw_mode(stat.st_mode) != FileType::Symlink {
        return Err(refused());
    }
    // macOS uses these aliases at /. Verify the link and open only the known target.
    let target = Path::new("private").join(name);
    let link = fs::readlinkat(root, name, Vec::new())?;
    if link.to_bytes() != target.as_os_str().as_bytes()
        && link.to_bytes() != Path::new("/").join(target).as_os_str().as_bytes()
    {
        return Err(refused());
    }
    Ok(open_dir(&open_dir(root, OsStr::new("private"))?, name)?)
}

pub(crate) fn ensure_dir_at(dir: &File, name: &OsStr, mode: Mode) -> io::Result<File> {
    match fs::mkdirat(dir, name, mode) {
        Ok(()) | Err(Errno::EXIST) => Ok(open_dir(dir, name)?),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn check_private_dir(dir: &File) -> io::Result<()> {
    let meta = dir.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::other(
            "directory must be owned by the effective user and have mode 0700",
        ));
    }
    Ok(())
}

pub(crate) fn open_read_at(dir: &File, name: &OsStr) -> io::Result<File> {
    Ok(fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}

pub(crate) fn atomic_write_at(dir: &File, leaf: &OsStr, raw: &[u8], mode: Mode) -> io::Result<()> {
    let tmp_name = format!(
        ".haligward-lease-{}",
        crate::cli::new_request_id().map_err(io::Error::other)?
    );
    let mut tmp = File::from(fs::openat(
        dir,
        tmp_name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| {
        tmp.write_all(raw)?;
        fs::fchmod(&tmp, mode)?;
        tmp.sync_all()?;
        fs::renameat(dir, tmp_name.as_str(), dir, leaf)?;
        Ok::<_, io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::unlinkat(dir, tmp_name.as_str(), AtFlags::empty());
    }
    result?;
    dir.sync_all()
}
