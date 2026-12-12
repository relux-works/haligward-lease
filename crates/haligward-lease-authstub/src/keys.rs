//! Bounded key loading and atomic, create-only PEM publication on Unix.
use ed25519_dalek::{
    SigningKey, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
};
use rand_core::{OsRng, RngCore};
use rustix::fs::{AtFlags, Mode, OFlags, fstat, fsync, linkat, open, openat, unlinkat};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    os::fd::OwnedFd,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};
use zeroize::Zeroizing;

use crate::{AuthStubError, MIN_HMAC_SECRET_BYTES, validate_key_id};

pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

fn invalid_key<T>(_: T) -> AuthStubError {
    AuthStubError::InvalidKey
}

// Walk ancestor components via directory FDs with `O_NOFOLLOW`, permitting
// root-owned OS symlink ancestors (e.g. macOS `/tmp` -> `/private/tmp`,
// `/var` -> `/private/var`) and `..`, while rejecting any user-owned symlink
// ancestor and always enforcing `O_NOFOLLOW` on the final key file.
fn parent_dir(path: &Path) -> Result<(OwnedFd, OsString), AuthStubError> {
    let mut components: Vec<_> = path.components().collect();
    let name = match components.pop() {
        Some(Component::Normal(name)) => name.to_owned(),
        _ => return Err(AuthStubError::InvalidKey),
    };
    let nofollow_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let follow_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut dir = open(
        if path.is_absolute() { "/" } else { "." },
        nofollow_flags,
        Mode::empty(),
    )
    .map_err(invalid_key)?;
    for component in components {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                dir = openat(&dir, "..", nofollow_flags, Mode::empty()).map_err(invalid_key)?;
            }
            Component::Normal(seg) => match openat(&dir, seg, nofollow_flags, Mode::empty()) {
                Ok(next) => dir = next,
                Err(_) => {
                    let st = rustix::fs::statat(&dir, seg, AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(invalid_key)?;
                    if st.st_uid != 0 {
                        return Err(AuthStubError::InvalidKey);
                    }
                    dir = openat(&dir, seg, follow_flags, Mode::empty()).map_err(invalid_key)?;
                }
            },
            _ => return Err(AuthStubError::InvalidKey),
        }
    }
    Ok((dir, name))
}

fn read_key_file(
    path: &Path,
    require_owner_only: bool,
) -> Result<Zeroizing<Vec<u8>>, AuthStubError> {
    let (dir, name) = parent_dir(path)?;
    let fd = openat(
        &dir,
        &name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(invalid_key)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(invalid_key)?;
    if !meta.is_file() {
        return Err(AuthStubError::InvalidKey);
    }
    if require_owner_only
        && (!matches!(meta.mode() & 0o7777, 0o400 | 0o600)
            || meta.nlink() != 1
            || meta.uid() != rustix::process::geteuid().as_raw())
    {
        return Err(AuthStubError::InvalidKey);
    }
    let cap = usize::try_from(meta.len().min((MAX_KEY_FILE_BYTES + 1) as u64))
        .unwrap_or(MAX_KEY_FILE_BYTES + 1);
    let mut data = Zeroizing::new(Vec::with_capacity(cap));
    file.take((MAX_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(invalid_key)?;
    if data.len() > MAX_KEY_FILE_BYTES {
        return Err(AuthStubError::InvalidKey);
    }
    Ok(data)
}

/// Trim only trailing CR/LF. Leading/interior whitespace remains key material;
/// private inputs must be singly linked, owned by the caller, and mode 0400 or 0600.
pub fn load_hmac_secret_file(path: impl AsRef<Path>) -> Result<Zeroizing<Vec<u8>>, AuthStubError> {
    let mut data = read_key_file(path.as_ref(), true)?;
    while matches!(data.last(), Some(b'\r' | b'\n')) {
        data.pop();
    }
    if data.len() < MIN_HMAC_SECRET_BYTES || data.iter().all(u8::is_ascii_whitespace) {
        return Err(AuthStubError::InvalidKey);
    }
    Ok(data)
}

// Enforce a single PEM block (no leading junk, headers, or second block).
fn pem_text<'a>(data: &'a [u8], label: &str) -> Result<&'a str, AuthStubError> {
    let text = std::str::from_utf8(data).map_err(invalid_key)?.trim();
    let start = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    if !text.starts_with(&start)
        || !text.ends_with(&end)
        || text.matches(&start).count() != 1
        || text.matches(&end).count() != 1
    {
        return Err(AuthStubError::InvalidKey);
    }
    Ok(text)
}

pub fn load_ed25519_private_key_pem(path: impl AsRef<Path>) -> Result<SigningKey, AuthStubError> {
    let data = read_key_file(path.as_ref(), true)?;
    SigningKey::from_pkcs8_pem(pem_text(&data, "PRIVATE KEY")?).map_err(invalid_key)
}

pub fn load_ed25519_public_key_pem(path: impl AsRef<Path>) -> Result<VerifyingKey, AuthStubError> {
    let data = read_key_file(path.as_ref(), false)?;
    VerifyingKey::from_public_key_pem(pem_text(&data, "PUBLIC KEY")?).map_err(invalid_key)
}

/// Kidless tokens use the default key exclusively. Named keys are case-sensitive.
#[derive(Clone, Default)]
pub struct Ed25519KeyRing {
    pub default: Option<VerifyingKey>,
    pub named: BTreeMap<String, VerifyingKey>,
}

/// Go-compatible `kid=path` / bare-path loader.
pub fn load_ed25519_public_key_map(entries: &[String]) -> Result<Ed25519KeyRing, AuthStubError> {
    if entries.is_empty() {
        return Err(AuthStubError::InvalidKey);
    }
    let mut keys = Ed25519KeyRing::default();
    for entry in entries {
        match entry.split_once('=') {
            Some((kid, path)) if validate_key_id(kid) => {
                if keys.named.contains_key(kid) {
                    return Err(AuthStubError::InvalidKey);
                }
                keys.named
                    .insert(kid.to_owned(), load_ed25519_public_key_pem(path)?);
            }
            _ => {
                if keys.default.is_some() {
                    return Err(AuthStubError::InvalidKey);
                }
                keys.default = Some(load_ed25519_public_key_pem(entry)?);
            }
        }
    }
    Ok(keys)
}

pub fn generate_ed25519_keypair() -> Result<(SigningKey, VerifyingKey), AuthStubError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.try_fill_bytes(seed.as_mut()).map_err(invalid_key)?;
    let private = SigningKey::from_bytes(&seed);
    let public = private.verifying_key();
    Ok((private, public))
}

struct PendingKey {
    dir: OwnedFd,
    temp_name: OsString,
    name: OsString,
    // Keep the original inode alive until both publications finish.
    file: File,
    temp_exists: bool,
}

impl Drop for PendingKey {
    fn drop(&mut self) {
        if self.temp_exists {
            let _ = self.unlink_if_ours(&self.temp_name);
        }
    }
}

impl PendingKey {
    fn prepare(path: &Path, data: &[u8], mode: Mode) -> Result<Self, AuthStubError> {
        let (dir, name) = parent_dir(path)?;
        // Existing files, directories, and symlinks all fail closed. Publication
        // repeats this check atomically via linkat without following the target.
        match rustix::fs::statat(&dir, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            _ => return Err(AuthStubError::InvalidKey),
        }
        let mut random = [0u8; 16];
        OsRng.try_fill_bytes(&mut random).map_err(invalid_key)?;
        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let temp_name = OsString::from(format!(".lease-key-{suffix}"));
        let fd = openat(
            &dir,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )
        .map_err(invalid_key)?;
        let mut pending = Self {
            dir,
            temp_name,
            name,
            file: File::from(fd),
            temp_exists: true,
        };
        rustix::fs::fchmod(&pending.file, mode).map_err(invalid_key)?;
        pending.file.write_all(data).map_err(invalid_key)?;
        pending.file.sync_all().map_err(invalid_key)?;
        Ok(pending)
    }

    fn same_target(&self, other: &Self) -> Result<bool, AuthStubError> {
        if self.name != other.name {
            return Ok(false);
        }
        let s1 = fstat(&self.dir).map_err(invalid_key)?;
        let s2 = fstat(&other.dir).map_err(invalid_key)?;
        Ok(s1.st_dev == s2.st_dev && s1.st_ino == s2.st_ino)
    }

    fn unlink_if_ours(&self, name: &OsString) -> Result<(), AuthStubError> {
        let original = fstat(&self.file).map_err(invalid_key)?;
        let current =
            rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(invalid_key)?;
        if current.st_dev != original.st_dev || current.st_ino != original.st_ino {
            return Err(AuthStubError::InvalidKey);
        }
        unlinkat(&self.dir, name, AtFlags::empty()).map_err(invalid_key)
    }

    fn rollback(&self) -> Result<(), AuthStubError> {
        self.unlink_if_ours(&self.name)?;
        fsync(&self.dir).map_err(invalid_key)
    }

    fn publish(&mut self) -> Result<(), AuthStubError> {
        linkat(
            &self.dir,
            &self.temp_name,
            &self.dir,
            &self.name,
            AtFlags::empty(),
        )
        .map_err(invalid_key)?;
        if self.unlink_if_ours(&self.temp_name).is_err() {
            self.rollback()?;
            return Err(AuthStubError::InvalidKey);
        }
        self.temp_exists = false;
        if fsync(&self.dir).is_err() {
            self.rollback()?;
            return Err(AuthStubError::InvalidKey);
        }
        Ok(())
    }
}

/// Write PKCS#8 private (0600) and SPKI public (0644) PEM files. Each file is
/// published atomically from a synced sibling file followed by parent dir `fsync`.
/// Existing paths (including symlinks) and aliased paths are refused fail-closed.
pub fn write_ed25519_keypair_pem(
    private_path: impl AsRef<Path>,
    public_path: impl AsRef<Path>,
    private: &SigningKey,
) -> Result<(), AuthStubError> {
    let private_path = private_path.as_ref();
    let public_path = public_path.as_ref();
    if private_path == public_path {
        return Err(AuthStubError::InvalidKey);
    }
    let private_pem = private
        .to_pkcs8_pem(Default::default())
        .map_err(invalid_key)?;
    let public_pem = private
        .verifying_key()
        .to_public_key_pem(Default::default())
        .map_err(invalid_key)?;
    let mut pending_private = PendingKey::prepare(
        private_path,
        private_pem.as_bytes(),
        Mode::RUSR | Mode::WUSR,
    )?;
    let mut pending_public = PendingKey::prepare(
        public_path,
        public_pem.as_bytes(),
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
    )?;
    if pending_private.same_target(&pending_public)? {
        return Err(AuthStubError::InvalidKey);
    }
    publish_pair(&mut pending_private, &mut pending_public)
}

fn publish_pair(private: &mut PendingKey, public: &mut PendingKey) -> Result<(), AuthStubError> {
    private.publish()?;
    if let Err(error) = public.publish() {
        private.rollback()?;
        return Err(error);
    }
    Ok(())
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn public_collision_rolls_back_only_our_private_key() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let private_path = dir.path().join("private");
        let public_path = dir.path().join("public");
        {
            let mut private = PendingKey::prepare(&private_path, b"private", Mode::RUSR)?;
            let mut public = PendingKey::prepare(&public_path, b"public", Mode::RUSR)?;
            fs::write(&public_path, b"occupied")?;
            assert_eq!(
                publish_pair(&mut private, &mut public),
                Err(AuthStubError::InvalidKey)
            );
        }
        assert!(!private_path.try_exists()?);
        assert_eq!(fs::read(&public_path)?, b"occupied");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);

        let mut private = PendingKey::prepare(&private_path, b"private", Mode::RUSR)?;
        private.publish()?;
        fs::remove_file(&private_path)?;
        fs::write(&private_path, b"replacement")?;
        assert_eq!(private.rollback(), Err(AuthStubError::InvalidKey));
        assert_eq!(fs::read(&private_path)?, b"replacement");
        Ok(())
    }
}
