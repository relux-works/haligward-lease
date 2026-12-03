//! Bounded key loading and atomic, create-only PEM publication on Unix.
use ed25519_dalek::{
    SigningKey, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
};
use rand_core::{OsRng, RngCore};
use rustix::fs::{AtFlags, Mode, OFlags, linkat, open, openat, unlinkat};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    os::fd::OwnedFd,
    path::{Component, Path},
};
use zeroize::Zeroizing;

use crate::{AuthStubError, MIN_HMAC_SECRET_BYTES, validate_key_id};

pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

fn invalid_key<T>(_: T) -> AuthStubError {
    AuthStubError::InvalidKey
}

// Walk through directory FDs with NOFOLLOW at each step, so neither a final
// symlink nor a symlinked ancestor can redirect key IO. Retaining the directory
// descriptor also prevents path replacement between checking and publication.
fn parent_dir(path: &Path) -> Result<(OwnedFd, OsString), AuthStubError> {
    let mut components: Vec<_> = path.components().collect();
    let name = match components.pop() {
        Some(Component::Normal(name)) => name.to_owned(),
        _ => return Err(AuthStubError::InvalidKey),
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = open(
        if path.is_absolute() { "/" } else { "." },
        flags,
        Mode::empty(),
    )
    .map_err(invalid_key)?;
    for component in components {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                dir = openat(&dir, name, flags, Mode::empty()).map_err(invalid_key)?;
            }
            _ => return Err(AuthStubError::InvalidKey),
        }
    }
    Ok((dir, name))
}

fn read_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, AuthStubError> {
    let (dir, name) = parent_dir(path)?;
    let fd = openat(
        &dir,
        &name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(invalid_key)?;
    let file = File::from(fd);
    if !file.metadata().map_err(invalid_key)?.is_file() {
        return Err(AuthStubError::InvalidKey);
    }
    let mut data = Zeroizing::new(Vec::new());
    file.take((MAX_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(invalid_key)?;
    if data.len() > MAX_KEY_FILE_BYTES {
        return Err(AuthStubError::InvalidKey);
    }
    Ok(data)
}

/// Trim only trailing CR/LF. Leading/interior whitespace remains key material;
/// an entirely whitespace secret is always refused.
pub fn load_hmac_secret_file(path: impl AsRef<Path>) -> Result<Zeroizing<Vec<u8>>, AuthStubError> {
    let mut data = read_key_file(path.as_ref())?;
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
    let data = read_key_file(path.as_ref())?;
    SigningKey::from_pkcs8_pem(pem_text(&data, "PRIVATE KEY")?).map_err(invalid_key)
}

pub fn load_ed25519_public_key_pem(path: impl AsRef<Path>) -> Result<VerifyingKey, AuthStubError> {
    let data = read_key_file(path.as_ref())?;
    VerifyingKey::from_public_key_pem(pem_text(&data, "PUBLIC KEY")?).map_err(invalid_key)
}

/// Go-compatible `kid=path` / bare-path loader. The empty map key represents
/// the kidless default key; pass it separately to `MultiKeyJwsVerifier::new`.
pub fn load_ed25519_public_key_map(
    entries: &[String],
) -> Result<BTreeMap<String, VerifyingKey>, AuthStubError> {
    if entries.is_empty() {
        return Err(AuthStubError::InvalidKey);
    }
    let mut keys = BTreeMap::new();
    for entry in entries {
        let (kid, path) = match entry.split_once('=') {
            Some((kid, path)) if validate_key_id(kid) => (kid, path),
            _ => ("", entry.as_str()),
        };
        if keys.contains_key(kid) {
            return Err(AuthStubError::InvalidKey);
        }
        keys.insert(kid.to_owned(), load_ed25519_public_key_pem(path)?);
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
}

impl Drop for PendingKey {
    fn drop(&mut self) {
        let _ = unlinkat(&self.dir, &self.temp_name, AtFlags::empty());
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
        let pending = Self {
            dir,
            temp_name,
            name,
        };
        rustix::fs::fchmod(&fd, mode).map_err(invalid_key)?;
        let mut file = File::from(fd);
        file.write_all(data).map_err(invalid_key)?;
        file.sync_all().map_err(invalid_key)?;
        Ok(pending)
    }

    fn publish(&self) -> Result<(), AuthStubError> {
        linkat(
            &self.dir,
            &self.temp_name,
            &self.dir,
            &self.name,
            AtFlags::empty(),
        )
        .map_err(invalid_key)?;
        Ok(())
    }
}

/// Write PKCS#8 private (0600) and SPKI public (0644) PEM files. Each file is
/// published atomically from a synced sibling file. Existing paths (including
/// symlinks) are refused. The two paths are not a filesystem transaction: a
/// publication failure can leave the private file present; it is never deleted
/// on failure, avoiding deletion of another writer's replacement.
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
    let pending_private = PendingKey::prepare(
        private_path,
        private_pem.as_bytes(),
        Mode::RUSR | Mode::WUSR,
    )?;
    let pending_public = PendingKey::prepare(
        public_path,
        public_pem.as_bytes(),
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
    )?;
    pending_private.publish()?;
    pending_public.publish()?;
    Ok(())
}
