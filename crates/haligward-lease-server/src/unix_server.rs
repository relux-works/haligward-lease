//! Private Unix JSON-Lines transport and instance ownership.
#![forbid(unsafe_code)]

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use haligward_lease_wire::MAX_FRAME_BYTES;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::protocol::{Protocol, refusal, terminal_wire_event};
use crate::store_api::LeaseStore;

fn denied(code: &str) -> io::Error {
    io::Error::other(code)
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn owned_socket(meta: &Metadata, uid: u32) -> bool {
    meta.file_type().is_socket() && meta.uid() == uid && meta.mode() & 0o7777 == 0o600
}

/// Tests can exercise the same check with an explicit expected UID.
pub fn check_peer_uid(stream: &UnixStream, owner_uid: u32) -> io::Result<()> {
    if stream.peer_cred()?.uid() == owner_uid {
        Ok(())
    } else {
        Err(denied("permissions_invalid"))
    }
}

pub fn ensure_private_directory(path: &Path, uid: u32) -> io::Result<()> {
    // Inspect all components; macOS /tmp and /var aliases are canonicalized by callers.
    let parent = path.parent().ok_or_else(|| denied("unsafe_state_path"))?;
    let canonical_parent = fs::canonicalize(parent)?;
    if canonical_parent != parent {
        return Err(denied("unsafe_state_path"));
    }
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path)?
        }
        Err(e) => return Err(e),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != uid {
        return Err(denied("unsafe_state_path"));
    }
    if meta.mode() & 0o7777 != 0o700 {
        return Err(denied("permissions_invalid"));
    }
    Ok(())
}

pub struct BoundUnixServer {
    pub listener: UnixListener,
    pub ownership: SocketOwnership,
}

/// Owns the lock until the listening socket and its workers have stopped.
pub struct SocketOwnership {
    path: PathBuf,
    socket_meta: Metadata,
    _lock: File,
}

impl Drop for SocketOwnership {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && same_file(&meta, &self.socket_meta)
            && meta.file_type().is_socket()
            && meta.uid() == self.socket_meta.uid()
        {
            let _ = fs::remove_file(&self.path);
        }
        // Keep the lock inode: unlinking it can let two processes lock different files.
    }
}

/// Validate without creating any directories or lock files.
pub fn validate_paths(path: &Path, state_dir: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let capacity = 104;
    #[cfg(not(target_os = "macos"))]
    let capacity = 108;
    if path.as_os_str().len() >= capacity {
        return Err(denied("socket_path_too_long"));
    }
    for candidate in [
        state_dir,
        path.parent().ok_or_else(|| denied("unsafe_state_path"))?,
    ] {
        if !candidate.is_absolute()
            || candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(denied("unsafe_state_path"));
        }
        for ancestor in candidate.ancestors() {
            match fs::symlink_metadata(ancestor) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                    return Err(denied("unsafe_state_path"));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(denied("unsafe_state_path")),
            }
        }
    }
    Ok(())
}

struct StaleBackup {
    path: PathBuf,
    backup: PathBuf,
}
impl Drop for StaleBackup {
    fn drop(&mut self) {
        // Restore the old inode only if no replacement exists. Keep the backup if restoration fails.
        if self.path.symlink_metadata().is_err() && fs::hard_link(&self.backup, &self.path).is_err()
        {
            return;
        }
        let _ = fs::remove_file(&self.backup);
    }
}

fn backup_stale(
    path: &Path,
    original: &Metadata,
    unlink: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<StaleBackup> {
    let parent = path
        .parent()
        .ok_or_else(|| denied("socket_stale_uncertain"))?;
    let backup = parent.join(format!(
        ".stale-{}",
        hex::encode(rand::random::<[u8; 16]>())
    ));
    fs::hard_link(path, &backup).map_err(|_| denied("socket_stale_uncertain"))?;
    let guard = StaleBackup {
        path: path.to_owned(),
        backup,
    };
    if !same_file(
        original,
        &fs::symlink_metadata(&guard.backup).map_err(|_| denied("socket_stale_uncertain"))?,
    ) {
        return Err(denied("socket_stale_uncertain"));
    }
    unlink(path).map_err(|_| denied("socket_stale_uncertain"))?;
    Ok(guard)
}

/// Holds `service.lock` and any backed-up proven-stale socket inode until the
/// store opens and the new Unix listener is successfully bound and `chmod 0600`.
/// Dropping before `finish_bind` restores the original stale socket inode.
pub struct PreparedUnixBind {
    path: PathBuf,
    uid: u32,
    lock: File,
    stale_backup: Option<StaleBackup>,
}

impl PreparedUnixBind {
    pub fn finish_bind(self) -> io::Result<BoundUnixServer> {
        self.finish_bind_with_permissions(|path| {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        })
    }

    fn finish_bind_with_permissions(
        self,
        set_permissions: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<BoundUnixServer> {
        let PreparedUnixBind {
            path,
            uid,
            lock,
            stale_backup,
        } = self;
        let listener = UnixListener::bind(&path)?;
        let socket_meta = fs::symlink_metadata(&path)?;
        let ownership = SocketOwnership {
            path: path.clone(),
            socket_meta,
            _lock: lock,
        };
        set_permissions(&path)?;
        let current = fs::symlink_metadata(&path)?;
        if !same_file(&current, &ownership.socket_meta) || !owned_socket(&current, uid) {
            return Err(denied("unsafe_state_path"));
        }
        drop(stale_backup);
        Ok(BoundUnixServer {
            listener,
            ownership,
        })
    }
}

pub async fn prepare_bind(path: &Path, state_dir: &Path) -> io::Result<PreparedUnixBind> {
    validate_paths(path, state_dir)?;
    let uid = nix::unistd::geteuid().as_raw();
    let parent = path.parent().ok_or_else(|| denied("unsafe_state_path"))?;
    ensure_private_directory(state_dir, uid)?;
    ensure_private_directory(parent, uid)?;
    let lock_path = state_dir.join("service.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&lock_path)?;
    let meta = lock.metadata()?;
    let named_meta = fs::symlink_metadata(&lock_path)?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || !same_file(&meta, &named_meta) {
        return Err(denied("unsafe_state_path"));
    }
    if meta.mode() & 0o7777 != 0o600 {
        return Err(denied("permissions_invalid"));
    }
    lock.try_lock().map_err(|_| denied("instance_running"))?;
    let mut stale_backup = None;
    match fs::symlink_metadata(path) {
        Ok(original) => {
            if !original.file_type().is_socket() || original.uid() != uid {
                return Err(denied("unsafe_state_path"));
            }
            if original.mode() & 0o7777 != 0o600 {
                return Err(denied("permissions_invalid"));
            }
            match tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await {
                Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                _ => return Err(denied("socket_stale_uncertain")),
            }
            let current =
                fs::symlink_metadata(path).map_err(|_| denied("socket_stale_uncertain"))?;
            if !same_file(&original, &current) || !owned_socket(&current, uid) {
                return Err(denied("socket_stale_uncertain"));
            }
            stale_backup = Some(backup_stale(path, &original, |path| fs::remove_file(path))?);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(PreparedUnixBind {
        path: path.to_owned(),
        uid,
        lock,
        stale_backup,
    })
}

pub async fn bind(path: &Path, state_dir: &Path) -> io::Result<BoundUnixServer> {
    prepare_bind(path, state_dir).await?.finish_bind()
}

#[cfg(test)]
async fn bind_with_permissions(
    path: &Path,
    state_dir: &Path,
    set_permissions: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<BoundUnixServer> {
    prepare_bind(path, state_dir)
        .await?
        .finish_bind_with_permissions(set_permissions)
}

async fn write_json(
    stream: &mut UnixStream,
    value: &impl Serialize,
    cancel: &CancellationToken,
) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    bytes.push(b'\n');
    tokio::select! { biased; _ = cancel.cancelled() => Err(denied("daemon_unavailable")), result = stream.write_all(&bytes) => result }
}

enum Frame {
    Complete(Vec<u8>),
    TooLarge,
    Incomplete,
    Eof,
}

async fn read_frame(reader: &mut BufReader<UnixStream>) -> io::Result<Frame> {
    let mut frame = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(if frame.is_empty() {
                Frame::Eof
            } else {
                Frame::Incomplete
            });
        }
        if let Some(end) = chunk.iter().position(|b| *b == b'\n') {
            frame.extend_from_slice(&chunk[..end]);
            reader.consume(end + 1);
            if frame.last() == Some(&b'\r') {
                frame.pop();
            }
            return Ok(if frame.len() > MAX_FRAME_BYTES {
                Frame::TooLarge
            } else {
                Frame::Complete(frame)
            });
        }
        if frame.len() + chunk.len() > MAX_FRAME_BYTES + 1 {
            return Ok(Frame::TooLarge);
        }
        let size = chunk.len();
        frame.extend_from_slice(chunk);
        reader.consume(size);
        if frame.len() > MAX_FRAME_BYTES && frame.last() != Some(&b'\r') {
            return Ok(Frame::TooLarge);
        }
    }
}

pub async fn serve_connection<S: LeaseStore>(
    stream: UnixStream,
    protocol: Arc<Protocol<S>>,
    owner_uid: u32,
    cancel: CancellationToken,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    if check_peer_uid(reader.get_ref(), owner_uid).is_err() {
        write_json(
            reader.get_mut(),
            &refusal("protocol", "", "permissions_invalid"),
            &cancel,
        )
        .await?;
        return Ok(());
    }
    loop {
        let frame = tokio::select! { biased; _ = cancel.cancelled() => return Ok(()), frame = read_frame(&mut reader) => frame? };
        let bytes = match frame {
            Frame::Complete(bytes) => bytes,
            Frame::Eof => return Ok(()),
            Frame::TooLarge | Frame::Incomplete => {
                let code = if matches!(frame, Frame::TooLarge) {
                    "frame_too_large"
                } else {
                    "invalid_json"
                };
                write_json(reader.get_mut(), &refusal("protocol", "", code), &cancel).await?;
                return Ok(());
            }
        };
        let worker_protocol = protocol.clone();
        let (response, malformed) = tokio::task::spawn_blocking(move || {
            worker_protocol.handle_authenticated_json(&bytes, "", false)
        })
        .await
        .map_err(io::Error::other)?;
        write_json(reader.get_mut(), &response, &cancel).await?;
        if response.state == "queued"
            && matches!(response.op.as_str(), "lease.acquire" | "lease.wait")
        {
            let id = response.request_id.as_deref().unwrap_or("");
            let wait = protocol.wait_for_terminal(id, &cancel);
            // A clean read-half EOF also occurs for SHUT_WR: the peer can still read its result.
            let event = wait.await;
            match event {
                Ok(event) => {
                    let outcome = {
                        let store = protocol.store.clone();
                        tokio::task::spawn_blocking(move || {
                            terminal_wire_event(store.as_ref(), event)
                        })
                        .await
                        .map_err(io::Error::other)?
                    };
                    match outcome {
                        Ok(event) => write_json(reader.get_mut(), &event, &cancel).await?,
                        Err(code) => {
                            write_json(reader.get_mut(), &refusal(&response.op, id, code), &cancel)
                                .await?
                        }
                    }
                }
                Err(code) => {
                    write_json(reader.get_mut(), &refusal(&response.op, id, code), &cancel).await?
                }
            }
        }
        if malformed {
            return Ok(());
        }
    }
}

pub async fn serve<S: LeaseStore>(
    listener: UnixListener,
    protocol: Arc<Protocol<S>>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let uid = nix::unistd::geteuid().as_raw();
    let mut workers = JoinSet::new();
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let outcome = loop {
        while workers.try_join_next().is_some() {}
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    if let Ok(permit) = permits.clone().try_acquire_owned() {
                        let protocol = protocol.clone(); let cancel = cancel.child_token();
                        workers.spawn(async move { let _permit = permit; serve_connection(stream, protocol, uid, cancel).await });
                    }
                },
                Err(e) if transient_accept_error(&e) => {
                    tokio::select! { _ = cancel.cancelled() => break Ok(()), _ = tokio::time::sleep(Duration::from_millis(25)) => {} }
                },
                Err(e) => break Err(e),
            },
            Some(_) = workers.join_next(), if !workers.is_empty() => {},
        }
    };
    cancel.cancel();
    while workers.join_next().await.is_some() {}
    outcome
}

/// Bound admitted connections, including idle and waiting clients.
pub const MAX_CONNECTIONS: usize = 32;
pub fn transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    ) || matches!(
        error.raw_os_error(),
        Some(nix::libc::EMFILE | nix::libc::ENFILE)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    fn root() -> Result<tempfile::TempDir, io::Error> {
        let dir = tempfile::TempDir::new()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        Ok(dir)
    }

    #[tokio::test]
    async fn failed_chmod_removes_new_socket_and_restores_stale_inode() -> TestResult {
        let dir = root()?;
        let state = dir.path().canonicalize()?;
        let socket = state.join("service.sock");
        let failed =
            bind_with_permissions(&socket, &state, |_| Err(denied("permissions_invalid"))).await;
        assert_eq!(
            failed.err().map(|e| e.to_string()).as_deref(),
            Some("permissions_invalid")
        );
        assert!(!socket.exists());
        let listener = UnixListener::bind(&socket)?;
        drop(listener);
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        let original = fs::symlink_metadata(&socket)?;
        let failed =
            bind_with_permissions(&socket, &state, |_| Err(denied("permissions_invalid"))).await;
        assert!(failed.is_err());
        assert!(same_file(&original, &fs::symlink_metadata(&socket)?));
        let bound = bind(&socket, &state).await?;
        assert!(!same_file(&original, &fs::symlink_metadata(&socket)?));
        drop(bound);
        assert!(!socket.exists());
        Ok(())
    }

    #[tokio::test]
    async fn failed_stale_unlink_preserves_original_and_returns_uncertain() -> TestResult {
        let dir = root()?;
        let state = dir.path().canonicalize()?;
        let socket = state.join("service.sock");
        let listener = UnixListener::bind(&socket)?;
        drop(listener);
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        let original = fs::symlink_metadata(&socket)?;
        for remove_first in [false, true] {
            let failed = backup_stale(&socket, &original, |path| {
                if remove_first {
                    fs::remove_file(path)?;
                }
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            });
            assert_eq!(
                failed.err().map(|e| e.to_string()).as_deref(),
                Some("socket_stale_uncertain")
            );
            assert!(same_file(&original, &fs::symlink_metadata(&socket)?));
            assert_eq!(fs::read_dir(&state)?.count(), 1);
        }
        let guard = backup_stale(&socket, &original, |path| fs::remove_file(path))?;
        assert!(!socket.exists());
        drop(guard);
        assert!(same_file(&original, &fs::symlink_metadata(&socket)?));
        Ok(())
    }
}
