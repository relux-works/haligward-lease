//! Private Unix JSON-Lines transport and instance ownership.
#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use haligward_lease_wire::MAX_FRAME_BYTES;
use rustix::fs::{self as unix, AtFlags, FileType, Mode, OFlags, Stat};
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::fs_safe::{self, PRIVATE, same_file, stat_at};
use crate::protocol::{Protocol, refusal, terminal_wire_event};
use crate::server::{blocking_pool, request_blocking, wait_for_terminal};
use crate::store_api::LeaseStore;

fn denied(code: &str) -> io::Error {
    io::Error::other(code)
}

fn owned_socket(meta: &Stat, uid: u32) -> bool {
    FileType::from_raw_mode(meta.st_mode) == FileType::Socket
        && meta.st_uid == uid
        && Mode::from_raw_mode(meta.st_mode) == PRIVATE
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
    fs_safe::ensure_private_dir(path, uid).map(|_| ())
}

struct SocketPath {
    parent: File,
    name: OsString,
}

impl SocketPath {
    fn stat(&self) -> io::Result<Stat> {
        stat_at(&self.parent, &self.name)
    }

    fn unlink(&self) -> io::Result<()> {
        Ok(unix::unlinkat(&self.parent, &self.name, AtFlags::empty())?)
    }

    #[cfg(not(target_os = "linux"))]
    fn set_private(&self) -> io::Result<()> {
        Ok(unix::chmodat(
            &self.parent,
            &self.name,
            PRIVATE,
            AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }

    #[cfg(target_os = "linux")]
    fn set_private(&self) -> io::Result<()> {
        // Linux chmodat lacks no-follow support in rustix. Pin the socket
        // itself with O_PATH before changing the mode through its descriptor.
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        let fd = unix::openat(
            &self.parent,
            &self.name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if FileType::from_raw_mode(unix::fstat(&fd)?.st_mode) != FileType::Socket {
            return Err(denied("unsafe_state_path"));
        }
        std::fs::set_permissions(
            format!("/proc/self/fd/{}", fd.as_raw_fd()),
            std::fs::Permissions::from_mode(0o600),
        )
    }
}

pub struct BoundUnixServer {
    pub listener: UnixListener,
    pub ownership: SocketOwnership,
}

/// Owns the lock until the listening socket and its workers have stopped.
pub struct SocketOwnership {
    socket: Arc<SocketPath>,
    socket_meta: Stat,
    _lock: File,
}

impl Drop for SocketOwnership {
    fn drop(&mut self) {
        if let Ok(meta) = self.socket.stat()
            && same_file(&meta, &self.socket_meta)
            && FileType::from_raw_mode(meta.st_mode) == FileType::Socket
            && meta.st_uid == self.socket_meta.st_uid
        {
            let _ = self.socket.unlink();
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
        match fs_safe::open_dir_no_symlinks(candidate) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(denied("unsafe_state_path")),
        }
    }
    Ok(())
}

struct StaleBackup {
    socket: Arc<SocketPath>,
    backup: String,
}
impl Drop for StaleBackup {
    fn drop(&mut self) {
        // linkat never replaces a new socket. Keep the backup on any other error.
        let dir = &self.socket.parent;
        match unix::linkat(dir, &self.backup, dir, &self.socket.name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {
                let _ = unix::unlinkat(dir, &self.backup, AtFlags::empty());
            }
            Err(_) => {}
        }
    }
}

fn backup_stale(
    socket: &Arc<SocketPath>,
    original: &Stat,
    unlink: impl FnOnce(&SocketPath) -> io::Result<()>,
) -> io::Result<StaleBackup> {
    let uncertain = |_| denied("socket_stale_uncertain");
    let backup = format!(".stale-{}", hex::encode(rand::random::<[u8; 16]>()));
    let dir = &socket.parent;
    unix::linkat(dir, &socket.name, dir, &backup, AtFlags::empty())
        .map_err(|_| denied("socket_stale_uncertain"))?;
    let guard = StaleBackup {
        socket: socket.clone(),
        backup,
    };
    let saved = stat_at(dir, OsStr::new(&guard.backup)).map_err(uncertain)?;
    if !same_file(original, &saved) || !same_file(original, &socket.stat().map_err(uncertain)?) {
        return Err(denied("socket_stale_uncertain"));
    }
    unlink(socket).map_err(uncertain)?;
    Ok(guard)
}

/// Holds `service.lock` and any backed-up proven-stale socket inode until the
/// store opens and the new Unix listener is successfully bound and `chmod 0600`.
/// Dropping before `finish_bind` restores the original stale socket inode.
pub struct PreparedUnixBind {
    path: PathBuf,
    socket: Arc<SocketPath>,
    uid: u32,
    lock: File,
    stale_backup: Option<StaleBackup>,
}

impl PreparedUnixBind {
    pub fn finish_bind(self) -> io::Result<BoundUnixServer> {
        self.finish_bind_with_permissions(SocketPath::set_private)
    }

    fn finish_bind_with_permissions(
        self,
        set_permissions: impl FnOnce(&SocketPath) -> io::Result<()>,
    ) -> io::Result<BoundUnixServer> {
        let PreparedUnixBind {
            path,
            socket,
            uid,
            lock,
            stale_backup,
        } = self;
        // bind(2) takes a path. Recheck the pinned parent before binding and
        // perform all subsequent inspection and cleanup relative to its fd.
        let (parent, _) = fs_safe::parent_leaf(&path)?;
        if !same_file(
            &unix::fstat(&socket.parent)?,
            &unix::fstat(fs_safe::open_dir_no_symlinks(parent)?)?,
        ) {
            return Err(denied("unsafe_state_path"));
        }
        let listener = UnixListener::bind(&path)?;
        let socket_meta = socket.stat()?;
        if FileType::from_raw_mode(socket_meta.st_mode) != FileType::Socket
            || socket_meta.st_uid != uid
        {
            return Err(denied("unsafe_state_path"));
        }
        let ownership = SocketOwnership {
            socket,
            socket_meta,
            _lock: lock,
        };
        set_permissions(&ownership.socket)?;
        let current = ownership.socket.stat()?;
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
    let (parent, name) = fs_safe::parent_leaf(path)?;
    let state = fs_safe::ensure_private_dir(state_dir, uid)?;
    let socket = Arc::new(SocketPath {
        parent: fs_safe::ensure_private_dir(parent, uid)?,
        name: name.to_owned(),
    });
    let lock_name = OsStr::new("service.lock");
    let flags =
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let lock = File::from(unix::openat(&state, lock_name, flags, PRIVATE)?);
    let meta = unix::fstat(&lock)?;
    fs_safe::check_file_0600(&meta, uid)?;
    if !same_file(&meta, &stat_at(&state, lock_name)?) {
        return Err(denied("unsafe_state_path"));
    }
    lock.try_lock().map_err(|_| denied("instance_running"))?;
    let mut stale_backup = None;
    match socket.stat() {
        Ok(original) => {
            if FileType::from_raw_mode(original.st_mode) != FileType::Socket
                || original.st_uid != uid
            {
                return Err(denied("unsafe_state_path"));
            }
            if Mode::from_raw_mode(original.st_mode) != PRIVATE {
                return Err(denied("permissions_invalid"));
            }
            match tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await {
                Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                _ => return Err(denied("socket_stale_uncertain")),
            }
            let current = socket
                .stat()
                .map_err(|_| denied("socket_stale_uncertain"))?;
            if !same_file(&original, &current) || !owned_socket(&current, uid) {
                return Err(denied("socket_stale_uncertain"));
            }
            stale_backup = Some(backup_stale(&socket, &original, SocketPath::unlink)?);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(PreparedUnixBind {
        path: path.to_owned(),
        socket,
        uid,
        lock,
        stale_backup,
    })
}

pub async fn bind(path: &Path, state_dir: &Path) -> io::Result<BoundUnixServer> {
    prepare_bind(path, state_dir).await?.finish_bind()
}

#[cfg(all(test, not(miri)))]
async fn bind_with_permissions(
    path: &Path,
    state_dir: &Path,
    set_permissions: impl FnOnce(&SocketPath) -> io::Result<()>,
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
    serve_connection_with_permits(stream, protocol, owner_uid, cancel, blocking_pool()).await
}

async fn serve_connection_with_permits<S: LeaseStore>(
    stream: UnixStream,
    protocol: Arc<Protocol<S>>,
    owner_uid: u32,
    cancel: CancellationToken,
    blocking_permits: Arc<tokio::sync::Semaphore>,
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
        // Bound idle peers and partial frames, never a queued lease or its event.
        let frame = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut reader)) => match frame {
                Ok(frame) => frame?,
                Err(_) => return Ok(()),
            },
        };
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
        let (response, malformed) = request_blocking(&blocking_permits, &cancel, move || {
            worker_protocol.handle_authenticated_json(&bytes, "", false)
        })
        .await?;
        write_json(reader.get_mut(), &response, &cancel).await?;
        if response.state == "queued"
            && matches!(response.op.as_str(), "lease.acquire" | "lease.wait")
        {
            let id = response.request_id.as_deref().unwrap_or("");
            let wait = wait_for_terminal(&protocol.store, id, &blocking_permits, &cancel);
            // A clean read-half EOF also occurs for SHUT_WR: the peer can still read its result.
            let event = wait.await;
            match event {
                Ok(event) => {
                    let outcome = {
                        let store = protocol.store.clone();
                        request_blocking(&blocking_permits, &cancel, move || {
                            terminal_wire_event(store.as_ref(), event)
                        })
                        .await?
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
    serve_with_permits(listener, protocol, cancel, blocking_pool()).await
}

pub(crate) async fn serve_with_permits<S: LeaseStore>(
    listener: UnixListener,
    protocol: Arc<Protocol<S>>,
    cancel: CancellationToken,
    blocking_permits: Arc<tokio::sync::Semaphore>,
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
                        let blocking_permits = blocking_permits.clone();
                        workers.spawn(async move {
                            let _permit = permit;
                            serve_connection_with_permits(stream, protocol, uid, cancel, blocking_permits).await
                        });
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

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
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
        let anchored = Arc::new(SocketPath {
            parent: fs_safe::open_dir_no_symlinks(&state)?,
            name: "service.sock".into(),
        });
        let original = anchored.stat()?;
        let failed =
            bind_with_permissions(&socket, &state, |_| Err(denied("permissions_invalid"))).await;
        assert!(failed.is_err());
        assert!(same_file(&original, &anchored.stat()?));
        let bound = bind(&socket, &state).await?;
        assert!(!same_file(&original, &anchored.stat()?));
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
        let anchored = Arc::new(SocketPath {
            parent: fs_safe::open_dir_no_symlinks(&state)?,
            name: "service.sock".into(),
        });
        let original = anchored.stat()?;
        for remove_first in [false, true] {
            let failed = backup_stale(&anchored, &original, |path| {
                if remove_first {
                    path.unlink()?;
                }
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            });
            assert_eq!(
                failed.err().map(|e| e.to_string()).as_deref(),
                Some("socket_stale_uncertain")
            );
            assert!(same_file(&original, &anchored.stat()?));
            assert_eq!(fs::read_dir(&state)?.count(), 1);
        }
        let guard = backup_stale(&anchored, &original, SocketPath::unlink)?;
        assert!(!socket.exists());
        drop(guard);
        assert!(same_file(&original, &anchored.stat()?));
        Ok(())
    }
}
