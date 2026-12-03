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
            && owned_socket(&meta, self.socket_meta.uid())
        {
            let _ = fs::remove_file(&self.path);
        }
        // Keep the lock inode: unlinking it can let two processes lock different files.
    }
}

pub async fn bind(path: &Path) -> io::Result<BoundUnixServer> {
    let uid = nix::unistd::geteuid().as_raw();
    let parent = path.parent().ok_or_else(|| denied("unsafe_state_path"))?;
    ensure_private_directory(parent, uid)?;
    #[cfg(target_os = "macos")]
    let capacity = 104;
    #[cfg(not(target_os = "macos"))]
    let capacity = 108;
    if path.as_os_str().len() >= capacity {
        return Err(denied("socket_path_too_long"));
    }
    let lock_path = path.with_extension("lock");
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
    if !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || !same_file(&meta, &named_meta)
    {
        return Err(denied("unsafe_state_path"));
    }
    lock.try_lock().map_err(|_| denied("instance_running"))?;
    match fs::symlink_metadata(path) {
        Ok(original) => {
            if !owned_socket(&original, uid) {
                return Err(denied("unsafe_state_path"));
            }
            match tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await {
                Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                _ => return Err(denied("socket_stale_uncertain")),
            }
            let current = fs::symlink_metadata(path)?;
            if !same_file(&original, &current) || !owned_socket(&current, uid) {
                return Err(denied("socket_stale_uncertain"));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    let socket_meta = fs::symlink_metadata(path)?;
    let ownership = SocketOwnership {
        path: path.to_owned(),
        socket_meta,
        _lock: lock,
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let current = fs::symlink_metadata(path)?;
    if !same_file(&current, &ownership.socket_meta) || !owned_socket(&current, uid) {
        return Err(denied("unsafe_state_path"));
    }
    Ok(BoundUnixServer {
        listener,
        ownership,
    })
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
        let (response, malformed) = protocol.handle_authenticated_json(&bytes, "", false);
        write_json(reader.get_mut(), &response, &cancel).await?;
        if response.state == "queued"
            && matches!(response.op.as_str(), "lease.acquire" | "lease.wait")
        {
            let id = response.request_id.as_deref().unwrap_or("");
            let wait = protocol.wait_for_terminal(id, &cancel);
            // fill_buf retains a pipelined frame; ordinary disconnected waiters release
            // their event subscription immediately, without cancelling the reservation.
            let disconnected = async {
                match reader.fill_buf().await {
                    Ok([]) | Err(_) => {}
                    Ok(_) => std::future::pending::<()>().await,
                }
            };
            let event = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                event = wait => event,
                _ = disconnected => return Ok(()),
            };
            match event {
                Ok(event) => match terminal_wire_event(protocol.store.as_ref(), event) {
                    Ok(event) => write_json(reader.get_mut(), &event, &cancel).await?,
                    Err(code) => {
                        write_json(reader.get_mut(), &refusal(&response.op, id, code), &cancel)
                            .await?
                    }
                },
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
    let outcome = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => { workers.spawn(serve_connection(stream, protocol.clone(), uid, cancel.child_token())); },
                Err(e) => break Err(e),
            },
            Some(_) = workers.join_next(), if !workers.is_empty() => {},
        }
    };
    cancel.cancel();
    while workers.join_next().await.is_some() {}
    outcome
}
