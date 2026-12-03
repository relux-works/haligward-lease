//! Delivery of eviction notices to configured hooks.
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::timeout;

use crate::config::{DEFAULT_HOOK_TIMEOUT, ServerConfig};
use crate::store_api::{LeaseStore, PendingEvictionJob};

/// Deliver the current pending batch and persist each outcome.
pub async fn deliver_pending_evictions<S: LeaseStore + ?Sized>(store: &S, config: &ServerConfig) {
    let Ok(jobs) = store.pending_eviction_jobs() else {
        return;
    };
    for job in jobs {
        let (attempts, result) = deliver(&job, config).await;
        let (status, code) = match result {
            Ok(()) => ("delivered", None),
            Err(code) => ("failed", Some(code)),
        };
        let _ = store.record_eviction_result(job.id, status, attempts, code);
    }
}

async fn deliver(
    job: &PendingEvictionJob,
    config: &ServerConfig,
) -> (i64, Result<(), &'static str>) {
    let Ok(payload) = serde_json::to_vec(&job.notice) else {
        return (1, Err("invalid_request"));
    };
    let duration = if config.hook_timeout.is_zero() {
        DEFAULT_HOOK_TIMEOUT
    } else {
        config.hook_timeout
    };
    match job.channel.as_str() {
        "webhook" => webhook(job, config, &payload, duration).await,
        "sanctuary_holder" | "sanctuary_supervisor" => {
            if let Some(notifier) = &config.sanctuary_notifier {
                let notifier = notifier.clone();
                let target = job.target.clone();
                let notice = job.notice.clone();
                let prompt = String::from_utf8_lossy(&payload).into_owned();
                let result = timeout(
                    duration,
                    tokio::task::spawn_blocking(move || notifier.notify(&target, &notice, &prompt)),
                )
                .await;
                return (
                    1,
                    match result {
                        Ok(Ok(Ok(()))) => Ok(()),
                        Err(_) => Err("timeout"),
                        _ => Err("exec_failed"),
                    },
                );
            }
            let binary = config
                .sanctuary_bin
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    find_binary("haligward-sanctuary").or_else(|| find_binary("archon-sanctuary"))
                });
            let Some(binary) = binary else {
                return (1, Err("unconfigured"));
            };
            let binary = if Path::new(&binary).is_absolute() {
                Some(binary)
            } else {
                find_binary(&binary)
            };
            let Some(binary) = binary else {
                return (1, Err("unconfigured"));
            };
            let prompt = String::from_utf8_lossy(&payload);
            let mut command = Command::new(binary);
            command.args([
                "enqueue",
                "--execution",
                &job.target,
                "--id",
                &format!("{}-{}", job.notice.lease_id, job.channel),
                "--ref",
                &job.notice.lease_id,
                "--prompt",
                &prompt,
            ]);
            (1, run_command(command, None, duration).await)
        }
        "callback" => {
            let Some(argv) = config.callbacks.get(&job.target) else {
                return (1, Err("unconfigured"));
            };
            let Some((program, args)) = argv.split_first() else {
                return (1, Err("unconfigured"));
            };
            if !Path::new(program).is_absolute() || argv.iter().any(|arg| arg.contains('\0')) {
                return (1, Err("unconfigured"));
            }
            let mut command = Command::new(program);
            command.args(args);
            (1, run_command(command, Some(&payload), duration).await)
        }
        _ => (1, Err("unconfigured")),
    }
}

async fn webhook(
    job: &PendingEvictionJob,
    config: &ServerConfig,
    payload: &[u8],
    duration: Duration,
) -> (i64, Result<(), &'static str>) {
    let client = config.http_client.clone().unwrap_or_default();
    for attempt in 1..=2 {
        let mut request = client
            .post(&job.target)
            .timeout(duration)
            .header("Content-Type", "application/json")
            .header("X-Haligward-Lease-Event", &job.notice.event)
            .header("X-Archon-Lease-Event", &job.notice.event)
            .body(payload.to_vec());
        if let Some(secret) = config
            .webhook_secret
            .as_ref()
            .filter(|secret| !secret.is_empty())
        {
            let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
                return (attempt, Err("unconfigured"));
            };
            mac.update(payload);
            let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
            request = request
                .header("X-Haligward-Lease-Signature", &signature)
                .header("X-Archon-Lease-Signature", signature);
        }
        match request.send().await {
            Ok(response) if response.status().is_success() => return (attempt, Ok(())),
            Ok(response) if response.status().is_server_error() && attempt == 1 => continue,
            Ok(_) => return (attempt, Err("http_status")),
            Err(error) if error.is_timeout() => return (attempt, Err("timeout")),
            Err(_) if attempt == 1 => continue,
            Err(_) => return (attempt, Err("connect_failed")),
        }
    }
    (2, Err("connect_failed"))
}

fn find_binary(name: &str) -> Option<String> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|candidate| {
                candidate
                    .metadata()
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
            .map(|candidate| candidate.to_string_lossy().into_owned())
    })
}

async fn run_command(
    mut command: Command,
    payload: Option<&[u8]>,
    duration: Duration,
) -> Result<(), &'static str> {
    command
        .kill_on_drop(true)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if payload.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = command.spawn().map_err(|_| "exec_failed")?;
    let operation = async {
        if let Some(bytes) = payload {
            let mut stdin = child.stdin.take().ok_or("exec_failed")?;
            stdin.write_all(bytes).await.map_err(|_| "exec_failed")?;
            drop(stdin);
        }
        let status = child.wait().await.map_err(|_| "exec_failed")?;
        if status.success() {
            Ok(())
        } else {
            Err("exec_failed")
        }
    };
    timeout(duration, operation).await.map_err(|_| "timeout")?
}
