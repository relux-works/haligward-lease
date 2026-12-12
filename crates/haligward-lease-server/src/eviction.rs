//! Delivery of eviction notices to configured hooks.
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use haligward_lease_wire::refined::{HookName, ShortId, WebhookUrl};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::config::{DEFAULT_HOOK_TIMEOUT, ServerConfig};
use crate::store_api::{LeaseStore, PendingEvictionJob};

/// One dispatcher per store, shared by all polling callers. Database work runs
/// on blocking workers; the eight permits cover delivery and outcome recording.
pub struct EvictionDispatcher<S: LeaseStore + ?Sized> {
    store: Arc<S>,
    config: Arc<ServerConfig>,
    client: reqwest::Client,
    semaphore: Arc<Semaphore>,
    record_failures: Arc<AtomicUsize>,
    in_flight: Mutex<HashSet<i64>>,
    cancellation: CancellationToken,
    tasks: tokio::sync::Mutex<JoinSet<i64>>,
}

impl<S: LeaseStore + ?Sized + 'static> EvictionDispatcher<S> {
    pub fn new(store: Arc<S>, config: &ServerConfig) -> Result<Self, reqwest::Error> {
        crate::tls::ensure_crypto_provider();
        // An injected client has an opaque redirect policy. Build our own so a
        // signed payload can never be forwarded to a redirect destination.
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            store,
            config: Arc::new(config.clone()),
            client,
            semaphore: Arc::new(Semaphore::new(8)),
            record_failures: Arc::new(AtomicUsize::new(0)),
            in_flight: Mutex::new(HashSet::new()),
            cancellation: CancellationToken::new(),
            tasks: tokio::sync::Mutex::new(JoinSet::new()),
        })
    }

    /// Enqueue a pending snapshot without redelivering jobs from earlier polls.
    pub async fn dispatch_pending(&self) {
        let mut tasks = self.tasks.lock().await;
        if self.cancellation.is_cancelled() {
            return;
        }
        // Only retire IDs before fetching a new snapshot. Retiring them inside
        // delivery tasks would race a snapshot that still contained those IDs.
        while let Some(result) = tasks.try_join_next() {
            if let Ok(id) = result {
                self.in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
            }
        }
        let store = self.store.clone();
        let Ok(Ok(jobs)) = tokio::task::spawn_blocking(move || store.pending_eviction_jobs()).await
        else {
            return;
        };
        for job in jobs {
            if self.cancellation.is_cancelled() {
                break;
            }
            let inserted = self
                .in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(job.id);
            if !inserted {
                continue;
            }
            let store = self.store.clone();
            let config = self.config.clone();
            let client = self.client.clone();
            let semaphore = self.semaphore.clone();
            let failures = self.record_failures.clone();
            let cancellation = self.cancellation.clone();
            tasks.spawn(async move {
                let id = job.id;
                let permit = tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => return id,
                    permit = semaphore.acquire_owned() => match permit { Ok(p) => p, Err(_) => return id },
                };
                // A synchronous notifier and the outcome write share one slot.
                // Either closure may outlive the task awaiting it.
                let permit = Arc::new(permit);
                let (attempts, result) = deliver(&job, &config, &client, &permit).await;
                let (status, code) = match result {
                    Ok(()) => ("delivered", None),
                    Err(code) => ("failed", Some(code)),
                };
                let record_failures = failures.clone();
                if tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    if store.record_eviction_result(id, status, attempts, code).is_err() {
                        record_failures.fetch_add(1, Ordering::Relaxed);
                    }
                }).await.is_err() {
                    failures.fetch_add(1, Ordering::Relaxed);
                }
                id
            });
        }
    }

    /// Failed durable outcome writes remain eligible for a later poll.
    pub fn record_failures(&self) -> usize {
        self.record_failures.load(Ordering::Relaxed)
    }

    /// Finish the currently queued batch. New dispatches wait for this join.
    pub async fn join(&self) {
        let mut tasks = self.tasks.lock().await;
        while let Some(result) = tasks.join_next().await {
            if let Ok(id) = result {
                self.in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
            }
        }
    }

    /// Immediately cancel pending/queued deliveries without awaiting task joins.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    /// Stop admitting jobs, cancel queued deliveries, and join started work.
    pub async fn stop(&self) {
        self.cancellation.cancel();
        self.join().await;
    }
}

/// Deliver a single batch. Repeated/overlapping polls should share a dispatcher
/// and use `dispatch_pending` followed by `stop` at shutdown.
pub async fn deliver_pending_evictions<S: LeaseStore + ?Sized + 'static>(
    store: Arc<S>,
    config: &ServerConfig,
) {
    if let Ok(dispatcher) = EvictionDispatcher::new(store, config) {
        dispatcher.dispatch_pending().await;
        dispatcher.join().await;
        dispatcher.stop().await;
    }
}

/// Validate the callback allowlist using the same grammar as the Go server.
pub fn validate_callbacks(callbacks: &BTreeMap<String, Vec<String>>) -> Result<(), &'static str> {
    for (name, argv) in callbacks {
        if HookName::try_from(name.as_str()).is_err()
            || argv.first().is_none_or(|p| !Path::new(p).is_absolute())
            || argv.iter().any(|arg| arg.contains('\0'))
        {
            return Err("invalid_request");
        }
    }
    Ok(())
}

enum DeliveryTarget {
    Webhook(WebhookUrl),
    Sanctuary(ShortId),
    Callback(HookName),
}

async fn deliver(
    job: &PendingEvictionJob,
    config: &ServerConfig,
    client: &reqwest::Client,
    permit: &Arc<OwnedSemaphorePermit>,
) -> (i64, Result<(), &'static str>) {
    let target = match job.channel.as_str() {
        "webhook" => WebhookUrl::try_from(job.target.as_str())
            .ok()
            .map(DeliveryTarget::Webhook),
        "sanctuary_holder" | "sanctuary_supervisor" => ShortId::try_from(job.target.as_str())
            .ok()
            .map(DeliveryTarget::Sanctuary),
        "callback" => HookName::try_from(job.target.as_str())
            .ok()
            .map(DeliveryTarget::Callback),
        _ => None,
    };
    let Some(target) = target else {
        return (1, Err("unconfigured"));
    };
    let Ok(payload) = serde_json::to_vec(&job.notice) else {
        return (1, Err("exec_failed"));
    };
    let duration = if config.hook_timeout.is_zero() {
        DEFAULT_HOOK_TIMEOUT
    } else {
        config.hook_timeout
    };
    match target {
        DeliveryTarget::Webhook(url) => webhook(job, url.as_str(), config, client, &payload, duration).await,
        DeliveryTarget::Sanctuary(execution) => {
            if let Some(notifier) = &config.sanctuary_notifier {
                let notifier = notifier.clone();
                let target = execution.as_str().to_owned();
                let notice = job.notice.clone();
                let prompt = String::from_utf8_lossy(&payload).into_owned();
                let permit = permit.clone();
                let mut task = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    notifier.notify(&target, &notice, &prompt)
                });
                let result = timeout(duration, &mut task).await;
                if result.is_err() {
                    // Synchronous notifiers cannot be forcibly cancelled. Keep
                    // their permit and join them before shutdown can complete.
                    let _ = task.await;
                }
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
                execution.as_str(),
                "--id",
                &format!("{}-{}", job.notice.lease_id, job.channel),
                "--ref",
                &job.notice.lease_id,
                "--prompt",
                &prompt,
            ]);
            (1, run_command(command, None, duration).await)
        }
        DeliveryTarget::Callback(name) => {
            let Some(argv) = config.callbacks.get(name.as_str()) else {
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
    }
}

async fn webhook(
    job: &PendingEvictionJob,
    url: &str,
    config: &ServerConfig,
    client: &reqwest::Client,
    payload: &[u8],
    duration: Duration,
) -> (i64, Result<(), &'static str>) {
    for attempt in 1..=2 {
        let mut request = client
            .post(url)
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
        let operation = async {
            let mut response = request.send().await?;
            let status = response.status();
            let mut remaining = 4096;
            while remaining > 0 {
                let Some(chunk) = response.chunk().await? else {
                    break;
                };
                remaining -= remaining.min(chunk.len());
            }
            Ok::<_, reqwest::Error>(status)
        };
        match timeout(duration, operation).await {
            Ok(Ok(status)) if status.is_success() => return (attempt, Ok(())),
            Ok(Ok(status)) if status.is_server_error() && attempt == 1 => continue,
            Ok(Ok(_)) => return (attempt, Err("http_status")),
            Err(_) => return (attempt, Err("timeout")),
            Ok(Err(error)) if error.is_timeout() => return (attempt, Err("timeout")),
            Ok(Err(_)) if attempt == 1 => continue,
            Ok(Err(_)) => return (attempt, Err("connect_failed")),
        }
    }
    (2, Err("connect_failed"))
}

fn find_binary(name: &str) -> Option<String> {
    if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
        return None;
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(name))
            .find(|candidate| {
                candidate.metadata().is_ok_and(|m| {
                    let mode = m.permissions().mode();
                    m.is_file() && mode & 0o111 != 0 && mode & 0o022 == 0
                })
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
