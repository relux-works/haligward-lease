#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! CLI shell for SPEC-001..004. Server and local token cryptography are injected ports.
pub mod authstub_hook;
pub mod cli;
mod flags;
pub mod hooks;
pub mod launch_agent;
mod local_fs;
pub mod server_hook;
pub mod service_lifecycle;
pub mod service_ops;
pub mod session_cache;
pub mod sso_admin_cmd;
pub mod sso_auth_cmd;
pub mod transport;
pub use authstub_hook::AuthstubTokenHook;
pub use cli::{run, run_at_socket, run_at_url, run_env, run_env_with_hooks, run_with_hooks};
pub use hooks::{ServeHandler, ServeHook, TokenHook, UnavailableHooks};
pub use server_hook::ServerServeHook;
pub use transport::{Cancellation, HttpClient, TransportClient, UnixClient};
