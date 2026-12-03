//! Integration ports. The CLI has no dependency on server or authstub implementations.
use crate::{
    cli::{env_value, error, write_response},
    flags::{parse_config, parse_flags},
    transport::Cancellation,
};
use haligward_lease_wire::{
    PrincipalKind, WireResponse, parse_cli_duration, valid_tag_or_resource_id, validate_subject,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::Path,
};

#[derive(Clone, Default)]
pub struct ServeConfig {
    /// Canonical flag names without `--`; repeatable values retain their order.
    pub values: BTreeMap<String, Vec<String>>,
    pub rbac_enforce: bool,
}
impl ServeConfig {
    pub fn get(&self, key: &str) -> &str {
        self.values
            .get(key)
            .and_then(|v| v.last())
            .map(String::as_str)
            .unwrap_or("")
    }
    pub fn all(&self, key: &str) -> &[String] {
        self.values.get(key).map(Vec::as_slice).unwrap_or(&[])
    }
}
pub trait ServeHook {
    /// Validate server configuration before startup. Server adapters load keys here
    /// using bounded, O_NOFOLLOW reads into zeroizing storage; the CLI retains paths only.
    fn validate(&self, config: &ServeConfig) -> Result<(), &'static str>;

    fn serve(
        &self,
        config: &ServeConfig,
        cancellation: &Cancellation,
        stderr: &mut dyn Write,
    ) -> i32;
}
/// Allows integration to pass a closure directly, without a wrapper type.
pub struct ServeHandler<F>(pub F);
impl<F> ServeHook for ServeHandler<F>
where
    F: Fn(&ServeConfig, &Cancellation, &mut dyn Write) -> i32,
{
    fn validate(&self, _: &ServeConfig) -> Result<(), &'static str> {
        Ok(())
    }
    fn serve(&self, config: &ServeConfig, cancel: &Cancellation, stderr: &mut dyn Write) -> i32 {
        (self.0)(config, cancel, stderr)
    }
}
#[derive(Clone)]
pub struct TokenCommand {
    pub operation: String,
    /// Parsed, validated flags without leading dashes. Secrets never implement Debug.
    pub values: BTreeMap<String, Vec<String>>,
}
impl TokenCommand {
    pub fn get(&self, key: &str) -> &str {
        self.values
            .get(key)
            .and_then(|v| v.last())
            .map(String::as_str)
            .unwrap_or("")
    }
    pub fn all(&self, key: &str) -> &[String] {
        self.values.get(key).map(Vec::as_slice).unwrap_or(&[])
    }
}
pub trait TokenHook {
    fn execute(&self, command: &TokenCommand) -> WireResponse;
}
pub struct UnavailableHooks;
impl ServeHook for UnavailableHooks {
    fn validate(&self, _: &ServeConfig) -> Result<(), &'static str> {
        Ok(())
    }
    fn serve(&self, _: &ServeConfig, _: &Cancellation, stderr: &mut dyn Write) -> i32 {
        let timestamp = haligward_lease_wire::format_utc_nanos(crate::session_cache::now_unix(), 0);
        let _ = writeln!(
            stderr,
            "timestamp={timestamp} severity=error code=daemon_unavailable"
        );
        69
    }
}
impl TokenHook for UnavailableHooks {
    fn execute(&self, c: &TokenCommand) -> WireResponse {
        error(&c.operation, None, "daemon_unavailable")
    }
}

pub fn parse_serve_config(args: &[String]) -> Result<ServeConfig, &'static str> {
    let repeated = [
        "--callback",
        "--ed25519-pub",
        "--issuer",
        "--bootstrap-admin",
        "--seallink-bootstrap-superadmin",
    ];
    let allowed = [
        "--callback",
        "--listen",
        "--state-dir",
        "--socket",
        "--tls-cert",
        "--tls-key",
        "--tls-client-ca",
        "--webhook-secret-file",
        "--sanctuary-bin",
        "--hmac-secret-file",
        "--ed25519-pub",
        "--issuer",
        "--bootstrap-admin",
        "--auth-provider",
        "--seallink-service-id",
        "--seallink-registry",
        "--seallink-network",
        "--seallink-genesis",
        "--seallink-bootstrap-superadmin",
        "--seallink-state-file",
        "--superadmin-ttl",
        "--session-ttl",
    ];
    let parsed = parse_config(args, &allowed, &["--rbac-enforce"], &repeated)?;
    let mut config = ServeConfig::default();
    for key in [
        "auth-provider",
        "seallink-service-id",
        "seallink-registry",
        "seallink-network",
        "seallink-genesis",
        "seallink-state-file",
        "superadmin-ttl",
        "session-ttl",
        "bootstrap-admin",
        "seallink-bootstrap-superadmin",
    ] {
        let value = env_value(&key.replace('-', "_").to_uppercase());
        if !value.is_empty() {
            config.values.insert(key.into(), vec![value]);
        }
    }
    // Go validates environment TTLs even if a command flag later overrides them.
    for key in ["superadmin-ttl", "session-ttl"] {
        if !config.get(key).is_empty() && parse_go_duration(config.get(key))? < 1_000_000_000 {
            return Err("invalid_request");
        }
    }
    for (key, values) in parsed {
        if key == "--rbac-enforce" {
            config.rbac_enforce = true;
            continue;
        }
        let bare = key.trim_start_matches("--").to_owned();
        if repeated.contains(&key.as_str()) {
            config.values.entry(bare).or_default().extend(values);
        } else {
            config.values.insert(bare, values);
        }
    }
    for key in ["superadmin-ttl", "session-ttl"] {
        if !config.get(key).is_empty() && parse_go_duration(config.get(key))? < 1_000_000_000 {
            return Err("invalid_request");
        }
    }
    let mut callbacks = BTreeSet::new();
    for value in config.all("callback") {
        let (key, path) = value.split_once('=').ok_or("invalid_request")?;
        if !valid_tag_or_resource_id(key)
            || !Path::new(path).is_absolute()
            || !callbacks.insert(key)
        {
            return Err("invalid_request");
        }
    }
    Ok(config)
}
pub fn run_token(args: &[String], stdout: &mut dyn Write, hook: &dyn TokenHook) -> i32 {
    match parse_token_command(args) {
        Ok(command) => write_response(stdout, &hook.execute(&command)),
        Err(response) => write_response(stdout, &response),
    }
}
pub fn parse_token_command(args: &[String]) -> Result<TokenCommand, Box<WireResponse>> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let op = match sub {
        "issue" => "token.issue",
        "verify" => "token.verify",
        "keygen" => "token.keygen",
        _ => return Err(Box::new(error("cli", None, "invalid_request"))),
    };
    let allowed: &[&str] = match sub {
        "keygen" => &["--priv-out", "--pub-out"],
        "issue" => &[
            "--sub",
            "--kind",
            "--role-profile",
            "--execution",
            "--supervisor",
            "--host",
            "--ttl",
            "--issuer",
            "--kid",
            "--jti",
            "--hmac-secret-file",
            "--ed25519-key",
        ],
        _ => &["--token", "--hmac-secret-file", "--ed25519-pub", "--issuer"],
    };
    let parsed = if sub == "verify" {
        parse_config(
            &args[1..],
            allowed,
            &["--json"],
            &["--ed25519-pub", "--issuer"],
        )
    } else {
        let f = parse_flags(&args[1..], allowed, &["--json"]);
        if f.invalid || !f.has("--json") {
            Err("invalid_request")
        } else {
            let mut values = f
                .values
                .into_iter()
                .map(|(k, v)| (k, vec![v]))
                .collect::<BTreeMap<_, _>>();
            values.insert("--json".into(), vec![]);
            Ok(values)
        }
    }
    .map_err(|code| Box::new(error(op, None, code)))?;
    if !parsed.contains_key("--json") {
        return Err(Box::new(error(op, None, "invalid_request")));
    }
    let c = TokenCommand {
        operation: op.into(),
        values: parsed
            .into_iter()
            .filter(|(k, _)| k != "--json")
            .map(|(k, v)| (k.trim_start_matches("--").into(), v))
            .collect(),
    };
    let valid = match sub {
        "keygen" => !c.get("priv-out").is_empty() && !c.get("pub-out").is_empty(),
        "issue" => {
            validate_subject(c.get("sub"))
                && PrincipalKind::parse(c.get("kind")).is_some()
                && (c.get("hmac-secret-file").is_empty() != c.get("ed25519-key").is_empty())
        }
        _ => {
            !c.get("token").is_empty()
                && (!c.get("hmac-secret-file").is_empty() || !c.all("ed25519-pub").is_empty())
        }
    };
    if !valid {
        return Err(Box::new(error(op, None, "invalid_request")));
    }
    if sub == "issue"
        && !c.get("ttl").is_empty()
        && !parse_cli_duration(c.get("ttl")).is_ok_and(|n| n >= 1_000_000_000)
    {
        return Err(Box::new(error(op, None, "invalid_duration")));
    }
    Ok(c)
}
/// Configuration TTLs use Go's compound/fractional duration grammar, unlike lease durations.
pub fn parse_go_duration(raw: &str) -> Result<i64, &'static str> {
    let (negative, mut s) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else {
        (false, raw.strip_prefix('+').unwrap_or(raw))
    };
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err("invalid_request");
    }
    let mut total = 0i128;
    while !s.is_empty() {
        let end = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or("invalid_request")?;
        let number = &s[..end];
        s = &s[end..];
        let (suffix, unit) = [
            ("ns", 1i128),
            ("us", 1_000),
            ("µs", 1_000),
            ("μs", 1_000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000),
        ]
        .into_iter()
        .find(|(suffix, _)| s.starts_with(suffix))
        .ok_or("invalid_request")?;
        s = &s[suffix.len()..];
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if whole.is_empty() && fraction.is_empty() {
            return Err("invalid_request");
        }
        if !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid_request");
        }
        let whole = if whole.is_empty() {
            0
        } else {
            whole.parse::<i128>().map_err(|_| "invalid_request")?
        };
        let mut value = whole.checked_mul(unit).ok_or("invalid_request")?;
        if !fraction.is_empty() {
            let digits = &fraction[..fraction.len().min(18)];
            let frac = digits.parse::<i128>().map_err(|_| "invalid_request")?;
            value = value
                .checked_add(frac * unit / 10i128.pow(digits.len() as u32))
                .ok_or("invalid_request")?;
        }
        total = total.checked_add(value).ok_or("invalid_request")?;
    }
    i64::try_from(if negative { -total } else { total }).map_err(|_| "invalid_request")
}
