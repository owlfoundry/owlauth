use std::{env, fmt, net::SocketAddr, path::PathBuf, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sqlx::postgres::PgConnectOptions;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    crypto::{VersionedKeyRing, secret_eq},
    db::{migrate::MigrationMode, pool::PoolLimits},
    telemetry::config::TelemetryConfig,
};
use owlauth_key_provider::DeploymentId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcessMode {
    All,
    Auth,
    Control,
}

impl ProcessMode {
    pub(crate) const fn has_auth(self) -> bool {
        matches!(self, Self::All | Self::Auth)
    }
    pub(crate) const fn has_control(self) -> bool {
        matches!(self, Self::All | Self::Control)
    }
}

impl std::str::FromStr for ProcessMode {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "all" => Ok(Self::All),
            "auth" => Ok(Self::Auth),
            "control" => Ok(Self::Control),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkerMode {
    Embedded,
    OnDemand,
}

impl std::str::FromStr for WorkerMode {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "embedded" => Ok(Self::Embedded),
            "on_demand" => Ok(Self::OnDemand),
            _ => Err(()),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Config {
    pub mode: ProcessMode,
    pub control_mcp_enabled: bool,
    pub allow_http_loopback_providers: bool,
    pub auth_listen: SocketAddr,
    pub control_listen: SocketAddr,
    pub auth_url: Url,
    pub control_url: Url,
    pub deployment_id: DeploymentId,
    pub pg: PgConfig,
    pub runtime_root_keys: VersionedKeyRing,
    pub custody_root_keys: VersionedKeyRing,
    pub server_key_digest_keys: VersionedKeyRing,
    pub control_api_key: Option<ControlApiKey>,
    pub drain_api_key: Option<DrainApiKey>,
    pub worker_mode: WorkerMode,
    pub worker_idle_poll: Duration,
    pub request_timeout: Duration,
    pub egress_timeout: Duration,
    pub egress_ca_path: Option<PathBuf>,
    pub telemetry: TelemetryConfig,
}

pub(crate) struct PgConfig {
    pub runtime: Option<PgConnectOptions>,
    pub server: Option<PgConnectOptions>,
    pub control: Option<PgConnectOptions>,
    pub migration: Option<PgConnectOptions>,
    pub migration_mode: MigrationMode,
    pub runtime_max: u32,
    pub server_max: u32,
    pub control_max: u32,
    pub limits: PoolLimits,
    pub migration_statement_timeout: Duration,
}

impl fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConfig")
            .field("migration_mode", &self.migration_mode)
            .field("runtime_max", &self.runtime_max)
            .field("server_max", &self.server_max)
            .field("control_max", &self.control_max)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub(crate) struct ControlApiKey(Zeroizing<String>);

impl fmt::Debug for ControlApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControlApiKey([redacted])")
    }
}

impl ControlApiKey {
    #[cfg(test)]
    pub(crate) fn console_test_key(byte: u8) -> Self {
        Self(Zeroizing::new(format!(
            "owl_ctrl_v1_{}",
            URL_SAFE_NO_PAD.encode([byte; 32])
        )))
    }

    fn parse(value: String, rings: [&VersionedKeyRing; 3]) -> Result<Self, ConfigError> {
        const KEY: &str = "OWLAUTH_CONTROL_API_KEY";
        let bearer = Zeroizing::new(value);
        let secret = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(bearer.strip_prefix("owl_ctrl_v1_").unwrap_or_default())
                .map_err(|_| invalid(KEY, "invalid operator bearer"))?,
        );
        if secret.len() != 32 || rings.iter().any(|ring| ring.contains_secret(&secret)) {
            return Err(invalid(
                KEY,
                "expected a distinct 32-byte base64url operator secret with prefix owl_ctrl_v1_",
            ));
        }
        Ok(Self(bearer))
    }

    pub(crate) fn console_signing_key(
        &self,
        deployment: &str,
        origin: &str,
    ) -> Zeroizing<[u8; 32]> {
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(
            Some(b"owlauth/v1/control-console-session"),
            self.0.as_bytes(),
        );
        let mut key = Zeroizing::new([0; 32]);
        hkdf.expand_multi_info(
            &[deployment.as_bytes(), b"\0", origin.as_bytes()],
            key.as_mut(),
        )
        .expect("valid Console session key length");
        key
    }

    pub(crate) fn matches(&self, bearer: &str) -> bool {
        secret_eq(self.0.as_bytes(), bearer.as_bytes())
    }
}

#[derive(Clone)]
pub(crate) struct DrainApiKey(Zeroizing<String>);

impl fmt::Debug for DrainApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DrainApiKey([redacted])")
    }
}

impl DrainApiKey {
    fn parse(
        value: String,
        rings: [&VersionedKeyRing; 3],
        control_key: Option<&ControlApiKey>,
    ) -> Result<Self, ConfigError> {
        const KEY: &str = "OWLAUTH_DRAIN_API_KEY";
        let value = Zeroizing::new(value);
        let problem = || {
            invalid(
                KEY,
                "expected a distinct 32-byte base64url drain secret with prefix owl_drain_v1_",
            )
        };
        let encoded = value.strip_prefix("owl_drain_v1_").ok_or_else(problem)?;
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded).map_err(|_| problem())?);
        if secret.len() != 32
            || rings.iter().any(|ring| ring.contains_secret(&secret))
            || control_key.is_some_and(|key| {
                secret_eq(key.0["owl_ctrl_v1_".len()..].as_bytes(), encoded.as_bytes())
            })
        {
            return Err(problem());
        }
        Ok(Self(value))
    }

    pub(crate) fn matches(&self, candidate: &str) -> bool {
        secret_eq(self.0.as_bytes(), candidate.as_bytes())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{key}: {problem}")]
pub(crate) struct ConfigError {
    key: &'static str,
    problem: &'static str,
}

impl Config {
    pub(crate) fn from_env() -> Result<Self, ConfigError> {
        Self::load(|key| env::var(key).ok())
    }

    pub(crate) fn load(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let read = |key| get(key).filter(|x| !x.is_empty());
        let required = |key| {
            read(key).ok_or(ConfigError {
                key,
                problem: "required",
            })
        };
        let default = |key, value: &str| read(key).unwrap_or_else(|| value.to_owned());
        let mode: ProcessMode = parse("OWLAUTH_MODE", &default("OWLAUTH_MODE", "all"))?;
        let control_mcp_enabled = parse(
            "OWLAUTH_CONTROL_MCP_ENABLED",
            &default("OWLAUTH_CONTROL_MCP_ENABLED", "false"),
        )?;
        let allow_http_loopback_providers = parse(
            "OWLAUTH_ALLOW_HTTP_LOOPBACK_PROVIDERS",
            &default("OWLAUTH_ALLOW_HTTP_LOOPBACK_PROVIDERS", "false"),
        )?;
        let auth_listen = parse(
            "OWLAUTH_AUTH_LISTEN",
            &default("OWLAUTH_AUTH_LISTEN", "127.0.0.1:8080"),
        )?;
        let control_listen = parse(
            "OWLAUTH_CONTROL_LISTEN",
            &default("OWLAUTH_CONTROL_LISTEN", "127.0.0.1:8081"),
        )?;
        let auth_url = origin(
            "OWLAUTH_AUTH_URL",
            &default("OWLAUTH_AUTH_URL", "http://localhost:8080"),
        )?;
        let control_url = origin(
            "OWLAUTH_CONTROL_URL",
            &default("OWLAUTH_CONTROL_URL", "http://localhost:8081"),
        )?;
        if mode == ProcessMode::All && (auth_url == control_url || auth_listen == control_listen) {
            return Err(invalid(
                "OWLAUTH_CONTROL_URL",
                "Control and Auth must have distinct URLs and listeners",
            ));
        }
        let deployment_id = DeploymentId::new(required("OWLAUTH_DEPLOYMENT_ID")?)
            .map_err(|_| invalid("OWLAUTH_DEPLOYMENT_ID", "invalid deployment ID"))?;

        let pg = PgConfig::load(&read, mode)?;
        let duration =
            |key, value, min, max| duration_setting(key, read(key).as_deref(), value, min, max);
        let ring = |key, domain| {
            VersionedKeyRing::parse(domain, &Zeroizing::new(required(key)?)).map_err(|_| invalid(key, "expected a comma-separated active-first ring of version:base64url keys (32 bytes each)"))
        };
        let runtime_root_keys = ring("OWLAUTH_RUNTIME_ROOT_KEYS", "runtime")?;
        let custody_root_keys = ring("OWLAUTH_CUSTODY_ROOT_KEYS", "software-custody")?;
        let server_key_digest_keys = ring("OWLAUTH_SERVER_KEY_DIGEST_KEYS", "server-key-digest")?;
        if runtime_root_keys.overlaps(&custody_root_keys)
            || runtime_root_keys.overlaps(&server_key_digest_keys)
            || custody_root_keys.overlaps(&server_key_digest_keys)
        {
            return Err(invalid(
                "OWLAUTH_RUNTIME_ROOT_KEYS",
                "trust domains must use distinct key material",
            ));
        }
        let roots = [
            &runtime_root_keys,
            &custody_root_keys,
            &server_key_digest_keys,
        ];
        let (control_api_key, drain_api_key) = maintenance_keys(mode, &required, &read, roots)?;
        Ok(Self {
            mode,
            worker_mode: parse(
                "OWLAUTH_WORKER_MODE",
                &default("OWLAUTH_WORKER_MODE", "embedded"),
            )?,
            worker_idle_poll: worker_idle_poll(&read)?,
            drain_api_key,
            control_mcp_enabled,
            allow_http_loopback_providers,
            auth_listen,
            control_listen,
            auth_url,
            control_url,
            deployment_id,
            pg,
            runtime_root_keys,
            custody_root_keys,
            server_key_digest_keys,
            control_api_key,
            request_timeout: duration("OWLAUTH_REQUEST_TIMEOUT_MS", 15_000, 100, 120_000)?,
            egress_timeout: duration("OWLAUTH_EGRESS_TIMEOUT_MS", 5_000, 100, 60_000)?,
            egress_ca_path: read("OWLAUTH_EGRESS_CA_FILE").map(PathBuf::from),
            telemetry: TelemetryConfig::load(&get)?,
        })
    }
}

fn maintenance_keys(
    mode: ProcessMode,
    required: &impl Fn(&'static str) -> Result<String, ConfigError>,
    read: &impl Fn(&'static str) -> Option<String>,
    roots: [&VersionedKeyRing; 3],
) -> Result<(Option<ControlApiKey>, Option<DrainApiKey>), ConfigError> {
    let control = mode
        .has_control()
        .then(|| ControlApiKey::parse(required("OWLAUTH_CONTROL_API_KEY")?, roots))
        .transpose()?;
    let drain = mode
        .has_auth()
        .then(|| read("OWLAUTH_DRAIN_API_KEY"))
        .flatten()
        .map(|value| DrainApiKey::parse(value, roots, control.as_ref()))
        .transpose()?;
    Ok((control, drain))
}

fn worker_idle_poll(
    read: &impl Fn(&'static str) -> Option<String>,
) -> Result<Duration, ConfigError> {
    const KEY: &str = "OWLAUTH_WORKER_IDLE_POLL_SECONDS";
    bounded(KEY, read(KEY).as_deref(), 60, 1, 3_600)
        .map(|seconds| Duration::from_secs(u64::from(seconds)))
}

pub(crate) struct MaintenanceConfig {
    pub db: PgConnectOptions,
    pub telemetry: TelemetryConfig,
    pub deployment_id: Option<DeploymentId>,
    pub limits: PoolLimits,
}

impl MaintenanceConfig {
    pub(crate) fn from_env() -> Result<Self, ConfigError> {
        Self::load(|key| env::var(key).ok())
    }

    fn load(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let read = |key| get(key).filter(|value| !value.is_empty());
        let (key, url) = [
            "OWLAUTH_CONTROL_DATABASE_URL",
            "OWLAUTH_RUNTIME_DATABASE_URL",
            "OWLAUTH_DATABASE_URL",
        ]
        .into_iter()
        .find_map(|key| read(key).map(|url| (key, url)))
        .ok_or(invalid(
            "OWLAUTH_DATABASE_URL",
            "maintenance requires a database URL",
        ))?;
        let db = pg_options(key, &url)?;
        let limits = pool_limits(&read)?;
        if limits.lock >= limits.statement {
            return Err(invalid(
                "OWLAUTH_DB_LOCK_TIMEOUT_MS",
                "must be less than the statement timeout",
            ));
        }
        let deployment_id = read("OWLAUTH_DEPLOYMENT_ID")
            .map(DeploymentId::new)
            .transpose()
            .map_err(|_| invalid("OWLAUTH_DEPLOYMENT_ID", "invalid deployment ID"))?;
        Ok(Self {
            db,
            limits,
            deployment_id,
            telemetry: TelemetryConfig::load(&get)?,
        })
    }
}

fn pool_limits(read: &impl Fn(&'static str) -> Option<String>) -> Result<PoolLimits, ConfigError> {
    let duration =
        |key, value, min, max| duration_setting(key, read(key).as_deref(), value, min, max);
    Ok(PoolLimits {
        acquire: duration("OWLAUTH_DB_ACQUIRE_TIMEOUT_MS", 3_000, 100, 60_000)?,
        lock: duration("OWLAUTH_DB_LOCK_TIMEOUT_MS", 1_000, 10, 60_000)?,
        statement: duration("OWLAUTH_DB_STATEMENT_TIMEOUT_MS", 5_000, 100, 60_000)?,
        idle_connection: duration("OWLAUTH_DB_IDLE_TIMEOUT_MS", 60_000, 1_000, 3_600_000)?,
        idle_transaction: duration(
            "OWLAUTH_DB_IDLE_TRANSACTION_TIMEOUT_MS",
            10_000,
            100,
            120_000,
        )?,
    })
}

impl PgConfig {
    fn load(
        read: &impl Fn(&'static str) -> Option<String>,
        mode: ProcessMode,
    ) -> Result<Self, ConfigError> {
        let default = |key, value: &str| read(key).unwrap_or_else(|| value.to_owned());
        let fallback = read("OWLAUTH_DATABASE_URL");
        let options = |key, enabled: bool| {
            if !enabled {
                return Ok(None);
            }
            let url = read(key)
                .or_else(|| fallback.clone())
                .ok_or(invalid(key, "required unless OWLAUTH_DATABASE_URL is set"))?;
            pg_options(key, &url).map(Some)
        };
        let runtime = options("OWLAUTH_RUNTIME_DATABASE_URL", mode.has_auth())?;
        let server = options("OWLAUTH_SERVER_DATABASE_URL", mode.has_auth())?;
        let control = options("OWLAUTH_CONTROL_DATABASE_URL", mode.has_control())?;
        let migration_mode = parse(
            "OWLAUTH_MIGRATION_MODE",
            &default("OWLAUTH_MIGRATION_MODE", "verify"),
        )?;
        let migration = options(
            "OWLAUTH_MIGRATION_DATABASE_URL",
            migration_mode == MigrationMode::Auto,
        )?;
        {
            let authorities = [
                ("OWLAUTH_RUNTIME_DATABASE_URL", runtime.as_ref()),
                ("OWLAUTH_SERVER_DATABASE_URL", server.as_ref()),
                ("OWLAUTH_CONTROL_DATABASE_URL", control.as_ref()),
                ("OWLAUTH_MIGRATION_DATABASE_URL", migration.as_ref()),
            ];
            let mut authorities = authorities
                .into_iter()
                .filter_map(|(key, options)| options.map(|opts| (key, pg_authority(opts))));
            if let Some((_, primary)) = authorities.next() {
                for (key, authority) in authorities {
                    if authority != primary {
                        return Err(invalid(
                            key,
                            "must refer to the same PostgreSQL endpoint and database as the active planes",
                        ));
                    }
                }
            }
        }
        let number = |key, value, min, max| bounded(key, read(key).as_deref(), value, min, max);
        let duration =
            |key, value, min, max| duration_setting(key, read(key).as_deref(), value, min, max);
        let pg = Self {
            runtime,
            server,
            control,
            migration,
            migration_mode,
            runtime_max: number("OWLAUTH_RUNTIME_POOL_SIZE", 20, 1, 512)?,
            server_max: number("OWLAUTH_SERVER_POOL_SIZE", 10, 1, 512)?,
            control_max: number("OWLAUTH_CONTROL_POOL_SIZE", 10, 1, 512)?,
            limits: pool_limits(read)?,
            migration_statement_timeout: duration(
                "OWLAUTH_MIGRATION_STATEMENT_TIMEOUT_MS",
                60_000,
                100,
                3_600_000,
            )?,
        };
        if pg.limits.lock >= pg.limits.statement || pg.limits.lock >= pg.migration_statement_timeout
        {
            return Err(invalid(
                "OWLAUTH_DB_LOCK_TIMEOUT_MS",
                "must be less than both statement timeouts",
            ));
        }
        Ok(pg)
    }
}

pub(crate) fn duration_setting(
    key: &'static str,
    value: Option<&str>,
    default: u32,
    min: u32,
    max: u32,
) -> Result<Duration, ConfigError> {
    bounded(key, value, default, min, max).map(|ms| Duration::from_millis(u64::from(ms)))
}

pub(crate) const fn invalid(key: &'static str, problem: &'static str) -> ConfigError {
    ConfigError { key, problem }
}

pub(crate) fn parse<T: std::str::FromStr>(key: &'static str, text: &str) -> Result<T, ConfigError> {
    text.parse().map_err(|_| invalid(key, "invalid value"))
}

pub(crate) fn bounded(
    key: &'static str,
    text: Option<&str>,
    default: u32,
    min: u32,
    max: u32,
) -> Result<u32, ConfigError> {
    let number = text.map_or(Ok(default), |text| parse(key, text))?;
    if !(min..=max).contains(&number) {
        return Err(invalid(key, "value is out of range"));
    }
    Ok(number)
}

fn origin(key: &'static str, text: &str) -> Result<Url, ConfigError> {
    let url: Url = parse(key, text)?;
    let local = match url.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    if !(url.scheme() == "https" || (url.scheme() == "http" && local))
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(
            key,
            "expected an HTTPS origin (HTTP is allowed only on loopback)",
        ));
    }
    Ok(url)
}

fn pg_options(key: &'static str, text: &str) -> Result<PgConnectOptions, ConfigError> {
    let url: Url = parse(key, text)?;
    if !matches!(url.scheme(), "postgres" | "postgresql")
        || url.host_str().is_none()
        || url.username().is_empty()
        || url.path().len() < 2
        || url.fragment().is_some()
        || url.query_pairs().any(|(name, _)| {
            !matches!(
                name.as_ref(),
                "sslmode" | "sslrootcert" | "sslcert" | "sslkey"
            )
        })
    {
        return Err(invalid(
            key,
            "expected a PostgreSQL TCP URL with explicit role and database; only TLS query parameters are supported",
        ));
    }
    let options: PgConnectOptions = parse(key, text)?;
    if options.get_socket().is_some() || options.get_database().is_none() {
        return Err(invalid(
            key,
            "expected a PostgreSQL TCP URL and explicit database",
        ));
    }
    Ok(options)
}

fn pg_authority(options: &PgConnectOptions) -> (&str, u16, Option<&str>) {
    (
        options.get_host(),
        options.get_port(),
        options.get_database(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn maintenance_needs_only_database_url() {
        let config = super::MaintenanceConfig::load(|key| {
            (key == "OWLAUTH_DATABASE_URL")
                .then(|| "postgres://maintenance@localhost/owlauth".into())
        })
        .unwrap();
        assert_eq!(config.db.get_database(), Some("owlauth"));
        assert_eq!(config.db.get_username(), "maintenance");
    }

    use super::*;
    use std::collections::BTreeMap;

    fn input() -> BTreeMap<&'static str, String> {
        let ring = |byte| format!("1:{}", URL_SAFE_NO_PAD.encode([byte; 32]));
        BTreeMap::from([
            ("OWLAUTH_DEPLOYMENT_ID", "local".into()),
            (
                "OWLAUTH_RUNTIME_DATABASE_URL",
                "postgres://runtime:very-secret@localhost/owl".into(),
            ),
            (
                "OWLAUTH_SERVER_DATABASE_URL",
                "postgres://server:very-secret@localhost/owl".into(),
            ),
            (
                "OWLAUTH_CONTROL_DATABASE_URL",
                "postgres://control:very-secret@localhost/owl".into(),
            ),
            ("OWLAUTH_RUNTIME_ROOT_KEYS", ring(1)),
            ("OWLAUTH_CUSTODY_ROOT_KEYS", ring(2)),
            ("OWLAUTH_SERVER_KEY_DIGEST_KEYS", ring(3)),
            (
                "OWLAUTH_CONTROL_API_KEY",
                format!("owl_ctrl_v1_{}", URL_SAFE_NO_PAD.encode([4; 32])),
            ),
        ])
    }

    #[test]
    fn defaults_are_bounded_and_secret_debug_is_redacted() {
        let vars = input();
        let config = Config::load(|key| vars.get(key).cloned()).unwrap();
        assert_eq!(config.pg.migration_mode, MigrationMode::Verify);
        assert!(
            config
                .control_api_key
                .as_ref()
                .unwrap()
                .matches(&vars["OWLAUTH_CONTROL_API_KEY"])
        );
        assert!(!config.control_api_key.as_ref().unwrap().matches("wrong"));
        let debug = format!("{config:?}");
        for secret in [
            &vars["OWLAUTH_RUNTIME_ROOT_KEYS"],
            &vars["OWLAUTH_CONTROL_API_KEY"],
            "very-secret",
        ] {
            assert!(!debug.contains(secret));
        }
    }

    #[test]
    fn worker_mode_and_timeouts_are_bounded() {
        let defaults = input();
        let config = Config::load(|key| defaults.get(key).cloned()).unwrap();
        assert_eq!(config.worker_mode, WorkerMode::Embedded);
        assert_eq!(config.worker_idle_poll, Duration::from_mins(1));
        assert_eq!(config.pg.limits.idle_connection, Duration::from_mins(1));
        assert!(config.drain_api_key.is_none());

        let mut vars = defaults.clone();
        vars.insert("OWLAUTH_WORKER_MODE", "on_demand".into());
        vars.insert("OWLAUTH_WORKER_IDLE_POLL_SECONDS", "3600".into());
        vars.insert("OWLAUTH_DB_IDLE_TIMEOUT_MS", "1000".into());
        let config = Config::load(|key| vars.get(key).cloned()).unwrap();
        assert_eq!(config.worker_mode, WorkerMode::OnDemand);
        assert_eq!(config.worker_idle_poll, Duration::from_hours(1));
        assert_eq!(config.pg.limits.idle_connection, Duration::from_secs(1));
        for (name, value) in [
            ("OWLAUTH_WORKER_MODE", "poll"),
            ("OWLAUTH_WORKER_IDLE_POLL_SECONDS", "0"),
            ("OWLAUTH_WORKER_IDLE_POLL_SECONDS", "3601"),
            ("OWLAUTH_DB_IDLE_TIMEOUT_MS", "999"),
            ("OWLAUTH_DB_IDLE_TIMEOUT_MS", "3600001"),
        ] {
            let mut vars = defaults.clone();
            vars.insert(name, value.into());
            assert_eq!(
                Config::load(|key| vars.get(key).cloned()).unwrap_err().key,
                name
            );
        }
    }

    #[test]
    fn drain_key_is_distinct_redacted_and_loaded_only_for_auth() {
        let key = |byte| format!("owl_drain_v1_{}", URL_SAFE_NO_PAD.encode([byte; 32]));
        let mut vars = input();
        let drain = key(5);
        vars.insert("OWLAUTH_DRAIN_API_KEY", drain.clone());
        let config = Config::load(|key| vars.get(key).cloned()).unwrap();
        assert!(!format!("{config:?}").contains(&drain));
        let parsed = config.drain_api_key.unwrap();
        assert!(parsed.matches(&drain));
        assert!(!parsed.matches(&key(7)));
        for reused in [1, 2, 3, 4] {
            vars.insert("OWLAUTH_DRAIN_API_KEY", key(reused));
            let error = Config::load(|key| vars.get(key).cloned()).unwrap_err();
            assert_eq!(error.key, "OWLAUTH_DRAIN_API_KEY");
        }
        for invalid in [
            "bad".into(),
            format!("{drain}="),
            "owl_drain_v1_aaaa".into(),
        ] {
            vars.insert("OWLAUTH_DRAIN_API_KEY", invalid);
            assert!(Config::load(|key| vars.get(key).cloned()).is_err());
        }
        vars.insert("OWLAUTH_MODE", "control".into());
        let config = Config::load(|key| {
            assert_ne!(key, "OWLAUTH_DRAIN_API_KEY");
            vars.get(key).cloned()
        })
        .unwrap();
        assert!(config.drain_api_key.is_none());
        vars.insert("OWLAUTH_MODE", "auth".into());
        vars.insert("OWLAUTH_DRAIN_API_KEY", drain);
        let config = Config::load(|key| {
            assert_ne!(key, "OWLAUTH_CONTROL_API_KEY");
            vars.get(key).cloned()
        })
        .unwrap();
        assert!(config.drain_api_key.is_some());
        assert!(config.control_api_key.is_none());
    }

    #[test]
    fn rejects_invalid_authorities_and_migration_owner() {
        for (var, value) in [
            (
                "OWLAUTH_RUNTIME_DATABASE_URL",
                "postgres://u:very-secret@localhost/owl?hostaddr=10.0.0.1",
            ),
            (
                "OWLAUTH_SERVER_DATABASE_URL",
                "postgres://u:very-secret@localhost/other",
            ),
            ("OWLAUTH_AUTH_URL", "https://user:very-secret@localhost"),
            ("OWLAUTH_MIGRATION_MODE", "auto"),
            ("OWLAUTH_DB_LOCK_TIMEOUT_MS", "5000"),
        ] {
            let mut vars = input();
            vars.insert(var, value.to_owned());
            let error = Config::load(|key| vars.get(key).cloned()).unwrap_err();
            assert!(!format!("{error:?}").contains("very-secret"));
        }
    }

    #[test]
    fn active_planes_use_fallback_and_explicit_roles_override_it() {
        let mut vars = input();
        vars.remove("OWLAUTH_CONTROL_API_KEY");
        vars.remove("OWLAUTH_CONTROL_DATABASE_URL");
        vars.remove("OWLAUTH_RUNTIME_DATABASE_URL");
        vars.insert("OWLAUTH_MODE", "auth".into());
        vars.insert(
            "OWLAUTH_DATABASE_URL",
            "postgres://fallback:very-secret@localhost/owl".into(),
        );
        let config = Config::load(|key| vars.get(key).cloned()).unwrap();
        assert!(config.control_api_key.is_none());
        assert!(config.pg.control.is_none());
        assert_eq!(config.pg.runtime.unwrap().get_username(), "fallback");
        assert_eq!(config.pg.server.unwrap().get_username(), "server");
    }

    #[test]
    fn rejects_reused_key_material_across_trust_domains() {
        let mut vars = input();
        vars.insert(
            "OWLAUTH_CUSTODY_ROOT_KEYS",
            vars["OWLAUTH_RUNTIME_ROOT_KEYS"].clone(),
        );
        assert!(Config::load(|key| vars.get(key).cloned()).is_err());
    }
}
