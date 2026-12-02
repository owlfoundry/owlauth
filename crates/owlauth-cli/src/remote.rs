use std::{
    collections::BTreeMap,
    env, fs,
    fs::OpenOptions,
    io::{self, Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use owlauth_types::control::{ProblemDetails, ServiceDescriptor};
use reqwest::{
    Method, StatusCode,
    blocking::{Client, Response},
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue},
    redirect::Policy,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tempfile::NamedTempFile;
use thiserror::Error;
use url::{Host, Url};
use zeroize::Zeroizing;

const STORE_SCHEMA_VERSION: u32 = 1;
const MAX_DESCRIPTOR_BYTES: u64 = 64 * 1024;
const MAX_API_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_STORE_BYTES: u64 = 1024 * 1024;
const MAX_SECRET_BYTES: u64 = 256 * 1024;

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    endpoint: String,
    product: String,
    instance_id: String,
    api_base_url: String,
    api_versions: Vec<String>,
    credential_class: String,
    credential_environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcp_url: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProfileStore {
    schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_profile: Option<String>,
    profiles: BTreeMap<String, Profile>,
}

impl Default for ProfileStore {
    fn default() -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            current_profile: None,
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Serialize)]
struct Inspection<'a> {
    name: &'a str,
    current: bool,
    profile: &'a Profile,
}

#[derive(Debug, Error)]
pub enum RemoteError {
    #[error("invalid profile name; use 1-64 ASCII letters, digits, '.', '_', or '-'")]
    InvalidProfileName,
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(&'static str),
    #[error("endpoint discovery request failed")]
    DiscoveryTransport,
    #[error("endpoint discovery returned HTTP {0}")]
    DiscoveryStatus(u16),
    #[error("endpoint descriptor is malformed or unsupported")]
    InvalidDescriptor,
    #[error("endpoint descriptor is too large")]
    DescriptorTooLarge,
    #[error("profile {0} already exists; use `profile rebind` to change its identity")]
    ProfileExists(String),
    #[error("profile {0} does not exist")]
    ProfileMissing(String),
    #[error("no profile is selected; pass --profile or run `owlauth profile use NAME`")]
    NoSelectedProfile,
    #[error("discovered endpoint identity no longer matches profile {0}; use `profile rebind`")]
    IdentityChanged(String),
    #[error("confirm this operation with --yes")]
    ConfirmationRequired,
    #[error("invalid credential environment variable name")]
    InvalidCredentialEnvironment,
    #[error("rebind requires a different credential environment variable")]
    ReusedCredentialEnvironment,
    #[error("environment variable {0} is missing or is not valid Unicode")]
    MissingEnvironment(String),
    #[error("credential is not an OwlAuth operator API key")]
    WrongCredentialClass,
    #[error("a write-only resource secret must not reuse the operator credential")]
    OperatorCredentialReuse,
    #[error("cannot read a non-empty UTF-8 secret from the supplied source")]
    InvalidSecret,
    #[error("remote API request failed")]
    ApiTransport,
    #[error("remote API returned HTTP {status}: {code}: {detail} (request {request_id})")]
    ApiProblem {
        status: u16,
        code: String,
        detail: String,
        request_id: String,
    },
    #[error("remote API returned unexpected HTTP status {0}")]
    ApiStatus(u16),
    #[error("remote API response is too large")]
    ApiResponseTooLarge,
    #[error("remote API returned an invalid response")]
    InvalidApiResponse,
    #[error("invalid Control request body")]
    InvalidRequest,
    #[error("profile storage is unavailable or invalid")]
    ProfileStorage,
    #[error("could not write JSON output")]
    Output,
}

impl Profile {
    fn new(endpoint: &Url, desc: ServiceDescriptor, credential_environment: String) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            product: desc.product,
            instance_id: desc.instance_id,
            api_base_url: desc.api_base_url,
            api_versions: desc.api_versions,
            credential_class: desc.credential_class,
            mcp_url: desc.mcp_url,
            credential_environment,
        }
    }

    fn discover(&self, client: &Client, name: &str) -> Result<ServiceDescriptor, RemoteError> {
        let endpoint = validate_endpoint(&self.endpoint)?;
        let desc = discover(client, &endpoint)?;
        if (
            desc.product.as_str(),
            desc.instance_id.as_str(),
            desc.api_base_url.as_str(),
            desc.credential_class.as_str(),
        ) != (
            self.product.as_str(),
            self.instance_id.as_str(),
            self.api_base_url.as_str(),
            self.credential_class.as_str(),
        ) {
            return Err(RemoteError::IdentityChanged(name.to_owned()));
        }
        Ok(desc)
    }

    fn refresh(&mut self, desc: &ServiceDescriptor) {
        self.api_versions.clone_from(&desc.api_versions);
        self.mcp_url.clone_from(&desc.mcp_url);
    }
}

pub fn add_profile(
    name: &str,
    endpoint: &str,
    env: Option<&str>,
    yes: bool,
) -> Result<(), RemoteError> {
    validate_profile_name(name)?;
    let credential_environment = env.unwrap_or("OWLAUTH_CONTROL_API_KEY");
    validate_environment(credential_environment)?;
    let endpoint = validate_endpoint(endpoint)?;
    let desc = discover(&http_client()?, &endpoint)?;
    preview(&desc, yes)?;
    let profile = Profile::new(&endpoint, desc, credential_environment.to_owned());
    mutate_store(&store_path()?, |store| {
        if store.profiles.contains_key(name) {
            return Err(RemoteError::ProfileExists(name.to_owned()));
        }
        store.profiles.insert(name.to_owned(), profile);
        store.current_profile.get_or_insert_with(|| name.to_owned());
        Ok(())
    })?;
    inspect_profile(Some(name))
}

pub fn list_profiles() -> Result<(), RemoteError> {
    let store = load_store(&store_path()?)?;
    let profiles: Vec<_> = store
        .profiles
        .iter()
        .map(|(name, profile)| Inspection {
            name,
            current: store.current_profile.as_ref() == Some(name),
            profile,
        })
        .collect();
    print_json(&profiles)
}

pub fn inspect_profile(name: Option<&str>) -> Result<(), RemoteError> {
    let store = load_store(&store_path()?)?;
    let (name, profile) = select_profile(&store, name)?;
    print_json(&Inspection {
        name,
        current: store.current_profile.as_deref() == Some(name),
        profile,
    })
}

pub fn check_profile(name: Option<&str>) -> Result<(), RemoteError> {
    let store = load_store(&store_path()?)?;
    let (name, profile) = select_profile(&store, name)?;
    print_json(&profile.discover(&http_client()?, name)?)
}

pub fn use_profile(name: &str) -> Result<(), RemoteError> {
    let path = store_path()?;
    let snapshot = load_store(&path)?;
    let (_, old) = select_profile(&snapshot, Some(name))?;
    let desc = old.discover(&http_client()?, name)?;
    mutate_store(&path, |store| {
        unchanged_profile(store, name, old)?.refresh(&desc);
        store.current_profile = Some(name.to_owned());
        Ok(())
    })?;
    inspect_profile(Some(name))
}

pub fn rebind_profile(name: &str, endpoint: &str, env: &str, yes: bool) -> Result<(), RemoteError> {
    validate_environment(env)?;
    let path = store_path()?;
    let snapshot = load_store(&path)?;
    let (_, old) = select_profile(&snapshot, Some(name))?;
    if old.credential_environment == env {
        return Err(RemoteError::ReusedCredentialEnvironment);
    }
    let endpoint = validate_endpoint(endpoint)?;
    let desc = discover(&http_client()?, &endpoint)?;
    preview(
        &serde_json::json!({"old": old, "new": &desc, "credential_environment": env}),
        yes,
    )?;
    let new = Profile::new(&endpoint, desc, env.to_owned());
    mutate_store(&path, |store| {
        *unchanged_profile(store, name, old)? = new;
        Ok(())
    })?;
    inspect_profile(Some(name))
}

pub fn remove_profile(name: &str) -> Result<(), RemoteError> {
    mutate_store(&store_path()?, |store| {
        store
            .profiles
            .remove(name)
            .ok_or_else(|| RemoteError::ProfileMissing(name.to_owned()))?;
        if store.current_profile.as_deref() == Some(name) {
            store.current_profile = None;
        }
        Ok(())
    })?;
    print_json(&())
}

fn preview(value: &impl Serialize, yes: bool) -> Result<(), RemoteError> {
    if yes {
        return write_json(io::stderr().lock(), value);
    }
    print_json(value)?;
    Err(RemoteError::ConfirmationRequired)
}

fn unchanged_profile<'a>(
    store: &'a mut ProfileStore,
    name: &str,
    old: &Profile,
) -> Result<&'a mut Profile, RemoteError> {
    store
        .profiles
        .get_mut(name)
        .filter(|profile| *profile == old)
        .ok_or_else(|| RemoteError::IdentityChanged(name.to_owned()))
}

pub struct ControlClient {
    http: Client,
    api_base: Url,
    credential_environment: String,
    credential: Zeroizing<String>,
}

impl ControlClient {
    #[cfg(test)]
    pub fn for_test(api_base: &str) -> Self {
        Self {
            http: http_client().unwrap(),
            api_base: Url::parse(api_base).unwrap(),
            credential_environment: "OWLAUTH_CONTROL_API_KEY".to_owned(),
            credential: Zeroizing::new(crate::test_http::OPERATOR.to_owned()),
        }
    }

    pub fn connect(
        name: Option<&str>,
        before_credential: impl FnOnce(&str, &Url) -> Result<(), RemoteError>,
    ) -> Result<Self, RemoteError> {
        let store = load_store(&store_path()?)?;
        let (name, profile) = select_profile(&store, name)?;
        let http = http_client()?;
        let desc = profile.discover(&http, name)?;
        let api_base =
            Url::parse(&desc.api_base_url).map_err(|_| RemoteError::InvalidDescriptor)?;
        before_credential(name, &api_base)?;
        let credential = read_environment(&profile.credential_environment)?;
        if !is_operator_key(&credential) {
            return Err(RemoteError::WrongCredentialClass);
        }
        let api_base =
            Url::parse(&desc.api_base_url).map_err(|_| RemoteError::InvalidDescriptor)?;
        Ok(Self {
            http,
            api_base,
            credential_environment: profile.credential_environment.clone(),
            credential,
        })
    }

    pub fn read_secret(
        &self,
        env: Option<&str>,
        stdin: bool,
    ) -> Result<Option<Zeroizing<String>>, RemoteError> {
        let value = if let Some(name) = env {
            if name == self.credential_environment {
                return Err(RemoteError::OperatorCredentialReuse);
            }
            read_environment(name)?
        } else if stdin {
            read_secret_line(io::stdin().lock())?
        } else {
            return Ok(None);
        };
        if value.is_empty() || value.len() as u64 > MAX_SECRET_BYTES {
            return Err(RemoteError::InvalidSecret);
        }
        if *value == *self.credential {
            return Err(RemoteError::OperatorCredentialReuse);
        }
        Ok(Some(value))
    }

    fn url(&self, path: &[String]) -> Url {
        let mut url = self.api_base.clone();
        url.path_segments_mut()
            .expect("validated Control URL")
            .pop_if_empty()
            .extend(path);
        url
    }

    pub fn request(
        &self,
        method: Method,
        path: &[String],
        query: &[(&str, String)],
        body: Option<Vec<u8>>,
        key: Option<&str>,
    ) -> Result<Response, RemoteError> {
        let mut url = self.url(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let bearer = Zeroizing::new(format!("Bearer {}", *self.credential));
        let mut authorization =
            HeaderValue::from_str(&bearer).map_err(|_| RemoteError::WrongCredentialClass)?;
        authorization.set_sensitive(true);
        let mut request = self
            .http
            .request(method, url)
            .header(AUTHORIZATION, authorization)
            .header(ACCEPT, "application/json, application/problem+json");
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, "application/json").body(body);
        }
        if let Some(key) = key {
            request = request.header("Idempotency-Key", key);
        }
        request.send().map_err(|_| RemoteError::ApiTransport)
    }
}

fn read_secret_line(input: impl Read) -> Result<Zeroizing<String>, RemoteError> {
    let mut bytes = Zeroizing::new(
        read_bounded(input, MAX_SECRET_BYTES).map_err(|_| RemoteError::InvalidSecret)?,
    );
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| RemoteError::InvalidSecret)?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn validate_environment(name: &str) -> Result<(), RemoteError> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(RemoteError::InvalidCredentialEnvironment);
    }
    Ok(())
}

fn read_environment(name: &str) -> Result<Zeroizing<String>, RemoteError> {
    validate_environment(name)?;
    env::var(name)
        .map(Zeroizing::new)
        .map_err(|_| RemoteError::MissingEnvironment(name.to_owned()))
}

fn discover(client: &Client, endpoint: &Url) -> Result<ServiceDescriptor, RemoteError> {
    let response = client
        .get(
            endpoint
                .join(".well-known/owlauth")
                .map_err(|_| RemoteError::InvalidDescriptor)?,
        )
        .header(ACCEPT, "application/json")
        .send()
        .map_err(|_| RemoteError::DiscoveryTransport)?;
    if response.status() != StatusCode::OK {
        return Err(RemoteError::DiscoveryStatus(response.status().as_u16()));
    }
    if !has_content_type(&response, "application/json") {
        return Err(RemoteError::InvalidDescriptor);
    }
    let bytes = read_bounded(response, MAX_DESCRIPTOR_BYTES).map_err(|err| match err {
        BoundError::Io => RemoteError::DiscoveryTransport,
        BoundError::TooLarge => RemoteError::DescriptorTooLarge,
    })?;
    // Decode the shared DTO, but reject unreviewed extensions before releasing a credential.
    #[allow(
        clippy::zero_sized_map_values,
        reason = "wire representation is a JSON object; its values are validated below"
    )]
    let fields: BTreeMap<&str, serde::de::IgnoredAny> =
        serde_json::from_slice(&bytes).map_err(|_| RemoteError::InvalidDescriptor)?;
    if fields.keys().any(|field| {
        !matches!(
            *field,
            "schema_version"
                | "product"
                | "instance_id"
                | "api_base_url"
                | "api_versions"
                | "credential_class"
                | "mcp_url"
        )
    }) {
        return Err(RemoteError::InvalidDescriptor);
    }
    let desc: ServiceDescriptor =
        serde_json::from_slice(&bytes).map_err(|_| RemoteError::InvalidDescriptor)?;
    validate_descriptor(endpoint, &desc)?;
    Ok(desc)
}

fn validate_descriptor(endpoint: &Url, desc: &ServiceDescriptor) -> Result<(), RemoteError> {
    if desc.schema_version != "1"
        || desc.product != "owlauth-server"
        || desc.credential_class != "operator-api-key"
        || desc.instance_id.is_empty()
        || desc.instance_id.len() > 128
        || !desc.instance_id.bytes().all(|b| b.is_ascii_graphic())
        || desc.api_versions.len() > 8
        || !desc.api_versions.iter().any(|version| version == "v1")
        || desc.api_versions.iter().any(|version| {
            version.is_empty()
                || version.len() > 16
                || !version.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    {
        return Err(RemoteError::InvalidDescriptor);
    }
    validate_descriptor_url(endpoint, &desc.api_base_url, true)?;
    if let Some(mcp) = &desc.mcp_url {
        validate_descriptor_url(endpoint, mcp, false)?;
    }
    Ok(())
}

fn http_client() -> Result<Client, RemoteError> {
    Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("owlauth-cli/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| RemoteError::DiscoveryTransport)
}

pub fn decode<T: DeserializeOwned>(
    response: Response,
    expected_status: u16,
) -> Result<T, RemoteError> {
    let status = response.status().as_u16();
    if status == 204 && status == expected_status {
        return serde_json::from_slice(b"null").map_err(|_| RemoteError::InvalidApiResponse);
    }
    if status != expected_status {
        if response.status().is_client_error() || response.status().is_server_error() {
            return Err(problem(response, status)?);
        }
        return Err(RemoteError::ApiStatus(status));
    }
    if !has_content_type(&response, "application/json") {
        return Err(RemoteError::InvalidApiResponse);
    }
    let bytes = read_api_body(response)?;
    serde_json::from_slice(&bytes).map_err(|_| RemoteError::InvalidApiResponse)
}

fn problem(response: Response, status: u16) -> Result<RemoteError, RemoteError> {
    if !has_content_type(&response, "application/problem+json") {
        return Err(RemoteError::ApiStatus(status));
    }
    let bytes = read_api_body(response)?;
    let problem: ProblemDetails =
        serde_json::from_slice(&bytes).map_err(|_| RemoteError::ApiStatus(status))?;
    let safe_label =
        |s: &str, max| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control);
    if problem.status != status
        || !safe_label(&problem.code, 128)
        || !safe_label(&problem.detail, 1024)
        || !safe_label(&problem.request_id, 128)
    {
        return Err(RemoteError::ApiStatus(status));
    }
    Ok(RemoteError::ApiProblem {
        status,
        code: problem.code,
        detail: problem.detail,
        request_id: problem.request_id,
    })
}

fn has_content_type(response: &Response, expected: &str) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

fn read_api_body(response: Response) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_API_RESPONSE_BYTES)
    {
        return Err(RemoteError::ApiResponseTooLarge);
    }
    read_bounded(response, MAX_API_RESPONSE_BYTES).map_err(|err| match err {
        BoundError::Io => RemoteError::ApiTransport,
        BoundError::TooLarge => RemoteError::ApiResponseTooLarge,
    })
}

#[derive(Debug)]
enum BoundError {
    Io,
    TooLarge,
}

fn read_bounded(input: impl Read, limit: u64) -> Result<Zeroizing<Vec<u8>>, BoundError> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| BoundError::Io)?;
    if bytes.len() as u64 > limit {
        return Err(BoundError::TooLarge);
    }
    Ok(bytes)
}

fn validate_endpoint(value: &str) -> Result<Url, RemoteError> {
    if value.contains('%') || value.contains('\\') {
        return Err(RemoteError::InvalidEndpoint(
            "ambiguous encoding is not allowed",
        ));
    }
    let url = Url::parse(value).map_err(|_| RemoteError::InvalidEndpoint("must be a URL"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || url.host().is_none()
        || !(url.scheme() == "https" || (url.scheme() == "http" && is_loopback(&url)))
    {
        return Err(RemoteError::InvalidEndpoint(
            "must be an HTTPS origin (HTTP is allowed only on loopback)",
        ));
    }
    Ok(url)
}

fn validate_descriptor_url(
    endpoint: &Url,
    value: &str,
    trailing_slash: bool,
) -> Result<Url, RemoteError> {
    if value.contains('%') || value.contains('\\') {
        return Err(RemoteError::InvalidDescriptor);
    }
    let url = Url::parse(value).map_err(|_| RemoteError::InvalidDescriptor)?;
    if url.as_str() != value
        || !same_origin(endpoint, &url)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (trailing_slash && !url.path().ends_with('/'))
    {
        return Err(RemoteError::InvalidDescriptor);
    }
    Ok(url)
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(address)) => IpAddr::V4(address).is_loopback(),
        Some(Host::Ipv6(address)) => IpAddr::V6(address).is_loopback(),
        None => false,
    }
}

fn validate_profile_name(name: &str) -> Result<(), RemoteError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(RemoteError::InvalidProfileName);
    }
    Ok(())
}

fn is_operator_key(value: &str) -> bool {
    value.len() == "owl_ctrl_v1_".len() + 43
        && value.starts_with("owl_ctrl_v1_")
        && value["owl_ctrl_v1_".len()..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn select_profile<'a>(
    store: &'a ProfileStore,
    requested: Option<&str>,
) -> Result<(&'a str, &'a Profile), RemoteError> {
    let name = requested
        .or(store.current_profile.as_deref())
        .ok_or(RemoteError::NoSelectedProfile)?;
    let (stored_name, profile) = store
        .profiles
        .get_key_value(name)
        .ok_or_else(|| RemoteError::ProfileMissing(name.to_owned()))?;
    Ok((stored_name.as_str(), profile))
}

fn store_path() -> Result<PathBuf, RemoteError> {
    if let Some(directory) = env::var_os("OWLAUTH_CONFIG_DIR") {
        return Ok(PathBuf::from(directory).join("profiles.json"));
    }
    #[cfg(windows)]
    let base = env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")));
    base.map(|directory| directory.join("owlauth/profiles.json"))
        .ok_or(RemoteError::ProfileStorage)
}

fn load_store(path: &Path) -> Result<ProfileStore, RemoteError> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(ProfileStore::default()),
        Err(_) => return Err(RemoteError::ProfileStorage),
    };
    let metadata = file.metadata().map_err(|_| RemoteError::ProfileStorage)?;
    if !metadata.is_file() || metadata.len() > MAX_STORE_BYTES {
        return Err(RemoteError::ProfileStorage);
    }
    let bytes =
        read_bounded(&mut file, MAX_STORE_BYTES).map_err(|_| RemoteError::ProfileStorage)?;
    let store: ProfileStore =
        serde_json::from_slice(&bytes).map_err(|_| RemoteError::ProfileStorage)?;
    if store.schema_version != STORE_SCHEMA_VERSION
        || store
            .current_profile
            .as_ref()
            .is_some_and(|name| !store.profiles.contains_key(name))
        || store.profiles.iter().any(|(name, profile)| {
            validate_profile_name(name).is_err()
                || profile.product != "owlauth-server"
                || profile.credential_class != "operator-api-key"
                || validate_endpoint(&profile.endpoint).is_err()
                || validate_environment(&profile.credential_environment).is_err()
        })
    {
        return Err(RemoteError::ProfileStorage);
    }
    Ok(store)
}

fn mutate_store<T>(
    path: &Path,
    mutation: impl FnOnce(&mut ProfileStore) -> Result<T, RemoteError>,
) -> Result<T, RemoteError> {
    let parent = path.parent().ok_or(RemoteError::ProfileStorage)?;
    fs::create_dir_all(parent).map_err(|_| RemoteError::ProfileStorage)?;
    let lock_path = parent.join("profiles.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|_| RemoteError::ProfileStorage)?;
    lock.lock().map_err(|_| RemoteError::ProfileStorage)?;
    let mut store = load_store(path)?;
    let output = mutation(&mut store)?;
    save_store(path, &store)?;
    Ok(output)
}

fn save_store(path: &Path, store: &ProfileStore) -> Result<(), RemoteError> {
    let parent = path.parent().ok_or(RemoteError::ProfileStorage)?;
    let mut temporary = NamedTempFile::new_in(parent).map_err(|_| RemoteError::ProfileStorage)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| RemoteError::ProfileStorage)?;
    }
    serde_json::to_writer_pretty(&mut temporary, store).map_err(|_| RemoteError::ProfileStorage)?;
    temporary
        .write_all(b"\n")
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| RemoteError::ProfileStorage)?;
    temporary
        .persist(path)
        .map_err(|_| RemoteError::ProfileStorage)?;
    Ok(())
}

pub fn print_json(value: &impl Serialize) -> Result<(), RemoteError> {
    write_json(io::stdout().lock(), value)
}

pub fn write_json(mut output: impl Write, value: &impl Serialize) -> Result<(), RemoteError> {
    serde_json::to_writer_pretty(&mut output, value).map_err(|_| RemoteError::Output)?;
    writeln!(output).map_err(|_| RemoteError::Output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_policy() {
        for allowed in [
            "https://admin.example.com",
            "http://127.0.0.1:8081",
            "http://[::1]:8081/",
        ] {
            assert!(validate_endpoint(allowed).is_ok(), "{allowed}");
        }
        for rejected in [
            "http://admin.example.com",
            "https://admin.example.com/control/",
            "https://user@admin.example.com/",
            "https://admin.example.com/#fragment",
        ] {
            assert!(validate_endpoint(rejected).is_err(), "{rejected}");
        }
    }

    #[test]
    fn stdin_secret_preserves_whitespace_except_final_line_end() {
        assert_eq!(
            &*read_secret_line(&b" secret  \r\n"[..]).unwrap(),
            " secret  "
        );
        assert_eq!(&*read_secret_line(&b"a\nb\n"[..]).unwrap(), "a\nb");
        assert!(read_secret_line(&[255][..]).is_err());
        assert!(matches!(
            read_bounded(&b"12345"[..], 4),
            Err(BoundError::TooLarge)
        ));
    }
}
