//! Only this module can resolve public hosted-web assets.
use std::{borrow::Cow, fmt::Write as _, sync::LazyLock};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::OriginalUri,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use owlauth_types::presentation::HostedPresentation;
use rust_embed::Embed;
use sha2::{Digest as _, Sha256};
use tower_http::compression::CompressionLayer;

use crate::web_manifest::{self, Manifest};

const OWLAUTH_FAVICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="15" fill="#13201c"/><path fill="#f7faf9" fill-rule="evenodd" d="M14 16 32 26 50 16v16.5C50 42.8 42.2 50.1 32 51.8 21.8 50.1 14 42.8 14 32.5V16Zm5.6 9.5v7c0 6.9 5.3 12.2 12.4 13.6 7.1-1.4 12.4-6.7 12.4-13.6v-7L32 32.4 19.6 25.5Z"/><circle cx="24.6" cy="34.1" r="3.9" fill="#f7faf9"/><circle cx="39.4" cy="34.1" r="3.9" fill="#f7faf9"/><path fill="#2dd4bf" d="m32 35.2 3.4 4.5-3.4 4.7-3.4-4.7 3.4-4.5Z"/></svg>"##;

#[derive(Embed)]
#[folder = "web/dist/runtime"]
#[exclude = ".vite/*"]
struct RuntimeAssets;

#[derive(Embed)]
#[folder = "web/dist/control"]
#[exclude = ".vite/*"]
struct ControlAssets;

#[derive(Clone, Copy)]
pub(crate) enum Plane {
    Runtime,
    Control,
}

static RUNTIME: LazyLock<Manifest> = LazyLock::new(|| manifest::<RuntimeAssets>("runtime"));
static CONTROL: LazyLock<Manifest> = LazyLock::new(|| manifest::<ControlAssets>("control"));
static FAVICON_PATH: LazyLock<String> = LazyLock::new(|| {
    let digest = Sha256::digest(OWLAUTH_FAVICON.as_bytes());
    format!(
        "assets/owlauth-favicon-{}.svg",
        web_manifest::hex(&digest[..12])
    )
});

fn manifest<E: Embed>(plane: &str) -> Manifest {
    let read = |path: &str| {
        E::get(path)
            .map(|file| file.data)
            .ok_or_else(|| format!("missing embedded {plane} file: {path}"))
    };
    read("server-manifest.json")
        .and_then(|raw| web_manifest::validate(&raw, plane, read))
        .and_then(|manifest| {
            manifest.validate_inventory(E::iter())?;
            Ok(manifest)
        })
        .unwrap_or_else(|error| panic!("invalid embedded web assets: {error}"))
}

pub(crate) fn initialize() {
    LazyLock::force(&RUNTIME);
    LazyLock::force(&CONTROL);
    LazyLock::force(&FAVICON_PATH);
}

impl Plane {
    fn manifest(self) -> &'static Manifest {
        match self {
            Self::Runtime => &RUNTIME,
            Self::Control => &CONTROL,
        }
    }

    fn data(self, path: &str) -> Option<Bytes> {
        let file = match self {
            Self::Runtime => RuntimeAssets::get(path),
            Self::Control => ControlAssets::get(path),
        }?;
        Some(match file.data {
            Cow::Borrowed(data) => Bytes::from_static(data),
            Cow::Owned(data) => Bytes::from(data),
        })
    }
}

pub(crate) fn document_headers(headers: &mut HeaderMap) {
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'; worker-src 'none'; manifest-src 'none'",
        ),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

pub(crate) fn shell(
    plane: Plane,
    base: &str,
    context: Option<(&str, &str, &HostedPresentation)>,
) -> Response {
    let manifest = plane.manifest();
    let (base_meta, subpath, title) = match plane {
        Plane::Runtime => (
            "owlauth-runtime-base",
            "auth/",
            "OwlAuth Hosted Authentication",
        ),
        Plane::Control => (
            "owlauth-control-base",
            "console/",
            "OwlAuth Management Console",
        ),
    };
    let prefix = format!("{}/{subpath}", base.trim_end_matches('/'));
    let asset_url = |path: &str| escape(&format!("{prefix}{path}"));
    let attributes = if matches!(plane, Plane::Runtime) {
        let default = HostedPresentation::default();
        let presentation = context.map_or(&default, |(_, _, presentation)| presentation);
        format!(
            " data-theme=\"{}\" data-color-scheme=\"{}\" data-surface=\"{}\"",
            presentation.accent_theme.as_str(),
            presentation.color_scheme.as_str(),
            presentation.surface_style.as_str()
        )
    } else {
        String::new()
    };
    let mut html = format!(
        "<!doctype html><html lang=\"en\"{attributes}><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{title}</title><meta name=\"{base_meta}\" content=\"{}\"><link rel=\"icon\" href=\"{}\">",
        escape(base),
        asset_url(&FAVICON_PATH)
    );
    for path in &manifest.stylesheets {
        write!(
            html,
            "<link rel=\"stylesheet\" href=\"{}\">",
            asset_url(path)
        )
        .expect("String write");
    }
    for path in manifest
        .scripts
        .iter()
        .filter(|path| **path != manifest.entry)
    {
        write!(
            html,
            "<link rel=\"modulepreload\" href=\"{}\">",
            asset_url(path)
        )
        .expect("String write");
    }
    if let Some((flow, bootstrap, _)) = context {
        let flow = escape(flow);
        let bootstrap = escape(bootstrap);
        write!(html, "<meta name=\"owlauth-runtime-flow\" content=\"{flow}\"><meta name=\"owlauth-runtime-bootstrap\" content=\"{bootstrap}\">").expect("String write");
    }
    write!(html, "</head><body><div id=\"owlauth-root\"></div><script type=\"module\" src=\"{}\"></script></body></html>", asset_url(&manifest.entry)).expect("String write");
    let mut response = Html(html).into_response();
    document_headers(response.headers_mut());
    response
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(crate) fn assets(plane: Plane) -> Router {
    let (mount, empty, directory) = match plane {
        Plane::Runtime => ("/auth/assets/{*path}", "/auth/assets", "/auth/assets/"),
        Plane::Control => (
            "/console/assets/{*path}",
            "/console/assets",
            "/console/assets/",
        ),
    };
    Router::new()
        .route(
            mount,
            get(move |OriginalUri(uri): OriginalUri| async move {
                // Match the raw external path. Percent-encoded aliases are not manifest paths.
                uri.path()
                    .strip_prefix(directory)
                    .map_or_else(missing, |path| asset(plane, &format!("assets/{path}")))
            }),
        )
        .route(empty, get(|| async { missing() }))
        .route(directory, get(|| async { missing() }))
        .layer(CompressionLayer::new().br(true).gzip(true))
}

fn missing() -> Response {
    (
        StatusCode::NOT_FOUND,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
    )
        .into_response()
}

fn asset(plane: Plane, path: &str) -> Response {
    if path == FAVICON_PATH.as_str() {
        return immutable(
            Bytes::from_static(OWLAUTH_FAVICON.as_bytes()),
            "image/svg+xml",
        );
    }
    let Some(file) = plane.manifest().files.iter().find(|file| file.path == path) else {
        return missing();
    };
    immutable(
        plane.data(path).expect("validated embedded file"),
        &file.mime,
    )
}

fn immutable(data: Bytes, mime: &str) -> Response {
    let len = data.len();
    let mut response = Response::new(Body::from(data));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, mime.parse().expect("validated MIME"));
    headers.insert(header::CONTENT_LENGTH, len.into());
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[test]
    fn validates_both_manifests_and_rejects_altered_bytes_or_plane() {
        initialize();
        let raw = RuntimeAssets::get("server-manifest.json").unwrap().data;
        let altered = web_manifest::validate(&raw, "runtime", |path| {
            let mut data = RuntimeAssets::get(path).unwrap().data.into_owned();
            data[0] ^= 1;
            Ok(data)
        });
        assert!(altered.err().unwrap().contains("SHA-256 mismatch"));
        let wrong_plane = web_manifest::validate::<Vec<u8>>(&raw, "control", |_| unreachable!());
        assert!(wrong_plane.is_err());
        let malformed = web_manifest::validate::<Vec<u8>>(b"{}", "runtime", |_| unreachable!());
        assert!(malformed.is_err());
        let paths = RuntimeAssets::iter().chain([Cow::Borrowed("assets/runtime-stale123.js.map")]);
        let extra = RUNTIME.validate_inventory(paths).unwrap_err();
        assert!(extra.contains("unexpected asset path"));
    }

    #[tokio::test]
    async fn html_shell_uses_external_assets_and_escapes_context_attributes() {
        let response = shell(
            Plane::Runtime,
            "/auth-base/",
            Some((
                "interaction",
                "\"'><svg onload='test'>&",
                &HostedPresentation::default(),
            )),
        );
        let headers = response.headers();
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("script-src 'self';"));
        assert!(csp.contains("form-action 'none';"));
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(headers["cross-origin-opener-policy"], "same-origin");
        let html = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let html = std::str::from_utf8(&html).unwrap();
        assert!(html.contains("&quot;&#39;&gt;&lt;svg onload=&#39;test&#39;&gt;&amp;"));
        assert!(!html.contains("<svg"));
        assert!(html.contains("<script type=\"module\" src=\"/auth-base/auth/assets/runtime-"));
        assert!(html.contains(FAVICON_PATH.as_str()));
    }

    #[test]
    fn assets_are_exact_and_plane_local() {
        assert_eq!(
            asset(Plane::Runtime, &RUNTIME.entry).status(),
            StatusCode::OK
        );
        assert_eq!(
            asset(Plane::Control, &RUNTIME.entry).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            asset(Plane::Runtime, &CONTROL.entry).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            asset(Plane::Runtime, "server-manifest.json").status(),
            StatusCode::NOT_FOUND
        );
        let favicon = asset(Plane::Control, &FAVICON_PATH);
        assert_eq!(favicon.headers()[header::CONTENT_TYPE], "image/svg+xml");
        assert_eq!(
            favicon.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        assert_eq!(
            asset(Plane::Control, "assets/owlauth-favicon.svg").status(),
            StatusCode::NOT_FOUND
        );
    }
}
