//! Shared validation for prepared assets at build time and for embedded bytes at startup.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Manifest {
    schema_version: u8,
    plane: String,
    pub entry: String,
    pub scripts: Vec<String>,
    pub stylesheets: Vec<String>,
    asset_set_sha256: String,
    pub files: Vec<Asset>,
}

impl Manifest {
    pub(crate) fn validate_inventory(
        &self,
        paths: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<(), String> {
        let mut missing = self
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<BTreeSet<_>>();
        missing.insert("server-manifest.json");
        for path in paths {
            if !missing.remove(path.as_ref()) {
                return Err(format!("unexpected asset path: {}", path.as_ref()));
            }
        }
        if let Some(path) = missing.first() {
            return Err(format!("missing asset path: {path}"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Asset {
    pub path: String,
    pub mime: String,
    pub bytes: usize,
    sha256: String,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len() * 2),
        |mut output, byte| {
            write!(output, "{byte:02x}").expect("writing to a string cannot fail");
            output
        },
    )
}

fn mime(extension: &str) -> Option<&'static str> {
    Some(match extension {
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        _ => return None,
    })
}

pub(crate) fn validate<B: AsRef<[u8]>>(
    raw: &[u8],
    plane: &str,
    mut read: impl FnMut(&str) -> Result<B, String>,
) -> Result<Manifest, String> {
    let manifest: Manifest = serde_json::from_slice(raw).map_err(|error| error.to_string())?;
    if manifest.schema_version != 1 || manifest.plane != plane {
        return Err(format!("invalid {plane} manifest version or plane"));
    }
    let mut files = BTreeMap::new();
    let prefix = format!("assets/{plane}-");
    for file in &manifest.files {
        let Some((stem, extension)) = file
            .path
            .strip_prefix(&prefix)
            .and_then(|name| name.rsplit_once('.'))
        else {
            return Err(format!("invalid {plane} asset path: {}", file.path));
        };
        if stem.len() < 8
            || !stem
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            || mime(extension) != Some(file.mime.as_str())
            || files.insert(file.path.as_str(), file).is_some()
        {
            return Err(format!("invalid or duplicate {plane} asset: {}", file.path));
        }
        let data = read(&file.path)?;
        let bytes = data.as_ref();
        if bytes.len() != file.bytes || hex(&Sha256::digest(bytes)) != file.sha256 {
            return Err(format!(
                "{plane} asset length or SHA-256 mismatch: {}",
                file.path
            ));
        }
    }
    if !manifest.scripts.contains(&manifest.entry)
        || manifest
            .scripts
            .iter()
            .any(|path| files.get(path.as_str()).map(|file| file.mime.as_str()) != mime("js"))
        || manifest
            .stylesheets
            .iter()
            .any(|path| files.get(path.as_str()).map(|file| file.mime.as_str()) != mime("css"))
    {
        return Err(format!("invalid {plane} shell asset references"));
    }
    let mut digest = Sha256::new();
    for file in files.values() {
        digest.update(file.path.as_bytes());
        digest.update(b"\0");
        digest.update(file.sha256.as_bytes());
        digest.update(b"\n");
    }
    if hex(&digest.finalize()) != manifest.asset_set_sha256 {
        return Err(format!("{plane} asset set SHA-256 mismatch"));
    }
    Ok(manifest)
}
