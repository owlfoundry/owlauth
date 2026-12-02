#[path = "src/web_manifest.rs"]
mod web_manifest;

use std::{fs, io, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=migrations");
    for plane in ["runtime", "control"] {
        let root = Path::new("web/dist").join(plane);
        // Watch the whole tree, including files added or deleted by a rebuild.
        println!("cargo:rerun-if-changed={}", root.display());
        if let Err(error) = validate_tree(&root, plane) {
            panic!(
                "Invalid prepared {plane} web assets: {error}; rebuild the hosted-web assets before compiling OwlAuth"
            );
        }
    }
}

fn validate_tree(root: &Path, plane: &str) -> Result<(), String> {
    let mut filenames = Vec::new();
    list_files(root, "", &mut filenames).map_err(|error| format!("{}: {error}", root.display()))?;
    let read = |relative: &str| {
        let path = root.join(relative);
        fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))
    };
    let manifest = web_manifest::validate(&read("server-manifest.json")?, plane, read)?;
    manifest.validate_inventory(
        filenames
            .iter()
            .filter(|file| file.as_str() != ".vite/manifest.json"),
    )
}

fn list_files(root: &Path, prefix: &str, files: &mut Vec<String>) -> io::Result<()> {
    if !fs::symlink_metadata(root)?.is_dir() {
        return Err(io::Error::other(format!(
            "not a directory: {}",
            root.display()
        )));
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("non-UTF-8 asset path"))?;
        let kind = entry.file_type()?;
        if kind.is_file() {
            files.push(format!("{prefix}{name}"));
        } else if kind.is_dir() && prefix.is_empty() && matches!(name.as_str(), "assets" | ".vite")
        {
            list_files(&entry.path(), &format!("{name}/"), files)?;
        } else {
            return Err(io::Error::other(format!(
                "unexpected asset path: {prefix}{name}"
            )));
        }
    }
    Ok(())
}
