use crate::{json, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

// CLI paths may live below system aliases such as /tmp. Check the named
// entry itself and walk each relative artifact component in child().
fn check(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path)?.is_symlink() {
        return Err(format!("symlink refused: {}", path.display()).into());
    }
    Ok(())
}

pub fn child(dir: &Path, name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    if name.is_empty() || name.contains(['\\', ':']) ||
        path.components().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(format!("expected a relative artifact path inside the directory: {name}").into());
    }
    let mut file = dir.to_owned();
    for part in path.components() {
        file.push(part);
        check(&file)?;
    }
    Ok(file)
}

pub fn read(path: &Path) -> Result<String> {
    check(path)?;
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.len() > 8 * 1024 * 1024 {
        return Err(format!("expected regular file up to 8 MiB: {}", path.display()).into());
    }
    Ok(fs::read_to_string(path)?)
}

pub fn data(path: &Path) -> Result<json::Value> {
    json::parse(&read(path)?).map_err(|e| format!("{}: {e}", path.display()).into())
}

pub fn entries(dir: &Path) -> Result<Vec<PathBuf>> {
    // A trailing slash would otherwise make metadata follow a gallery alias.
    check(dir.components().as_path())?;
    let mut paths = fs::read_dir(dir)?
        .map(|e| e.map(|item| item.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    for path in &paths { check(path)?; }
    Ok(paths)
}

pub fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => { check(path)?; Ok(true) }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
