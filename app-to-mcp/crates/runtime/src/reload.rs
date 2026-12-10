//! Spec file store with mtime / version hot-reload.

use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

use app_to_mcp_spec::AppSpec;

use crate::Error;

#[derive(Debug)]
struct Snapshot {
    spec: AppSpec,
    mtime: Option<SystemTime>,
}

/// Shared, reloadable view of the YAML on disk.
#[derive(Debug)]
pub struct SpecStore {
    path: PathBuf,
    inner: RwLock<Snapshot>,
}

impl SpecStore {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, Error> {
        let path = path.into();
        let spec = AppSpec::from_path(&path)?;
        let mtime = std::fs::metadata(&path)
            .ok()
            .and_then(|meta| meta.modified().ok());
        Ok(Self {
            path,
            inner: RwLock::new(Snapshot { spec, mtime }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the current spec, reloading from disk when mtime or `app.version` changed.
    pub fn current(&self) -> Result<AppSpec, Error> {
        let disk_mtime = std::fs::metadata(&self.path)
            .ok()
            .and_then(|meta| meta.modified().ok());

        {
            let guard = self.inner.read().expect("spec lock");
            if disk_mtime.is_some() && disk_mtime == guard.mtime {
                return Ok(guard.spec.clone());
            }
        }

        let fresh = AppSpec::from_path(&self.path)?;
        let mut guard = self.inner.write().expect("spec lock");
        // Another thread may have reloaded already.
        if disk_mtime.is_some()
            && disk_mtime == guard.mtime
            && fresh.app.version == guard.spec.app.version
        {
            return Ok(guard.spec.clone());
        }
        tracing::info!(
            path = %self.path.display(),
            version = fresh.app.version,
            "reloaded app spec"
        );
        guard.spec = fresh.clone();
        guard.mtime = disk_mtime;
        Ok(fresh)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn reloads_when_version_bumps() {
        let dir = std::env::temp_dir().join(format!("app-to-mcp-reload-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("spec.yaml");
        let yaml_v1 = r#"
spec: app-to-mcp/v0
app:
  id: demo
  name: Demo
  origin: https://demo.example
  version: 1
auth:
  kind: none
tools: []
"#;
        std::fs::write(&path, yaml_v1).unwrap();
        let store = SpecStore::load(&path).unwrap();
        assert_eq!(store.current().unwrap().app.version, 1);

        // Ensure mtime can change on coarse filesystems.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut file = std::fs::File::create(&path).unwrap();
        write!(file, "{}", yaml_v1.replace("version: 1", "version: 2")).unwrap();
        file.sync_all().unwrap();
        drop(file);

        assert_eq!(store.current().unwrap().app.version, 2);
    }
}
