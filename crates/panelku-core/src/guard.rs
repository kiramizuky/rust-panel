use dashmap::DashMap;
use serde::Serialize;
use std::future::Future;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;

/// Per-resource async lock registry (equivalent to ModuleGuard.withLock in JS).
#[derive(Debug, Default)]
pub struct ResourceLocks {
    active: DashMap<String, i64>,
}

impl ResourceLocks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_acquire(&self, key: &str) -> Result<LockGuard<'_>, String> {
        use dashmap::mapref::entry::Entry;
        match self.active.entry(key.to_string()) {
            Entry::Occupied(_) => Err(format!("Operation already in progress for {key}")),
            Entry::Vacant(v) => {
                v.insert(chrono::Utc::now().timestamp_millis());
                Ok(LockGuard {
                    locks: self,
                    key: key.to_string(),
                })
            }
        }
    }

    /// Acquire an owned ('static) lock guard suitable for background tokio tasks.
    pub fn try_acquire_owned(self: &Arc<Self>, key: &str) -> Result<OwnedLockGuard, String> {
        use dashmap::mapref::entry::Entry;
        match self.active.entry(key.to_string()) {
            Entry::Occupied(_) => Err(format!("Operation already in progress for {key}")),
            Entry::Vacant(v) => {
                v.insert(chrono::Utc::now().timestamp_millis());
                Ok(OwnedLockGuard {
                    locks: Arc::clone(self),
                    key: key.to_string(),
                })
            }
        }
    }
}

pub struct LockGuard<'a> {
    locks: &'a ResourceLocks,
    key: String,
}

impl Drop for LockGuard<'_> {
    fn drop(&mut self) {
        self.locks.active.remove(&self.key);
    }
}

pub struct OwnedLockGuard {
    locks: Arc<ResourceLocks>,
    key: String,
}

impl Drop for OwnedLockGuard {
    fn drop(&mut self) {
        self.locks.active.remove(&self.key);
    }
}

#[derive(Debug, Serialize)]
pub struct GuardResult<T: Serialize> {
    pub ok: bool,
    pub status: &'static str,
    pub data: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Run an async operation with timeout protection and graceful fallback.
pub async fn guard_async<T, F, Fut>(
    module_name: &str,
    timeout_ms: u64,
    fallback: T,
    op: F,
) -> GuardResult<T>
where
    T: Serialize,
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    match tokio::time::timeout(Duration::from_millis(timeout_ms), op()).await {
        Ok(Ok(data)) => GuardResult {
            ok: true,
            status: "ok",
            data,
            error: None,
        },
        Ok(Err(err)) => {
            tracing::warn!(module = module_name, error = %err, "ModuleGuard caught error");
            GuardResult {
                ok: false,
                status: "degraded",
                data: fallback,
                error: Some(err.to_string()),
            }
        }
        Err(_) => {
            let msg = format!("{module_name} operation timed out after {timeout_ms}ms");
            tracing::warn!(module = module_name, "{msg}");
            GuardResult {
                ok: false,
                status: "degraded",
                data: fallback,
                error: Some(msg),
            }
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CommandOutput {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// Execute a system binary directly without shell interpolation.
pub async fn run_safe_command(cmd: &str, args: &[&str], timeout_ms: u64) -> CommandOutput {
    let fut = Command::new(cmd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();

    match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok(Ok(out)) => CommandOutput {
            ok: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            exit_code: out.status.code().unwrap_or(1),
        },
        Ok(Err(err)) => CommandOutput {
            ok: false,
            stdout: String::new(),
            stderr: err.to_string(),
            exit_code: 1,
        },
        Err(_) => CommandOutput {
            ok: false,
            stdout: String::new(),
            stderr: format!("Command {cmd} timed out after {timeout_ms}ms"),
            exit_code: 124,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_lock_prevents_concurrent_access_and_releases_on_drop() {
        let locks = Arc::new(ResourceLocks::new());
        {
            let _g1 = locks
                .try_acquire("plugin:php-manager")
                .expect("first lock succeeds");
            assert!(locks.try_acquire("plugin:php-manager").is_err());
            assert!(locks.try_acquire_owned("plugin:php-manager").is_err());
        }
        {
            let _g2 = locks
                .try_acquire_owned("plugin:php-manager")
                .expect("owned lock succeeds after drop");
            assert!(locks.try_acquire("plugin:php-manager").is_err());
        }
        let _g3 = locks
            .try_acquire("plugin:php-manager")
            .expect("lock released after owned drop");
    }

    #[tokio::test]
    async fn guard_async_handles_ok_error_and_timeout() {
        let ok_res = guard_async("test-ok", 500, -1, || async { Ok(42) }).await;
        assert!(ok_res.ok);
        assert_eq!(ok_res.status, "ok");
        assert_eq!(ok_res.data, 42);
        assert!(ok_res.error.is_none());

        let err_res = guard_async("test-err", 500, -1, || async {
            Err::<i32, _>(anyhow::anyhow!("boom"))
        })
        .await;
        assert!(!err_res.ok);
        assert_eq!(err_res.status, "degraded");
        assert_eq!(err_res.data, -1);
        assert!(err_res.error.as_deref().unwrap_or("").contains("boom"));

        let timeout_res = guard_async("test-timeout", 20, 0, || async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(99)
        })
        .await;
        assert!(!timeout_res.ok);
        assert_eq!(timeout_res.status, "degraded");
        assert_eq!(timeout_res.data, 0);
        assert!(timeout_res
            .error
            .as_deref()
            .unwrap_or("")
            .contains("timed out"));
    }
}
