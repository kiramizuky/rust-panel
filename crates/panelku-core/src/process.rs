use crate::guard::OwnedLockGuard;
use chrono::Utc;
use dashmap::DashMap;
use serde::Serialize;
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::broadcast;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessStep {
    pub index: usize,
    pub label: String,
    pub status: String, // "pending" | "running" | "done" | "failed"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessLogLine {
    pub ts: String,
    pub stream: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessState {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub status: String, // "running" | "completed" | "failed"
    pub progress: u8,
    pub steps: Vec<ProcessStep>,
    pub logs: Vec<ProcessLogLine>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub error: Option<String>,
}

/// Real-time multi-step process & log tracker compatible with LP.ProcessModal.
#[derive(Clone)]
pub struct ProcessRunner {
    processes: Arc<DashMap<String, Arc<RwLock<ProcessState>>>>,
    cancel_txs: Arc<DashMap<String, tokio::sync::oneshot::Sender<()>>>,
    tx: broadcast::Sender<ProcessState>,
}

impl Default for ProcessRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessRunner {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            processes: Arc::new(DashMap::new()),
            cancel_txs: Arc::new(DashMap::new()),
            tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ProcessState> {
        self.tx.subscribe()
    }

    pub fn create(
        &self,
        title: impl Into<String>,
        subtitle: impl Into<String>,
        steps: Vec<String>,
    ) -> ProcessHandle {
        let id = format!("proc_{}", Uuid::new_v4().simple());
        let state = ProcessState {
            id: id.clone(),
            title: title.into(),
            subtitle: subtitle.into(),
            status: "running".to_string(),
            progress: 0,
            steps: steps
                .into_iter()
                .enumerate()
                .map(|(index, label)| ProcessStep {
                    index,
                    label,
                    status: "pending".to_string(),
                    detail: String::new(),
                })
                .collect(),
            logs: Vec::new(),
            started_at: Utc::now().to_rfc3339(),
            finished_at: None,
            error: None,
        };

        let cell = Arc::new(RwLock::new(state.clone()));
        self.processes.insert(id, cell.clone());
        let _ = self.tx.send(state);

        ProcessHandle {
            state: cell,
            tx: self.tx.clone(),
        }
    }

    pub fn get(&self, id: &str) -> Option<ProcessState> {
        self.processes
            .get(id)
            .and_then(|entry| entry.read().ok().map(|s| s.clone()))
    }

    pub fn list_all(&self) -> Vec<ProcessState> {
        let mut list: Vec<ProcessState> = self
            .processes
            .iter()
            .filter_map(|entry| entry.value().read().ok().map(|s| s.clone()))
            .collect();
        list.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        list
    }

    pub fn cancel(&self, id: &str) -> bool {
        if let Some((_, tx)) = self.cancel_txs.remove(id) {
            let _ = tx.send(());
            return true;
        }
        if let Some(entry) = self.processes.get(id) {
            if let Ok(mut s) = entry.write() {
                if s.status == "running" {
                    for step in &mut s.steps {
                        if step.status == "running" {
                            step.status = "failed".to_string();
                        }
                    }
                    s.status = "cancelled".to_string();
                    s.error = Some("Process cancelled by user".to_string());
                    s.finished_at = Some(Utc::now().to_rfc3339());
                    s.logs.push(ProcessLogLine {
                        ts: Utc::now().format("%H:%M:%S").to_string(),
                        stream: "info".to_string(),
                        text: "Process cancelled by user".to_string(),
                    });
                    let _ = self.tx.send(s.clone());
                    return true;
                }
            }
        }
        false
    }

    /// Spawn a background command, streaming stdout/stderr into ProcessState
    /// and holding the optional OwnedLockGuard until the command exits.
    pub async fn spawn_command(
        &self,
        title: impl Into<String>,
        program: impl Into<String>,
        args: Vec<String>,
        lock_guard: Option<OwnedLockGuard>,
    ) -> String {
        let title_str = title.into();
        let prog_str = program.into();
        let proc_handle = self.create(
            title_str.clone(),
            format!("Running {prog_str}"),
            vec![format!("Execute {prog_str}"), "Complete".to_string()],
        );
        let id = proc_handle.id();
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
        self.cancel_txs.insert(id.clone(), cancel_tx);
        let cancel_map = self.cancel_txs.clone();
        let task_id = id.clone();

        tokio::spawn(async move {
            let _guard = lock_guard;
            proc_handle.start_step(0, format!("Spawning {prog_str}..."));

            let mut cmd = Command::new(&prog_str);
            cmd.args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            match cmd.spawn() {
                Ok(mut child) => {
                    let stdout_task = child.stdout.take().map(|out| {
                        let h = proc_handle.clone();
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(out).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                h.log(line, "stdout");
                            }
                        })
                    });

                    let stderr_task = child.stderr.take().map(|err| {
                        let h = proc_handle.clone();
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(err).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                h.log(line, "stderr");
                            }
                        })
                    });

                    tokio::select! {
                        status = child.wait() => {
                            cancel_map.remove(&task_id);
                            if let Some(t) = stdout_task {
                                let _ = t.await;
                            }
                            if let Some(t) = stderr_task {
                                let _ = t.await;
                            }

                            match status {
                                Ok(s) if s.success() => {
                                    proc_handle.complete_step(0, "Exited with code 0");
                                    proc_handle.start_step(1, "Finalizing");
                                    proc_handle.finish(format!("{title_str} completed successfully"));
                                }
                                Ok(s) => {
                                    let code = s.code().unwrap_or(1);
                                    proc_handle.fail(format!("Process exited with code {code}"));
                                }
                                Err(e) => {
                                    proc_handle.fail(format!("Failed waiting for process: {e}"));
                                }
                            }
                        }
                        _ = &mut cancel_rx => {
                            cancel_map.remove(&task_id);
                            let _ = child.kill().await;
                            if let Some(t) = stdout_task {
                                let _ = t.await;
                            }
                            if let Some(t) = stderr_task {
                                let _ = t.await;
                            }
                            proc_handle.cancel("Process cancelled by user");
                        }
                    }
                }
                Err(e) => {
                    cancel_map.remove(&task_id);
                    proc_handle.fail(format!("Failed to spawn {prog_str}: {e}"));
                }
            }
        });

        id
    }
}

#[derive(Clone)]
pub struct ProcessHandle {
    state: Arc<RwLock<ProcessState>>,
    tx: broadcast::Sender<ProcessState>,
}

impl ProcessHandle {
    pub fn id(&self) -> String {
        self.state.read().map(|s| s.id.clone()).unwrap_or_default()
    }

    fn emit(&self, guard: &ProcessState) {
        let _ = self.tx.send(guard.clone());
    }

    fn recalc_progress(state: &mut ProcessState) {
        if state.steps.is_empty() {
            return;
        }
        let total = state.steps.len() as f32;
        let done = state.steps.iter().filter(|s| s.status == "done").count() as f32;
        let running = state.steps.iter().filter(|s| s.status == "running").count() as f32;
        state.progress = (((done + running * 0.4) / total) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u8;
    }

    pub fn start_step(&self, index: usize, detail: impl Into<String>) {
        if let Ok(mut s) = self.state.write() {
            if let Some(step) = s.steps.get_mut(index) {
                step.status = "running".to_string();
                step.detail = detail.into();
                Self::recalc_progress(&mut s);
                self.emit(&s);
            }
        }
    }

    pub fn complete_step(&self, index: usize, detail: impl Into<String>) {
        if let Ok(mut s) = self.state.write() {
            if let Some(step) = s.steps.get_mut(index) {
                step.status = "done".to_string();
                let d = detail.into();
                if !d.is_empty() {
                    step.detail = d;
                }
                Self::recalc_progress(&mut s);
                self.emit(&s);
            }
        }
    }

    pub fn log(&self, text: impl Into<String>, stream: impl Into<String>) {
        if let Ok(mut s) = self.state.write() {
            let ts = Utc::now().format("%H:%M:%S").to_string();
            let stream_str = stream.into();
            for line in text.into().lines() {
                if !line.is_empty() {
                    s.logs.push(ProcessLogLine {
                        ts: ts.clone(),
                        stream: stream_str.clone(),
                        text: line.to_string(),
                    });
                }
            }
            if s.logs.len() > 500 {
                let drop_count = s.logs.len() - 500;
                s.logs.drain(0..drop_count);
            }
            self.emit(&s);
        }
    }

    pub fn finish(&self, summary: impl Into<String>) {
        if let Ok(mut s) = self.state.write() {
            for step in &mut s.steps {
                if step.status == "pending" || step.status == "running" {
                    step.status = "done".to_string();
                }
            }
            s.status = "completed".to_string();
            s.progress = 100;
            s.finished_at = Some(Utc::now().to_rfc3339());
            let sum = summary.into();
            if !sum.is_empty() {
                s.logs.push(ProcessLogLine {
                    ts: Utc::now().format("%H:%M:%S").to_string(),
                    stream: "info".to_string(),
                    text: sum,
                });
            }
            self.emit(&s);
        }
    }

    pub fn fail(&self, err_msg: impl Into<String>) {
        let msg = err_msg.into();
        if let Ok(mut s) = self.state.write() {
            for step in &mut s.steps {
                if step.status == "running" {
                    step.status = "failed".to_string();
                }
            }
            s.status = "failed".to_string();
            s.error = Some(msg.clone());
            s.finished_at = Some(Utc::now().to_rfc3339());
            s.logs.push(ProcessLogLine {
                ts: Utc::now().format("%H:%M:%S").to_string(),
                stream: "stderr".to_string(),
                text: format!("ERROR: {msg}"),
            });
            self.emit(&s);
        }
    }

    pub fn cancel(&self, reason: impl Into<String>) {
        let msg = reason.into();
        if let Ok(mut s) = self.state.write() {
            for step in &mut s.steps {
                if step.status == "running" {
                    step.status = "failed".to_string();
                }
            }
            s.status = "cancelled".to_string();
            s.error = Some(msg.clone());
            s.finished_at = Some(Utc::now().to_rfc3339());
            s.logs.push(ProcessLogLine {
                ts: Utc::now().format("%H:%M:%S").to_string(),
                stream: "info".to_string(),
                text: msg,
            });
            self.emit(&s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_runner_tracks_steps_and_completion() {
        let runner = ProcessRunner::new();
        let handle = runner.create("Test Job", "Testing", vec!["Step 1".into(), "Step 2".into()]);
        handle.start_step(0, "Working");
        handle.complete_step(0, "Done 1");
        handle.log("hello world", "stdout");
        handle.finish("All done");

        let state = runner.get(&handle.id()).expect("state exists");
        assert_eq!(state.status, "completed");
        assert_eq!(state.progress, 100);
        assert_eq!(state.steps[0].status, "done");
        assert_eq!(state.steps[1].status, "done");
        assert_eq!(state.logs.len(), 2);
    }

    #[test]
    fn process_runner_lists_and_cancels() {
        let runner = ProcessRunner::new();
        let h1 = runner.create("Job 1", "Sub 1", vec!["Step".into()]);
        let h2 = runner.create("Job 2", "Sub 2", vec!["Step".into()]);
        assert_eq!(runner.list_all().len(), 2);
        assert!(runner.cancel(&h1.id()));
        assert_eq!(runner.get(&h1.id()).unwrap().status, "cancelled");
        assert!(!runner.cancel(&h1.id()));
        h2.finish("Done");
        assert!(!runner.cancel(&h2.id()));
    }
}
