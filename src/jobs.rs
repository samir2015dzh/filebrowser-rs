//! Copy, move and delete run as background jobs, one at a time per slot, so closing the browser
//! does not interrupt them.

use crate::error::io_message;
use crate::fsops::Progress;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};

const KEEP: usize = 20;

pub struct Job {
    pub label: String,
    total: AtomicU64,
    done: AtomicU64,
    cancel: AtomicBool,
    /// `None` while queued or running.
    end: Mutex<Option<Result<(), String>>>,
    finished: Notify,
}

#[derive(Serialize)]
pub struct View {
    pub id: u64,
    pub label: String,
    pub total: u64,
    pub done: u64,
    pub finished: bool,
    pub error: Option<String>,
}

impl Progress for Job {
    fn bytes(&self, n: u64) -> bool {
        self.done.fetch_add(n, Relaxed);
        !self.cancel.load(Relaxed)
    }
}

impl Job {
    pub fn set_total(&self, n: u64) {
        self.total.store(n, Relaxed);
    }

    fn view(&self, id: u64) -> View {
        let end = self.end.lock().unwrap().clone();
        View {
            id,
            label: self.label.clone(),
            total: self.total.load(Relaxed),
            done: self.done.load(Relaxed),
            finished: end.is_some(),
            error: end.and_then(|e| e.err()),
        }
    }
}

pub struct Jobs {
    all: Mutex<(u64, BTreeMap<u64, Arc<Job>>)>,
    slots: Arc<Semaphore>,
}

impl Jobs {
    pub fn new() -> Self {
        Self { all: Mutex::new((0, BTreeMap::new())), slots: Arc::new(Semaphore::new(2)) }
    }

    pub fn list(&self) -> Vec<View> {
        self.all.lock().unwrap().1.iter().map(|(id, j)| j.view(*id)).collect()
    }

    pub fn cancel(&self, id: u64) {
        if let Some(j) = self.all.lock().unwrap().1.get(&id) {
            j.cancel.store(true, Relaxed);
        }
    }

    /// Starts `work` and waits briefly, so quick operations are reported as finished right away.
    pub async fn run(&self, label: String, work: impl FnOnce(&Job) -> io::Result<()> + Send + 'static) -> View {
        let job = Arc::new(Job {
            label,
            total: AtomicU64::new(0),
            done: AtomicU64::new(0),
            cancel: AtomicBool::new(false),
            end: Mutex::new(None),
            finished: Notify::new(),
        });
        let id = {
            let mut g = self.all.lock().unwrap();
            g.0 += 1;
            let id = g.0;
            g.1.insert(id, job.clone());
            while g.1.len() > KEEP {
                let Some(old) = g.1.iter().find(|(_, j)| j.end.lock().unwrap().is_some()).map(|(i, _)| *i) else { break };
                g.1.remove(&old);
            }
            id
        };
        let (slots, j) = (self.slots.clone(), job.clone());
        tokio::spawn(async move {
            let _permit = slots.acquire_owned().await;
            let k = j.clone();
            let r = tokio::task::spawn_blocking(move || {
                if !k.bytes(0) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                work(&k)
            })
            .await;
            let end = match r {
                Ok(r) => r.map_err(|e| io_message(&e).1),
                Err(e) => {
                    eprintln!("job panicked: {e}");
                    Err("内部错误，详见日志".into())
                }
            };
            *j.end.lock().unwrap() = Some(end);
            j.finished.notify_one();
        });
        let _ = tokio::time::timeout(Duration::from_millis(800), job.finished.notified()).await;
        job.view(id)
    }
}
