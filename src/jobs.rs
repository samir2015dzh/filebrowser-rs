//! Copy, move and delete run as background jobs, two at a time, so closing the browser does not
//! interrupt them.

use crate::error::io_message;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEEP: usize = 20;

#[derive(Serialize, Clone, Default)]
pub struct Job {
    pub id: u64,
    pub label: String,
    pub total: u64,
    pub done: u64,
    pub finished: bool,
    pub error: Option<String>,
    #[serde(skip)]
    cancelled: bool,
}

type Shared = Arc<Mutex<Job>>;
type Work = Box<dyn FnOnce() + Send>;

pub struct Jobs {
    all: Mutex<BTreeMap<u64, Shared>>,
    queue: Sender<Work>,
}

/// What a running job uses to report progress and to learn that it was cancelled.
pub struct Handle(Shared);

impl Handle {
    pub fn set_total(&self, n: u64) {
        self.0.lock().unwrap().total = n;
    }

    /// False means stop.
    pub fn advance(&self, n: u64) -> bool {
        let mut j = self.0.lock().unwrap();
        j.done += n;
        !j.cancelled
    }
}

impl Jobs {
    pub fn new() -> Self {
        let (queue, rx) = channel::<Work>();
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..2 {
            let rx = rx.clone();
            std::thread::spawn(move || {
                loop {
                    let next = rx.lock().unwrap().recv();
                    let Ok(work) = next else { return };
                    work();
                }
            });
        }
        Self { all: Default::default(), queue }
    }

    pub fn list(&self) -> Vec<Job> {
        self.all.lock().unwrap().values().map(|j| j.lock().unwrap().clone()).collect()
    }

    pub fn cancel(&self, id: u64) {
        if let Some(j) = self.all.lock().unwrap().get(&id) {
            j.lock().unwrap().cancelled = true;
        }
    }

    /// Queues `work` and waits briefly, so quick operations are reported as finished right away.
    pub fn run(&self, label: String, work: impl FnOnce(&Handle) -> io::Result<()> + Send + 'static) -> Job {
        // Counting on from the time makes ids unique across restarts, so that a page still watching
        // an old job does not take a new one for it.
        let mut all = self.all.lock().unwrap();
        let id = all.last_key_value().map_or(0, |l| *l.0 + 1).max(crate::auth::now() as u64 * 1000);
        let job = Shared::new(Mutex::new(Job { id, label, ..Default::default() }));
        while all.len() >= KEEP
            && let Some(old) = all.iter().find(|(_, j)| j.lock().unwrap().finished).map(|(i, _)| *i)
        {
            all.remove(&old);
        }
        all.insert(id, job.clone());
        drop(all);
        let (tx, finished) = channel::<()>();
        let handle = Handle(job.clone());
        let _ = self.queue.send(Box::new(move || {
            let _tx = tx;
            let result =
                catch_unwind(AssertUnwindSafe(|| if handle.advance(0) { work(&handle) } else { Err(io::ErrorKind::Interrupted.into()) }));
            let mut j = handle.0.lock().unwrap_or_else(|e| e.into_inner());
            j.error = match result {
                Ok(r) => r.err().map(|e| io_message(&e).1),
                Err(_) => Some("内部错误，详见日志".into()),
            };
            j.finished = true;
        }));
        let _ = finished.recv_timeout(Duration::from_millis(800));
        job.lock().unwrap().clone()
    }
}
