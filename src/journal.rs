use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use tokio::sync::mpsc;

const CAPACITY: usize = 1024;

#[derive(Clone)]
pub struct Events {
    tx: mpsc::Sender<String>,
    dropped: Arc<AtomicUsize>,
}

impl Events {
    pub fn send(&self, message: String) {
        if self.tx.try_send(timestamp(message)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub struct Journal {
    pub lines: VecDeque<String>,
    file: Option<File>,
    events: Events,
    rx: mpsc::Receiver<String>,
}

fn timestamp(mut message: String) -> String {
    message.retain(|c| !c.is_control());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = now.as_secs() % 86400;
    format!(
        "{:02}:{:02}:{:02}.{:03}Z {message}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60,
        now.subsec_millis()
    )
}

impl Journal {
    pub fn new(path: Option<&Path>) -> Result<Self> {
        // The TUI may run as root. Never follow a symlink or overwrite an existing file.
        let file = path
            .map(|path| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .with_context(|| {
                        format!(
                            "Cannot create log file {}. Choose a new path",
                            path.display()
                        )
                    })
            })
            .transpose()?;
        let (tx, rx) = mpsc::channel(CAPACITY);
        Ok(Self {
            file,
            lines: VecDeque::new(),
            events: Events {
                tx,
                dropped: Arc::default(),
            },
            rx,
        })
    }

    pub fn events(&self) -> Events {
        self.events.clone()
    }

    pub fn record(&mut self, message: impl Into<String>) {
        self.push(timestamp(message.into()));
    }

    fn push(&mut self, line: String) {
        if let Some(file) = &mut self.file
            && let Err(error) = writeln!(file, "{line}")
        {
            self.file = None;
            self.record(format!("File logging stopped · {error}"));
        }
        if self.lines.len() >= 1000 {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    pub fn drain(&mut self) -> bool {
        let mut changed = false;
        for _ in 0..CAPACITY {
            let Ok(line) = self.rx.try_recv() else { break };
            self.push(line);
            changed = true;
        }
        let missed = self.events.dropped.swap(0, Ordering::Relaxed);
        if missed > 0 {
            self.record(format!("Log queue full · {missed} events dropped"));
            changed = true;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_history_and_reports_dropped_events() {
        let mut journal = Journal::new(None).unwrap();
        let events = journal.events();
        for n in 0..CAPACITY + 2 {
            events.send(format!("event {n}\n\x1b"));
        }
        assert!(journal.drain());
        assert_eq!(journal.lines.len(), 1000);
        assert!(journal.lines.back().unwrap().ends_with("2 events dropped"));
        assert!(
            !journal
                .lines
                .iter()
                .any(|line| line.chars().any(char::is_control))
        );
        assert!(!journal.drain());
    }
}
