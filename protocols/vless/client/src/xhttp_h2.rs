//! One XHTTP session can have separate HTTP/2 download and upload streams.
//! Neither closing it nor timing out a read may interrupt another session.

use std::io::{self, Read};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use kerlico_vless::H2Stream;

use super::Link;

#[derive(Default)]
struct State {
    streams: Vec<Weak<dyn Cancel>>,
    closed: bool,
    poll: Option<Duration>,
    deadline: Option<Instant>,
}

#[derive(Default)]
pub(super) struct Control {
    state: Mutex<State>,
    stopped: Condvar,
}

impl Control {
    pub(super) fn track<S: 'static>(self: &Arc<Self>, stream: S) -> io::Result<Arc<Tracked<S>>>
    where
        Tracked<S>: Cancel,
    {
        let tracked = Arc::new(Tracked { stream, control: self.clone() });
        let mut state = self.state.lock().expect("XHTTP streams");
        if state.closed {
            drop(state);
            tracked.cancel();
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        state.streams.retain(|weak| weak.strong_count() != 0);
        let weak = Arc::downgrade(&tracked);
        state.streams.push(weak);
        Ok(tracked)
    }

    pub(super) fn set_timeout(&self, timeout: Duration) {
        self.state.lock().expect("XHTTP streams").poll = Some(timeout);
    }

    pub(super) fn set_deadline(&self, deadline: Instant) {
        self.state.lock().expect("XHTTP streams").deadline = Some(deadline);
    }

    pub(super) fn check_open(&self) -> io::Result<()> {
        self.wait_for_post(Duration::ZERO)
    }

    pub(super) fn wait_for_post(&self, delay: Duration) -> io::Result<()> {
        let mut state = self.state.lock().expect("XHTTP streams");
        if !delay.is_zero() {
            state = self.stopped.wait_timeout_while(state, delay, |state| !state.closed)
                .expect("XHTTP streams").0;
        }
        if state.closed { return Err(io::ErrorKind::ConnectionAborted.into()); }
        Ok(())
    }

    pub(super) fn close(&self) {
        let streams = {
            let mut state = self.state.lock().expect("XHTTP streams");
            state.closed = true;
            std::mem::take(&mut state.streams)
        };
        self.stopped.notify_all();
        for stream in streams.into_iter().filter_map(|weak| weak.upgrade()) {
            stream.cancel();
        }
    }
}

pub(super) struct Tracked<S = H2Stream<Link>> {
    pub(super) stream: S,
    pub(super) control: Arc<Control>,
}

pub(super) trait Cancel: Send + Sync {
    fn cancel(&self);
}

impl Cancel for Tracked {
    fn cancel(&self) { self.stream.cancel(); }
}

impl<S> Tracked<S> {
    fn read_timeout(&self) -> io::Result<Option<Duration>> {
        let state = self.control.state.lock().expect("XHTTP streams");
        if state.closed { return Err(io::ErrorKind::ConnectionAborted.into()); }
        Ok(state.poll.map(|poll| state.deadline.map_or(poll, |deadline| {
            poll.min(deadline.saturating_duration_since(Instant::now()))
        })))
    }
}

impl Tracked {
    pub(super) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.read_timeout()? {
            Some(wait) => self.stream.read_for(buf, wait),
            // Encryption handshakes run before the relay sets a polling interval.
            None => self.stream.read(buf),
        }
    }
}

// The stream-up response is consumed independently of application reads.
// Periodically check whether the upload owner still exists.
pub(super) struct Drain<S>(pub(super) Arc<Tracked<S>>);

impl Read for Drain<H2Stream<Link>> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.stream.read_for(buf, Duration::from_millis(200))
    }
}
