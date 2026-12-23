//! Stops a query over a whole account when nobody waits for its answer.
//!
//! A request that takes too long is answered with an error, but the thread that
//! works on it goes on. In a query that is a read lock, which keeps everybody
//! from writing to the account. So the request leaves word when it is given up:
//! [`request`] makes a [`Waiting`], which is dropped with the request, and a
//! [`Request`], which goes to the thread. Queries that can take long ask for it
//! with [`stoppable`]. Only they are stopped: work that changes something is
//! finished, as it always was.

use anyhow::{Result, bail};
use rusqlite::{Connection, InterruptHandle};
use std::cell::RefCell;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Default)]
struct State {
    given_up: bool,
    /// The connection with a query that can be stopped.
    running: Option<InterruptHandle>,
}

type Shared = Arc<Mutex<State>>;

fn lock(state: &Shared) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    static CURRENT: RefCell<Option<Shared>> = const { RefCell::new(None) };
}

/// Somebody who waits for an answer. Dropping it stops the query.
pub struct Waiting(Shared);

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut state = lock(&self.0);
        state.given_up = true;
        if let Some(running) = &state.running {
            running.interrupt();
        }
    }
}

/// The other end of a [`Waiting`], for the thread that does the work.
pub struct Request(Shared);

pub fn request() -> (Waiting, Request) {
    let state = Shared::default();
    (Waiting(state.clone()), Request(state))
}

impl Request {
    pub fn run<T>(self, work: impl FnOnce() -> T) -> T {
        /// Also when `work` panics: the thread goes on to other requests.
        struct Before(Option<Shared>);
        impl Drop for Before {
            fn drop(&mut self) {
                CURRENT.set(self.0.take());
            }
        }
        let _before = Before(CURRENT.replace(Some(self.0)));
        work()
    }
}

/// A query on a connection that is stopped when its request is given up.
pub(crate) struct Running(Option<Shared>);

/// Let queries on `conn` be stopped until the result is dropped. Fails when the
/// request was given up already. Not to be nested.
pub(crate) fn stoppable(conn: &Connection) -> Result<Running> {
    let running = Running(CURRENT.with_borrow(Clone::clone));
    running.check()?;
    if let Some(state) = &running.0 {
        lock(state).running = Some(conn.get_interrupt_handle());
    }
    Ok(running)
}

impl Running {
    /// To be called now and then: an interrupt before a statement has begun
    /// has no effect.
    pub(crate) fn check(&self) -> Result<()> {
        if self.0.as_ref().is_some_and(|state| lock(state).given_up) {
            bail!("the request was given up");
        }
        Ok(())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(state) = &self.0 {
            lock(state).running = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_query_stops_with_its_request() {
        let (waiting, request) = request();
        let (started, running) = std::sync::mpsc::channel();
        let work = std::thread::spawn(move || {
            request.run(|| {
                let conn = Connection::open_in_memory().unwrap();
                let query = stoppable(&conn).unwrap();
                let mut endless = conn
                    .prepare(
                        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
                         SELECT i FROM n",
                    )
                    .unwrap();
                let mut rows = endless.query([]).unwrap();
                rows.next().unwrap();
                started.send(()).unwrap();
                let error = loop {
                    if let Err(error) = rows.next() {
                        break error;
                    }
                };
                assert_eq!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::OperationInterrupted)
                );
                drop(rows);
                drop(endless);
                assert!(query.check().is_err());
                drop(query);
                // The next one does not begin, and other work is not affected.
                assert!(stoppable(&conn).is_err());
                conn.execute_batch("CREATE TABLE t(a)").unwrap();
            });
            // The thread is free for other requests.
            let conn = Connection::open_in_memory().unwrap();
            assert!(stoppable(&conn).is_ok());
        });
        running.recv().unwrap();
        drop(waiting);
        work.join().unwrap();
    }
}
