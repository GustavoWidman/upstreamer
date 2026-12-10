//! quinn on a core: where its tasks run.
//!
//! quinn drives every endpoint and every connection from a task of its own, which it starts
//! through its [`quinn::Runtime`]. Its tokio runtime puts them on the runtime's queue, while a
//! core's own tasks, the request streams among them, run in the core's `LocalSet`. Each time a
//! task of one queue wakes a task of the other, tokio's current-thread scheduler asks the
//! reactor for events before it switches: a system call that seldom finds anything, for every
//! HTTP/3 request. [`CoreRuntime`] starts quinn's tasks in the `LocalSet`, next to the tasks
//! they wake.

use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

/// quinn's tokio runtime, with quinn's tasks started in the calling core's `LocalSet`.
#[derive(Debug)]
pub(crate) struct CoreRuntime;

impl Runtime for CoreRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(at)
    }

    /// quinn starts a task where an endpoint is built and where a connection is accepted, both
    /// of which a core does from a task of its `LocalSet`.
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::task::spawn_local(future);
    }

    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        TokioRuntime.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}
