//! The threads that serve the connected clients.

use std::sync::Arc;
use std::thread;

use tracing::{info, warn};

use crate::ProxyError;

/// Maximum number of clients that the server serves at the same time.
///
/// Each client costs a thread and a descriptor for as long as it stays
/// connected. A normal client disconnects after one request.
const MAX_CLIENTS: usize = 64;

/// Runs one thread for each client, up to a limit.
pub(crate) struct Clients {
    /// Each client thread holds one clone, so the count gives the load.
    slot: Arc<()>,
    limit: usize,
}

impl Clients {
    /// Create an empty set with the production limit.
    pub(crate) fn new() -> Self {
        Self::with_limit(MAX_CLIENTS)
    }

    fn with_limit(limit: usize) -> Self {
        Self {
            slot: Arc::new(()),
            limit,
        }
    }

    /// Run `serve` in a new thread.
    ///
    /// `serve` owns the connection. If the limit is reached or the system
    /// cannot start a thread, this drops `serve`, which disconnects the client.
    pub(crate) fn spawn(&self, serve: impl FnOnce() -> Result<(), ProxyError> + Send + 'static) {
        // One count belongs to `self`. Only this thread adds clones, so the
        // number of clients cannot grow between the check and the clone.
        if Arc::strong_count(&self.slot) > self.limit {
            warn!(limit = self.limit, "too many clients, disconnecting");
            return;
        }

        let slot = Arc::clone(&self.slot);
        let thread = thread::Builder::new().spawn(move || {
            info!("client connected");
            if let Err(e) = serve() {
                warn!(error = %e, "client connection failed");
            }
            info!("client disconnected");
            drop(slot);
        });
        if let Err(e) = thread {
            warn!(error = %e, "could not start a client thread, disconnecting");
        }
    }
}

#[cfg(test)]
mod tests;
