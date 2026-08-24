// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Downstream connection lifecycle hooks
//!
//! This module provides the [`ConnectionLifecycle`] trait, a pair of hooks that bracket the
//! lifetime of every accepted downstream connection — regardless of protocol, port, or upstream —
//! plus a connection-scoped context object that is carried from accept through to the L7 request
//! handlers.
//!
//! The hooks fire in the accept loop ([`crate::services::Service::run_endpoint`]), which is the one
//! choke point every downstream connection passes through before any protocol (HTTP/1, HTTP/2, raw
//! TCP) is negotiated or any upstream is selected:
//!
//! * [`ConnectionLifecycle::on_connection_established`] is called right after the TCP connection is
//!   accepted (before the TLS handshake). It may return a [`ConnContext`] — a type-erased,
//!   connection-scoped object — that is attached to the connection and lives for its whole
//!   lifetime.
//! * [`ConnectionLifecycle::on_connection_terminated`] is called when the connection task ends.
//!
//! Because the hook is registered as an [`Arc`], a single instance can be shared across every
//! [`crate::services::Service`] to enforce process-wide (global) policy.
//!
//! # Feature Flag
//!
//! This functionality requires the `connection_lifecycle` feature to be enabled:
//! ```toml
//! [dependencies]
//! pingora-core = { version = "0.8", features = ["connection_lifecycle"] }
//! ```
//!
//! # Global concurrent-connection limit
//!
//! [`MaxConnections`] is a ready-made [`ConnectionLifecycle`] that caps the number of concurrent
//! connections. Share one instance across all services for a global cap:
//!
//! ```rust,no_run
//! use pingora_core::listeners::{ConnAdmission, Admission, MaxConnections};
//! use std::sync::Arc;
//!
//! // Allow at most 10,000 concurrent connections across the whole proxy.
//! let limiter = Arc::new(MaxConnections::new(10_000));
//! // service_a.set_connection_lifecycle(limiter.clone());
//! // service_b.set_connection_lifecycle(limiter.clone());
//! ```
//!
//! `MaxConnections` counts a connection while its [`ConnContext`] is alive (the underlying
//! semaphore permit is released via RAII when the connection ends), so the count is always exact
//! and never leaks — even when a connection dies during the TLS handshake. Connections that arrive
//! while at the limit are admitted with an [`Admission::OverLimit`] verdict rather than being
//! dropped, so the L7 layer can read the verdict (see [`ConnAdmission`]) and return a graceful
//! `503`/`429` instead of resetting the socket.

use async_trait::async_trait;
use std::any::Any;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::protocols::l4::socket::SocketAddr;

/// A connection-scoped, type-erased context object.
///
/// Returned from [`ConnectionLifecycle::on_connection_established`], attached to the connection for
/// its entire lifetime, and readable from L7 request handlers via the connection's socket digest
/// (`session.digest().socket_digest.conn_context()`). Recover the concrete type with
/// [`Arc::downcast`] or [`std::any::Any::downcast_ref`].
pub type ConnContext = Arc<dyn Any + Send + Sync>;

/// A process-global monotonic connection id source.
///
/// The OS file descriptor ([`crate::protocols::UniqueID`]) is recycled after a connection closes,
/// so it is unsuitable as a durable id. This counter mints ids that are stable for the process
/// lifetime.
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Metadata describing a downstream connection, passed to the lifecycle hooks.
#[derive(Debug, Clone)]
pub struct ConnMeta {
    /// A process-unique, monotonic id for this connection.
    pub id: u64,
    /// The peer (client) address, if known.
    pub peer_addr: Option<SocketAddr>,
    /// When the connection was accepted.
    pub established_ts: SystemTime,
}

impl ConnMeta {
    /// Create a new [`ConnMeta`], minting a fresh connection id and stamping the current time.
    pub fn new(peer_addr: Option<SocketAddr>) -> Self {
        ConnMeta {
            id: NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed),
            peer_addr,
            established_ts: SystemTime::now(),
        }
    }
}

/// A pair of hooks bracketing the lifetime of every accepted downstream connection.
///
/// See the [module documentation](self) for where the hooks fire and how to enforce global policy.
#[async_trait]
pub trait ConnectionLifecycle: Debug + Send + Sync {
    /// Called right after a downstream connection is accepted, before the TLS handshake.
    ///
    /// Return `Some(ctx)` to attach a connection-scoped context that is carried for the whole
    /// connection lifetime and made available to L7 handlers; return `None` to attach nothing.
    /// The returned context is passed back to [`Self::on_connection_terminated`].
    async fn on_connection_established(&self, _meta: &ConnMeta) -> Option<ConnContext> {
        None
    }

    /// Called when a connection task ends (after the connection is fully processed, or after a
    /// handshake failure/timeout on a connection that was established).
    ///
    /// `ctx` is whatever [`Self::on_connection_established`] returned for this connection.
    async fn on_connection_terminated(&self, _meta: &ConnMeta, _ctx: Option<&ConnContext>) {}
}

/// A no-op [`ConnectionLifecycle`] that attaches no context and does nothing on termination.
#[derive(Debug, Clone)]
pub struct NoopConnectionLifecycle;

#[async_trait]
impl ConnectionLifecycle for NoopConnectionLifecycle {}

/// The admission verdict for a connection, recorded by [`MaxConnections`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The connection was admitted; a slot is held for its lifetime.
    Admitted,
    /// The connection arrived while the limit was reached; it holds no slot.
    OverLimit,
}

/// The [`ConnContext`] payload produced by [`MaxConnections`].
///
/// L7 handlers downcast the connection context to this type to read the [`Admission`] verdict and
/// decide whether to serve the request or return a `503`/`429`.
#[derive(Debug)]
pub struct ConnAdmission {
    admission: Admission,
    // Held for the connection's lifetime; dropping it releases the slot (RAII decrement).
    _permit: Option<OwnedSemaphorePermit>,
}

impl ConnAdmission {
    /// The admission verdict for this connection.
    pub fn admission(&self) -> Admission {
        self.admission
    }

    /// Whether the connection was admitted (i.e. under the limit).
    pub fn is_admitted(&self) -> bool {
        self.admission == Admission::Admitted
    }
}

/// A global concurrent-connection limiter implementing [`ConnectionLifecycle`].
///
/// Backed by a [`tokio::sync::Semaphore`]. Clone it (it is cheap — the semaphore is shared behind
/// an `Arc`) and register the same instance on every service to enforce a single global cap.
#[derive(Debug, Clone)]
pub struct MaxConnections {
    semaphore: Arc<Semaphore>,
    max: usize,
}

impl MaxConnections {
    /// Create a limiter allowing at most `max` concurrent admitted connections.
    pub fn new(max: usize) -> Self {
        MaxConnections {
            semaphore: Arc::new(Semaphore::new(max)),
            max,
        }
    }

    /// The configured maximum.
    pub fn max(&self) -> usize {
        self.max
    }

    /// The number of connection slots currently available (approximate; changes concurrently).
    pub fn available(&self) -> usize {
        self.semaphore.available_permits()
    }
}

#[async_trait]
impl ConnectionLifecycle for MaxConnections {
    async fn on_connection_established(&self, _meta: &ConnMeta) -> Option<ConnContext> {
        let admission = match self.semaphore.clone().try_acquire_owned() {
            Ok(permit) => ConnAdmission {
                admission: Admission::Admitted,
                _permit: Some(permit),
            },
            Err(_) => ConnAdmission {
                admission: Admission::OverLimit,
                _permit: None,
            },
        };
        Some(Arc::new(admission))
    }
}

/// Read the [`ConnAdmission`] verdict out of a connection context, if the context was produced by
/// [`MaxConnections`].
pub fn connection_admission(ctx: &ConnContext) -> Option<&ConnAdmission> {
    ctx.downcast_ref::<ConnAdmission>()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> ConnMeta {
        ConnMeta::new(None)
    }

    #[test]
    fn conn_ids_are_unique_and_monotonic() {
        let a = ConnMeta::new(None);
        let b = ConnMeta::new(None);
        assert!(b.id > a.id);
    }

    #[tokio::test]
    async fn max_connections_admits_up_to_limit_then_rejects() {
        let limiter = MaxConnections::new(2);

        let c1 = limiter.on_connection_established(&meta()).await.unwrap();
        let c2 = limiter.on_connection_established(&meta()).await.unwrap();
        assert_eq!(connection_admission(&c1).unwrap().admission(), Admission::Admitted);
        assert_eq!(connection_admission(&c2).unwrap().admission(), Admission::Admitted);
        assert_eq!(limiter.available(), 0);

        // At capacity: the next connection is over the limit and holds no slot.
        let c3 = limiter.on_connection_established(&meta()).await.unwrap();
        assert_eq!(connection_admission(&c3).unwrap().admission(), Admission::OverLimit);
        assert_eq!(limiter.available(), 0);

        // Dropping an admitted connection frees its slot (RAII decrement, no leak).
        drop(c1);
        assert_eq!(limiter.available(), 1);

        // A new connection is admitted again.
        let c4 = limiter.on_connection_established(&meta()).await.unwrap();
        assert_eq!(connection_admission(&c4).unwrap().admission(), Admission::Admitted);
        assert_eq!(limiter.available(), 0);

        // Dropping the over-limit connection does not change the count (it never held a slot).
        drop(c3);
        assert_eq!(limiter.available(), 0);
    }

    #[tokio::test]
    async fn noop_lifecycle_attaches_nothing() {
        let l = NoopConnectionLifecycle;
        assert!(l.on_connection_established(&meta()).await.is_none());
        l.on_connection_terminated(&meta(), None).await;
    }
}
