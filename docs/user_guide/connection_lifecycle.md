# Connection lifecycle hooks & global connection limits

`pingora-limits` (see the [RateLimiter quickstart](rate_limiter.md)) and the per-request
`request_filter` phase operate at the level of individual HTTP requests. Sometimes you need to act
on a **connection** as a whole — before any protocol is negotiated or upstream is chosen — for
example to enforce a hard cap on the number of concurrent connections across the entire proxy.

The `connection_lifecycle` feature adds two hooks that bracket every accepted downstream connection,
plus a connection-scoped context object that is carried from accept all the way into the L7 request
handlers.

## The `ConnectionLifecycle` trait

Enable the feature:

```toml
pingora-core = { version = "0.8", features = ["connection_lifecycle"] }
```

Implement [`ConnectionLifecycle`](https://docs.rs/pingora-core/latest/pingora_core/listeners/trait.ConnectionLifecycle.html):

- `on_connection_established(&meta)` runs in the accept loop, right after a connection is accepted
  and **before** the TLS handshake or any protocol negotiation. It may return an
  `Arc<dyn Any + Send + Sync>` context that is attached to the connection for its whole lifetime.
- `on_connection_terminated(&meta, ctx)` runs when the connection task ends.

Register the hook on a service with `set_connection_lifecycle(...)`. Because it is registered as an
`Arc`, **sharing one instance across every service makes the policy global** — it applies to all
connections regardless of protocol, port, or upstream.

The context is readable from any request handler via the connection's socket digest, so it survives
HTTP/1 keepalive requests and HTTP/2 streams alike:

```rust
session.digest()
    .and_then(|d| d.socket_digest.as_ref())
    .and_then(|sd| sd.conn_context())
```

## Global concurrent-connection limit

[`MaxConnections`](https://docs.rs/pingora-core/latest/pingora_core/listeners/struct.MaxConnections.html)
is a ready-made `ConnectionLifecycle` that caps concurrent connections. It counts a connection while
its context is alive — the underlying semaphore permit is released via RAII when the connection
ends — so the count is always exact and never leaks, even when a connection dies during the TLS
handshake.

Connections that arrive while at the limit are admitted with an `Admission::OverLimit` verdict
(rather than being dropped), so the L7 layer can read the verdict and return a graceful `503`/`429`
instead of resetting the socket:

```rust
use pingora_core::listeners::{connection_admission, MaxConnections};
use std::sync::Arc;

// One shared limiter → a single global cap.
let limiter = Arc::new(MaxConnections::new(10_000));

let mut proxy = pingora_proxy::http_proxy_service(&server.configuration, MyProxy);
proxy.set_connection_lifecycle(limiter.clone());
// proxy.set_connection_lifecycle(limiter.clone()) on every other service too, to keep the cap global.
```

Then reject over-limit connections in `request_filter`:

```rust
async fn request_filter(&self, session: &mut Session, _ctx: &mut Self::CTX) -> Result<bool> {
    let over_limit = session.digest()
        .and_then(|d| d.socket_digest.as_ref())
        .and_then(|sd| sd.conn_context())
        .and_then(connection_admission)
        .map(|v| !v.is_admitted())
        .unwrap_or(false);
    if over_limit {
        let header = ResponseHeader::build(503, None)?;
        session.set_keepalive(None);
        session.write_response_header(Box::new(header), true).await?;
        return Ok(true); // stop; do not proxy upstream
    }
    Ok(false)
}
```

A complete, runnable version lives in
[`pingora-proxy/examples/global_connection_limit.rs`](../../pingora-proxy/examples/global_connection_limit.rs):

```text
cargo run -p pingora-proxy --example global_connection_limit --features connection_lifecycle
```
