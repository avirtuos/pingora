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

//! Enforce a global concurrent-connection limit across the whole proxy.
//!
//! A single [`MaxConnections`] instance is shared across every service, so the cap applies to all
//! connections regardless of protocol, port, or upstream. The limiter runs in the accept loop and
//! records an admission verdict on each connection; over-limit connections are answered with a
//! graceful `503` at the HTTP layer rather than having their sockets reset.
//!
//! Run with (from the repo root):
//! ```text
//! RUST_LOG=INFO cargo run -p pingora-proxy --example global_connection_limit \
//!     --features connection_lifecycle
//! ```
//! Then open more than `MAX_CONNECTIONS` simultaneous connections and observe `503` responses on
//! the ones over the limit.

use async_trait::async_trait;
use clap::Parser;
use log::info;
use pingora_core::listeners::{connection_admission, MaxConnections};
use pingora_core::prelude::Opt;
use pingora_core::server::Server;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result;
use pingora_http::ResponseHeader;
use pingora_proxy::{ProxyHttp, Session};
use std::sync::Arc;

/// The global cap on concurrent connections across the entire proxy.
const MAX_CONNECTIONS: usize = 2;

pub struct MyProxy;

/// Returns `true` if this connection was admitted over the global limit.
///
/// The verdict was recorded on the connection by [`MaxConnections`] in the accept loop and rides
/// along on the connection's socket digest, so it is readable from any request on the connection
/// (HTTP/1 keepalive requests and HTTP/2 streams alike).
fn is_over_limit(session: &Session) -> bool {
    session
        .digest()
        .and_then(|d| d.socket_digest.as_ref())
        .and_then(|sd| sd.conn_context())
        .and_then(connection_admission)
        .map(|verdict| !verdict.is_admitted())
        .unwrap_or(false)
}

#[async_trait]
impl ProxyHttp for MyProxy {
    type CTX = ();

    fn new_ctx(&self) -> Self::CTX {}

    async fn request_filter(&self, session: &mut Session, _ctx: &mut Self::CTX) -> Result<bool>
    where
        Self::CTX: Send + Sync,
    {
        if is_over_limit(session) {
            info!("connection over the global limit, returning 503");
            let mut header = ResponseHeader::build(503, None).unwrap();
            header.insert_header("Retry-After", "1").unwrap();
            // Don't keep an over-limit connection alive.
            session.set_keepalive(None);
            session
                .write_response_header(Box::new(header), true)
                .await?;
            // Stop processing this request; the connection is not proxied upstream.
            return Ok(true);
        }
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        // Forward to httpbin.org for testing.
        let peer = HttpPeer::new(("httpbin.org", 80), false, "httpbin.org".into());
        Ok(Box::new(peer))
    }
}

fn main() {
    env_logger::init();

    let opt = Opt::parse();
    let mut server = Server::new(Some(opt)).unwrap();
    server.bootstrap();

    // One shared limiter → a single global cap. Clone it onto every service you add.
    let limiter = Arc::new(MaxConnections::new(MAX_CONNECTIONS));

    let mut proxy = pingora_proxy::http_proxy_service(&server.configuration, MyProxy);
    proxy.set_connection_lifecycle(limiter.clone());
    proxy.add_tcp("0.0.0.0:6199");

    info!("global connection limit example listening on 0.0.0.0:6199 (max {MAX_CONNECTIONS})");

    server.add_service(proxy);
    server.run_forever();
}
