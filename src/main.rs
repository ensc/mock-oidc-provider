// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The mock OpenID Connect provider as a server, e.g. for manual tests of
//! an application (TEST ONLY: issues tokens for any user)

use clap::Parser;

#[derive(Debug, Parser)]
#[command(version, about = "Mock OpenID Connect provider (TEST ONLY)")]
struct Args {
    /// Port to listen on
    #[arg(long, default_value_t = 8081)]
    port:	u16,

    /// Address to listen on: `localhost` (`::1`, or `127.0.0.1` without
    /// IPv6), `::` or `[::]` for all interfaces (a browser on the host of
    /// a development container); the issuer is `http://localhost:<port>`
    #[arg(long, default_value = "localhost")]
    bind:	String,

    /// A client `<id>:<secret>` (repeatable); default: `mock-client` /
    /// `mock-client-secret`
    #[arg(long = "client", value_name = "ID:SECRET")]
    clients:	Vec<mock_oidc_provider::Client>,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args = Args::parse();
    // an IPv6 address also in the bracketed form of the configuration files
    let bind = args.bind.strip_prefix('[').and_then(|b| b.strip_suffix(']')).unwrap_or(&args.bind);
    let listener = tokio::net::TcpListener::bind((bind, args.port)).await?;
    let issuer = format!("http://localhost:{}", args.port);
    let clients = match args.clients.is_empty() {
        true	=> vec![ mock_oidc_provider::Client::default() ],
        false	=> args.clients,
    };

    eprintln!("mock OpenID Connect provider (TEST ONLY): issuer {issuer}");

    for c in &clients {
        eprintln!("  client '{}' / '{}'", c.id, c.secret);
    }

    axum::serve(listener, mock_oidc_provider::router(&issuer, clients)).await
}
