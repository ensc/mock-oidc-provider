# mock-oidc-provider

A mock OpenID Connect provider for the tests of applications which log
their users in with OpenID Connect.  **TEST ONLY:** it issues tokens for
any user who asks.

It runs inside the test process (library) or as a separate server
(binary, for manual tests), and implements what a confidential client of
the authorization code flow needs:

- discovery (`/.well-known/openid-configuration`) and JWKS (`/jwks`)
- authorization endpoint (`/authorize`): authorization code flow, PKCE
  (`S256`), `nonce`, `prompt=login`, `max_age`
- token endpoint (`/token`): client secret by HTTP Basic or in the form
- ID tokens signed with RS256; the keys are generated per process and
  exist only in memory
- logout tokens of the OpenID Connect back-channel logout
- invalid ID tokens on request, to test the validation of the client

Not implemented: userinfo, refresh tokens, end session, dynamic client
registration, other flows.

## Stateless

The mock keeps no state.  The user and the behaviour of a login are
query parameters of the authorization request; the authorization code
carries the complete grant.  Tests running in parallel do not
interfere, and no test has to register users first.

## Use in tests

```toml
[dev-dependencies]
mock-oidc-provider = { git = "https://github.com/ensc/mock-oidc-provider.git", tag = "v0.1.1" }
```

```rust
use mock_oidc_provider::{ Misbehave, MockOidc, MockUser };

#[tokio::test]
async fn login() {
    // listens on localhost, a free port; stopped when dropped
    let mock = MockOidc::start().await;

    // configure the application under test with these values
    let issuer = mock.issuer();                 // http://localhost:<port>
    let client = mock.client();                 // mock-client / mock-client-secret

    // the application redirects to <issuer>/authorize?...: `location`
    // is that URL (its Location header); the test adds the user and
    // follows the redirect instead of a browser login
    let location: String = start_login_of_the_application().await;
    let user = MockUser::new("jdoe", "Jane Doe")
        .with_email("jane.doe@example.org")
        .with_groups(&[ "admins" ])
        .with_claim("department", "it");
    let url = user.authorize_url(&location, None);

    // GET url: 302 to the redirect_uri of the application with code and
    // state; the application exchanges the code at <issuer>/token

    // an invalid ID token, which the application must reject
    let url = user.authorize_url(&location, Some(Misbehave::Expired));
}
```

Several clients: `MockOidc::start_with(vec![ Client::new("app-a", "secret-a"),
Client::new("app-b", "secret-b") ])` (`mock_oidc_provider::Client`);
`mock.client()` is the first one.
An axum `Router` for an own server: `mock_oidc_provider::router(issuer, clients)`.

### The user (`MockUser`)

| Method | ID token | Default |
|---|---|---|
| `MockUser::new(uid, name)` | `preferred_username`, `name` | |
| `with_sub(sub)` | `sub` | `mock-sub-<uid>` (deliberately not the UID) |
| `with_email(email)` | `email`, `email_verified` | none |
| `with_groups(&[..])` | `groups` | none |
| `with_amr(Some(&[..]))` / `with_amr(None)` | `amr` | `["pwd", "mfa"]` |
| `with_sid(Some(sid))` / `with_sid(None)` | `sid` | `mock-sid-<uid>` |
| `with_auth_age(secs)` | `auth_time` = now − `secs` | 0 |
| `with_claim(name, value)` | any further claim (JSON value) | none |

A further claim `email_verified` replaces the default `true` of
`with_email`, e.g. `with_claim("email_verified", false)` for an address
which the provider does not assert.

A request with `prompt=login`, or with a `max_age` smaller than the age
of the login, "logs in again": `auth_time` is now.  `max_age=0` is
ignored.

### Invalid ID tokens (`Misbehave`)

`BadSignature` (key not in the JWKS, but its key id), `UnknownKey`,
`WrongAudience`, `WrongIssuer`, `WrongNonce`, `Expired`, `NoAuthTime`
(valid, but without `auth_time`).  `Misbehave::ALL` lists them for a
loop.

### Key rotation

```rust
mock.jwks_fetches();    // requests of the JWKS of this mock so far
mock.rotate();          // a new key (key id "test-2") signs, the JWKS has only it
```

For tests of the caching of the keys by a client: a token with an
unknown key id must make it fetch the JWKS again.  The rotation is per
mock; logout tokens stay signed by the first key.

### Back-channel logout

```rust
let token = mock.logout_token(Some("mock-sub-jdoe"), Some("mock-sid-jdoe"));

// POST it as logout_token=<token.sign()> to the back-channel logout URI;
// invalid variants:
let bad = mock_oidc_provider::LogoutToken { bad_signature: true, ..token.clone() }.sign();
```

The fields (`iss`, `aud`, `iat`, `sub`, `sid`, `events`, `nonce`,
`bad_signature`) can be set to invalid values.

## Query parameters

`MockUser::authorize_url` adds them; other clients (or a browser) can
add them by hand.  The prefix `mock_` keeps them apart from the OAuth2 /
OpenID Connect parameters.

| Parameter | Meaning |
|---|---|
| `mock_uid` | `preferred_username`; without it the mock shows a login form |
| `mock_sub` | `sub` |
| `mock_name` | `name` |
| `mock_email` | `email` (empty: none) |
| `mock_groups` | `groups`, comma separated |
| `mock_amr` | `amr`, comma separated; `-` omits the claim |
| `mock_sid` | `sid`; `-` omits the claim |
| `mock_auth_age` | seconds since the login |
| `mock_claims` | further claims, a JSON object (`email_verified` replaces the default) |
| `mock_misbehave` | an invalid ID token: `bad-signature`, `unknown-key`, `wrong-audience`, `wrong-issuer`, `wrong-nonce`, `expired`, `no-auth-time` |

## Binary

```sh
mock-oidc-provider --port 8081 --bind localhost --client my-app:my-secret
```

- `--port` (default 8081); the issuer is `http://localhost:<port>`
- `--bind`: `localhost` (default), or `::` / `[::]` for all interfaces
  (e.g. a browser on the host of a development container)
- `--client <id>:<secret>`, repeatable; default `mock-client` /
  `mock-client-secret`

Without `mock_uid` in the authorization request it shows a login form
(UID, name, email, groups, authentication), so an application can be
tried in a browser without a real identity provider.

## Behaviour of the defaults

The defaults follow authentik: a `sub` which is not the user name, a
`sid` per session, `groups`, `amr` with `pwd` and `mfa`, `max_age=0`
ignored.  Other providers may differ; set the claims explicitly where
the application depends on them.

## Proxies

`MockOidc::start` panics when `http_proxy` is set and `no_proxy` does not
contain `localhost`: the HTTP client of the application would otherwise
send its requests to the mock through the proxy.

## License

[Mozilla Public License 2.0](LICENSE) (MPL-2.0): changed files of this
crate are distributed under the MPL-2.0 as well; projects using it keep
their own license.
