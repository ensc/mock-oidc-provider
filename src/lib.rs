// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `mock-oidc-provider`: a mock OpenID Connect provider for tests (TEST ONLY)
//!
//! A small HTTP server with discovery, JWKS, an authorize and a token
//! endpoint (authorization code flow, PKCE S256, confidential clients);
//! ID tokens are RS256 signed with keys which are generated once per
//! process and exist only in memory.  Logout tokens of the back-channel
//! logout can be made for tests ([`LogoutToken`]).
//!
//! The mock is stateless: the user and the behaviour of a login are
//! encoded in the authorization request, the authorization code carries
//! the complete grant.  Tests running in parallel do not interfere, and
//! the same mock can serve an application as a separate process (the
//! binary, e.g. for manual tests).
//!
//! The clients are given when the mock starts ([`Client`]; default: one
//! client [`Client::default`]).
//!
//! # Authorization request
//!
//! The application sends the browser to `<issuer>/authorize?<OAuth2
//! query>`.  A test adds the user and the behaviour as query parameters
//! with [`MockUser::authorize_url`]:
//!
//! - `mock_uid`: `preferred_username` of the ID token
//! - `mock_sub`: claim `sub` (default: `mock-sub-<uid>`, not the UID: an
//!   application must not take `sub` for the user name)
//! - `mock_name`: claim `name` (default: the UID)
//! - `mock_email`: claim `email` (empty or missing: none)
//! - `mock_groups`: comma separated list of the claim `groups` (empty or
//!   missing: none)
//! - `mock_amr`: comma separated list of the `amr` claim (default:
//!   `pwd,mfa`); `-` omits the claim
//! - `mock_misbehave`: an invalid ID token, see [`Misbehave`]
//! - `mock_sid`: claim `sid`, the session at the provider (default:
//!   `mock-sid-<uid>`; `-`: none)
//! - `mock_auth_age`: seconds since the (simulated) login at the provider
//!   (default: 0); the claim `auth_time` is now minus this age.  The mock
//!   "logs in again" (age 0) when the request has `prompt=login` or a
//!   `max_age` smaller than the age; `max_age=0` is ignored (as by
//!   authentik).
//! - `mock_claims`: further claims of the ID token as a JSON object
//!   ([`MockUser::with_claim`]); they do not replace the claims above,
//!   except `email_verified` (default `true` with an email; e.g. `false`
//!   for an address which the provider does not assert)
//!
//! With `mock_uid` the mock redirects to the `redirect_uri` with a code at
//! once; without it, it shows a login form with these fields (manual
//! tests).  The prefix `mock_` keeps them apart from OAuth2 / OpenID
//! Connect parameters.
//!
//! The defaults follow authentik (hashed `sub`, `sid`, `groups`, `amr`,
//! `max_age=0`); other providers may differ.

use std::sync::{ Arc, LazyLock };
use std::sync::atomic::{ AtomicBool, AtomicUsize, Ordering };

use axum::Router;
use axum::extract::{ Form, Query, State };
use axum::http::{ HeaderMap, StatusCode };
use axum::http::header::{ AUTHORIZATION, LOCATION };
use axum::response::{ Html, IntoResponse, Response };
use axum::routing::{ get, post };
use base64::Engine as _;
use openidconnect::core::{ CoreGenderClaim, CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm,
                           CoreJwsSigningAlgorithm,
                           CoreRsaPrivateSigningKey };
use openidconnect::{ IdToken, IdTokenClaims };
use openidconnect::{ AccessToken, Audience, AuthenticationMethodReference, AuthorizationCode,
                     AdditionalClaims, EndUserEmail, EndUserName, EndUserUsername, IssuerUrl,
                     JsonWebKeyId, LocalizedClaim, Nonce, PrivateSigningKey, StandardClaims,
                     SubjectIdentifier };
use serde_derive::{ Deserialize, Serialize };
use sha2::Digest as _;

/// The claims `sid` (session at the provider), `groups` and the further
/// ones of [`MockUser::with_claim`], which openidconnect does not know
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MockClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid:	Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups:	Vec<String>,
    #[serde(flatten)]
    pub extra:	serde_json::Map<String, serde_json::Value>,
}

impl AdditionalClaims for MockClaims {}

pub type MockIdToken = IdToken<MockClaims, CoreGenderClaim, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm>;

/// A client of the mock (confidential: id and secret)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub id:	String,
    pub secret:	String,
}

impl Client {
    pub fn new(id: &str, secret: &str) -> Self {
        Self { id: id.into(), secret: secret.into() }
    }
}

/// `mock-client` with the secret `mock-client-secret`
impl Default for Client {
    fn default() -> Self {
        Self::new("mock-client", "mock-client-secret")
    }
}

/// `<id>:<secret>` (the option `--client` of the binary)
impl std::str::FromStr for Client {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once(':') {
            Some((id, secret)) if !id.is_empty() && !secret.is_empty()	=> Ok(Self::new(id, secret)),
            _								=> Err("expected <id>:<secret>"),
        }
    }
}

/// RSA key in PKCS#1 PEM format (openidconnect does not read PKCS#8)
fn genrsa() -> String {
    use rsa::pkcs1::EncodeRsaPrivateKey as _;

    // 2048 bits: test keys, faster than the default (3072)
    rsa::PrivateKey::new(&mut rand::rng(), 2048)
        .expect("failed to generate test key")
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("failed to encode test key")
        .to_string()
}

/// The signing key (published in the JWKS) and another key (not
/// published; [`Misbehave::BadSignature`], [`Misbehave::UnknownKey`])
static KEYS: LazyLock<[String; 2]> = LazyLock::new(|| [genrsa(), genrsa()]);

/// The signing key after [`MockOidc::rotate`] (made at the first
/// rotation)
static ROTATED: LazyLock<String> = LazyLock::new(genrsa);

/// The key `key` (0, 1: [`KEYS`]; [`KeyState::ROTATED`]: [`ROTATED`])
fn pem(key: usize) -> &'static str {
    match key {
        KeyState::ROTATED	=> &ROTATED,
        k			=> &KEYS[k],
    }
}

/// The key `key` ([`pem`]) with the key id `test-<kid>`
fn signing_key(key: usize, kid: usize) -> CoreRsaPrivateSigningKey {
    CoreRsaPrivateSigningKey::from_pem(pem(key), Some(JsonWebKeyId::new(format!("test-{kid}"))))
        .expect("invalid test key")
}

/// The keys of one mock: whether it rotated its signing key, and the
/// requests of its JWKS (tests of the caching of a client)
#[derive(Debug, Default)]
struct KeyState {
    rotated:		AtomicBool,
    jwks_fetches:	AtomicUsize,
}

impl KeyState {
    /// the signing key after a rotation (key id `test-2`)
    const ROTATED: usize = 2;

    /// The signing key: 0, [`Self::ROTATED`] after a rotation
    fn current(&self) -> usize {
        match self.rotated.load(Ordering::Relaxed) {
            true	=> Self::ROTATED,
            false	=> 0,
        }
    }
}

/// Kinds of invalid ID tokens
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Misbehave {
    /// signed with a key which is not in the JWKS, but with the key id of
    /// the published key
    BadSignature,
    /// signed with a key which is not in the JWKS, with its own key id
    UnknownKey,
    WrongAudience,
    WrongIssuer,
    WrongNonce,
    Expired,
    /// without the claim `auth_time`
    NoAuthTime,
}

impl Misbehave {
    pub const ALL: [Self; 7] = [
        Self::BadSignature, Self::UnknownKey, Self::WrongAudience,
        Self::WrongIssuer, Self::WrongNonce, Self::Expired, Self::NoAuthTime,
    ];

    /// Value of the query parameter `misbehave`
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadSignature	=> "bad-signature",
            Self::UnknownKey	=> "unknown-key",
            Self::WrongAudience	=> "wrong-audience",
            Self::WrongIssuer	=> "wrong-issuer",
            Self::WrongNonce	=> "wrong-nonce",
            Self::Expired	=> "expired",
            Self::NoAuthTime	=> "no-auth-time",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }
}

/// The user of a login and the `amr` claim
#[derive(Debug, Clone, PartialEq)]
pub struct MockUser {
    pub uid:	String,
    pub name:	String,
    pub email:	Option<String>,
    /// claim `groups`; empty: none
    pub groups:	Vec<String>,
    /// `None`: no `amr` claim
    pub amr:	Option<Vec<String>>,
    /// seconds since the login at the provider (`auth_time`)
    pub auth_age:	u64,
    /// claim `sid`; `None`: no claim
    pub sid:		Option<String>,
    /// claim `sub`
    pub sub:		String,
    /// further claims of the ID token
    pub claims:		serde_json::Map<String, serde_json::Value>,
}

impl MockUser {
    /// A user who logged in with password and MFA (`amr` = `pwd`, `mfa`)
    pub fn new(uid: &str, name: &str) -> Self {
        Self {
            uid:	uid.into(),
            name:	name.into(),
            email:	None,
            groups:	Vec::new(),
            amr:	Some(vec!["pwd".into(), "mfa".into()]),
            auth_age:	0,
            sid:	Some(format!("mock-sid-{uid}")),
            sub:	format!("mock-sub-{uid}"),
            claims:	serde_json::Map::new(),
        }
    }

    /// Claim `sub` (the identity of the account at the provider)
    pub fn with_sub(self, sub: &str) -> Self {
        Self {
            sub:	sub.into(),
            ..self
        }
    }

    /// Claim `sid` (session at the provider); `None` omits it
    pub fn with_sid(self, sid: Option<&str>) -> Self {
        Self {
            sid:	sid.map(String::from),
            ..self
        }
    }

    /// The login at the provider was `secs` seconds ago
    pub fn with_auth_age(self, secs: u64) -> Self {
        Self {
            auth_age:	secs,
            ..self
        }
    }

    /// Claim `groups`
    pub fn with_groups(self, groups: &[&str]) -> Self {
        Self {
            groups:	groups.iter().map(|g| g.to_string()).collect(),
            ..self
        }
    }

    pub fn with_email(self, email: &str) -> Self {
        Self {
            email:	Some(email.into()),
            ..self
        }
    }

    /// `amr` claim with `methods`; `None` omits the claim
    pub fn with_amr(self, methods: Option<&[&str]>) -> Self {
        Self {
            amr:	methods.map(|m| m.iter().map(|s| s.to_string()).collect()),
            ..self
        }
    }

    /// A further claim `name` of the ID token (not one of the claims set
    /// by the other methods; except `email_verified`, which replaces the
    /// default `true` of [`Self::with_email`])
    pub fn with_claim(mut self, name: &str, value: impl Into<serde_json::Value>) -> Self {
        self.claims.insert(name.into(), value.into());
        self
    }

    /// Adds this user (and optionally an invalid ID token) to the
    /// authorization request `location` of the application
    /// (`<issuer>/authorize?...`)
    pub fn authorize_url(&self, location: &str, misbehave: Option<Misbehave>) -> String {
        let mut url = url::Url::parse(location).expect("invalid authorization request");
        let amr = match &self.amr {
            None	=> "-".to_string(),
            Some(m)	=> m.join(","),
        };

        {
            let mut q = url.query_pairs_mut();

            q.append_pair("mock_uid", &self.uid);
            q.append_pair("mock_name", &self.name);
            q.append_pair("mock_amr", &amr);
            q.append_pair("mock_auth_age", &self.auth_age.to_string());
            q.append_pair("mock_sid", self.sid.as_deref().unwrap_or("-"));
            q.append_pair("mock_sub", &self.sub);

            if let Some(email) = &self.email {
                q.append_pair("mock_email", email);
            }

            if !self.groups.is_empty() {
                q.append_pair("mock_groups", &self.groups.join(","));
            }

            if !self.claims.is_empty() {
                q.append_pair("mock_claims", &serde_json::Value::Object(self.claims.clone()).to_string());
            }

            if let Some(m) = misbehave {
                q.append_pair("mock_misbehave", m.as_str());
            }
        }

        url.to_string()
    }
}

/// The grant of an authorization; base64 encoded JSON as authorization
/// code (the mock keeps no state)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Grant {
    client_id:		String,
    redirect_uri:	String,
    nonce:		Option<String>,
    challenge:		Option<String>,
    uid:		String,
    sub:		String,
    name:		String,
    email:		Option<String>,
    #[serde(default)]
    groups:		Vec<String>,
    amr:		Option<Vec<String>>,
    misbehave:		Option<String>,
    /// `auth_time` (Unix time)
    auth_time:		i64,
    sid:		Option<String>,
    #[serde(default)]
    claims:		serde_json::Map<String, serde_json::Value>,
}

impl Grant {
    fn encode(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).unwrap())
    }

    fn decode(code: &str) -> Option<Self> {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(code).ok()?;

        serde_json::from_slice(&raw).ok()
    }
}

/// The state of the routes: issuer and clients
#[derive(Clone)]
struct Provider {
    issuer:	String,
    clients:	std::sync::Arc<[Client]>,
    keys:	Arc<KeyState>,
}

impl Provider {
    fn client(&self, id: &str) -> Option<&Client> {
        self.clients.iter().find(|c| c.id == id)
    }
}

/// The routes of the mock for the issuer `issuer` (`http://host:port`)
/// and `clients`
pub fn router(issuer: &str, clients: impl IntoIterator<Item = Client>) -> Router {
    router_with(issuer, clients, Arc::default())
}

/// [`router`] with the keys of a [`MockOidc`]
fn router_with(issuer: &str, clients: impl IntoIterator<Item = Client>, keys: Arc<KeyState>) -> Router {
    // generate the keys before serving (blocking)
    LazyLock::force(&KEYS);

    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .with_state(Provider {
            issuer:	issuer.trim_end_matches('/').to_string(),
            clients:	clients.into_iter().collect(),
            keys:	keys,
        })
}

/// The mock, serving on `localhost` (`::1`, or `127.0.0.1` without IPv6);
/// stopped when dropped
pub struct MockOidc {
    issuer:	String,
    clients:	Vec<Client>,
    keys:	Arc<KeyState>,
    task:	tokio::task::JoinHandle<()>,
}

impl Drop for MockOidc {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockOidc {
    /// The issuer is `http://localhost:<port>` (not `127.0.0.1`): the
    /// http clients honor the proxy environment, and `no_proxy` usually
    /// covers `localhost`.  Panics when a proxy is configured without
    /// `localhost` in `no_proxy` (variables read as reqwest does:
    /// `NO_PROXY` hides `no_proxy`).
    fn check_proxy() {
        let var = |names: [&str; 2]| names.iter().find_map(|n| std::env::var(n).ok()).unwrap_or_default();
        let proxy = var(["http_proxy", "HTTP_PROXY"]);
        let no_proxy = var(["NO_PROXY", "no_proxy"]);

        if !proxy.is_empty() && !no_proxy.split(',').any(|h| matches!(h.trim(), "localhost" | "*")) {
            panic!("a proxy is configured (http_proxy) but no_proxy does not contain 'localhost'; \
                    the mock OIDC provider would be called through the proxy (no_proxy={no_proxy:?})");
        }
    }

    /// The mock with the client [`Client::default`]
    pub async fn start() -> Self {
        Self::start_with(vec![ Client::default() ]).await
    }

    /// The mock with `clients` (at least one)
    pub async fn start_with(clients: Vec<Client>) -> Self {
        assert!(!clients.is_empty(), "the mock needs a client");
        Self::check_proxy();

        let listener = tokio::net::TcpListener::bind("localhost:0").await
            .expect("failed to bind mock oidc provider");
        let issuer = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let keys = Arc::<KeyState>::default();
        let router = router_with(&issuer, clients.clone(), keys.clone());

        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        Self { issuer, clients, keys, task }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The first client (the one of [`Self::start`])
    pub fn client(&self) -> &Client {
        &self.clients[0]
    }

    /// Rotates the signing key of this mock (key rotation of a provider):
    /// a new key with a new key id (`test-2`) signs the ID tokens and is
    /// the only one in the JWKS.  Other mocks keep their key.  Logout
    /// tokens ([`LogoutToken::sign`]) stay signed by the first key.
    pub fn rotate(&self) {
        LazyLock::force(&ROTATED);
        self.keys.rotated.store(true, Ordering::Relaxed);
    }

    /// The number of requests of the JWKS so far (tests of the caching of
    /// the keys by a client)
    pub fn jwks_fetches(&self) -> usize {
        self.keys.jwks_fetches.load(Ordering::Relaxed)
    }
}

async fn discovery(State(Provider { issuer, .. }): State<Provider>) -> Response {
    axum::Json(serde_json::json!({
        "issuer":					issuer,
        "authorization_endpoint":			format!("{issuer}/authorize"),
        "token_endpoint":				format!("{issuer}/token"),
        "jwks_uri":					format!("{issuer}/jwks"),
        "response_types_supported":			["code"],
        "subject_types_supported":			["public"],
        "id_token_signing_alg_values_supported":	["RS256"],
        "code_challenge_methods_supported":		["S256"],
        "scopes_supported":				["openid", "profile", "email"],
    })).into_response()
}

async fn jwks(State(provider): State<Provider>) -> Response {
    let key = provider.keys.current();

    provider.keys.jwks_fetches.fetch_add(1, Ordering::Relaxed);
    axum::Json(CoreJsonWebKeySet::new(vec![signing_key(key, key).as_verification_key()])).into_response()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorizeQuery {
    response_type:		String,
    client_id:			String,
    redirect_uri:		String,
    state:			String,
    nonce:			Option<String>,
    code_challenge:		Option<String>,
    code_challenge_method:	Option<String>,
    scope:			Option<String>,
    prompt:			Option<String>,
    max_age:			Option<String>,

    // the user and the behaviour (see the module documentation)
    mock_uid:			Option<String>,
    mock_name:			Option<String>,
    mock_email:			Option<String>,
    mock_groups:		Option<String>,
    mock_amr:			Option<String>,
    mock_misbehave:		Option<String>,
    mock_auth_age:		Option<String>,
    mock_sid:			Option<String>,
    mock_sub:			Option<String>,
    mock_claims:		Option<String>,
}

impl AuthorizeQuery {
    fn is_valid(&self, provider: &Provider) -> bool {
        self.response_type == "code" && provider.client(&self.client_id).is_some() &&
            self.code_challenge_method.as_deref().is_none_or(|m| m == "S256") &&
            self.mock_misbehave.as_deref().is_none_or(|m| m.is_empty() || Misbehave::parse(m).is_some()) &&
            self.max_age.as_deref().is_none_or(|a| a.parse::<u64>().is_ok()) &&
            self.mock_auth_age.as_deref().is_none_or(|a| a.is_empty() || a.parse::<u64>().is_ok()) &&
            self.claims().is_some()
    }

    /// The further claims of `mock_claims` (a JSON object); `None`: invalid
    fn claims(&self) -> Option<serde_json::Map<String, serde_json::Value>> {
        match self.mock_claims.as_deref() {
            None | Some("")	=> Some(serde_json::Map::new()),
            Some(s)		=> serde_json::from_str(s).ok(),
        }
    }

    /// `auth_time` of the login: now minus `mock_auth_age`, or now when
    /// the request forces a new login (`prompt=login`, `max_age`)
    fn auth_time(&self, now: i64) -> i64 {
        let age = self.mock_auth_age.as_deref().and_then(|a| a.parse::<i64>().ok()).unwrap_or(0);
        let max_age = self.max_age.as_deref().and_then(|a| a.parse::<i64>().ok()).unwrap_or(0);
        let relogin = self.prompt.as_deref().is_some_and(|p| p.split(' ').any(|p| p == "login")) ||
            (max_age > 0 && age > max_age);

        match relogin {
            true	=> now,
            false	=> now - age,
        }
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Login form for manual tests: the fields `mock_*`, the OAuth2
/// parameters as hidden fields; submitted to `/authorize` again
fn login_form(q: &AuthorizeQuery) -> Response {
    let hidden = serde_json::to_value(q).unwrap()
        .as_object().unwrap()
        .iter()
        .filter(|(k, _)| !k.starts_with("mock_"))
        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
        .map(|(k, v)| format!(r#"<input type="hidden" name="{}" value="{}">"#, escape(&k), escape(&v)))
        .collect::<String>();

    Html(format!(r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Mock OpenID Connect provider</title></head>
<body>
<h1>Mock OpenID Connect provider (TEST ONLY)</h1>
<form method="get" action="/authorize">
{hidden}
<p><label>UID <input name="mock_uid" required></label></p>
<p><label>Name <input name="mock_name"></label></p>
<p><label>Email <input name="mock_email" type="email"></label></p>
<p><label>Groups (comma separated) <input name="mock_groups"></label></p>
<p><label>Authentication <select name="mock_amr">
<option value="pwd,mfa" selected>password and MFA</option>
<option value="pwd">password only</option>
<option value="-">no amr claim</option>
</select></label></p>
<p><button type="submit">Log in</button></p>
</form>
</body>
</html>
"#)).into_response()
}

async fn authorize(State(provider): State<Provider>, Query(q): Query<AuthorizeQuery>) -> Response {
    if !q.is_valid(&provider) {
        return (StatusCode::BAD_REQUEST, "invalid authorization request").into_response();
    }

    let Some(uid) = q.mock_uid.clone().filter(|u| !u.is_empty()) else {
        return login_form(&q);
    };

    let auth_time = q.auth_time(chrono::Utc::now().timestamp());
    let claims = q.claims().unwrap_or_default();
    let sid = match q.mock_sid.as_deref() {
        None | Some("")	=> Some(format!("mock-sid-{uid}")),
        Some("-")	=> None,
        Some(s)		=> Some(s.to_string()),
    };
    let grant = Grant {
        client_id:	q.client_id,
        redirect_uri:	q.redirect_uri.clone(),
        nonce:		q.nonce,
        challenge:	q.code_challenge,
        name:		q.mock_name.filter(|n| !n.is_empty()).unwrap_or_else(|| uid.clone()),
        sub:		q.mock_sub.filter(|s| !s.is_empty()).unwrap_or_else(|| format!("mock-sub-{uid}")),
        uid:		uid,
        email:		q.mock_email.filter(|e| !e.is_empty()),
        groups:		q.mock_groups.as_deref().unwrap_or_default().split(',')
            .map(str::trim).filter(|g| !g.is_empty()).map(String::from).collect(),
        amr:		match q.mock_amr.as_deref() {
            Some("-")	=> None,
            Some(list)	=> Some(list.split(',').filter(|m| !m.is_empty()).map(String::from).collect()),
            None	=> Some(vec!["pwd".into(), "mfa".into()]),
        },
        auth_time:	auth_time,
        sid:		sid,
        claims:		claims,
        misbehave:	q.mock_misbehave.filter(|m| !m.is_empty()),
    };

    let mut target = url::Url::parse(&q.redirect_uri).unwrap();

    target.query_pairs_mut()
        .append_pair("code", &grant.encode())
        .append_pair("state", &q.state);

    (StatusCode::FOUND, [(LOCATION, target.to_string())]).into_response()
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type:		String,
    code:		String,
    redirect_uri:	String,
    code_verifier:	Option<String>,
    client_id:		Option<String>,
    client_secret:	Option<String>,
}

fn token_error(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({ "error": msg }))).into_response()
}

/// Client credentials from `Authorization: Basic` or the form
fn client_credentials(headers: &HeaderMap, form: &TokenForm) -> Option<(String, String)> {
    if let Some(basic) = headers.get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
    {
        let raw = base64::engine::general_purpose::STANDARD.decode(basic).ok()?;
        let raw = String::from_utf8(raw).ok()?;
        let (id, secret) = raw.split_once(':')?;
        let dec = |v: &str| url::form_urlencoded::parse(format!("x={v}").as_bytes())
            .next().map(|(_, v)| v.into_owned());

        return Some((dec(id)?, dec(secret)?));
    }

    Some((form.client_id.clone()?, form.client_secret.clone()?))
}

async fn token(State(provider): State<Provider>, headers: HeaderMap, Form(form): Form<TokenForm>) -> Response {
    let issuer = provider.issuer.clone();

    let Some(grant) = Grant::decode(&form.code) else {
        return token_error("invalid_grant");
    };

    if form.grant_type != "authorization_code" || form.redirect_uri != grant.redirect_uri {
        return token_error("invalid_grant");
    }

    match client_credentials(&headers, &form) {
        Some((id, secret)) if id == grant.client_id &&
            provider.client(&id).is_some_and(|c| c.secret == secret)	=> {},
        _								=> return token_error("invalid_client"),
    }

    // PKCE (S256)
    if let Some(challenge) = &grant.challenge {
        let Some(verifier) = &form.code_verifier else {
            return token_error("invalid_grant");
        };

        let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(verifier.as_bytes()));

        if computed != *challenge {
            return token_error("invalid_grant");
        }
    }

    let misbehave = grant.misbehave.as_deref().and_then(Misbehave::parse);
    let m = |v| misbehave == Some(v);
    let now = chrono::Utc::now();

    let mut standard = StandardClaims::new(SubjectIdentifier::new(grant.sub.clone()))
        .set_preferred_username(Some(EndUserUsername::new(grant.uid.clone())))
        .set_name(Some(LocalizedClaim::from(EndUserName::new(grant.name.clone()))));

    if let Some(email) = &grant.email {
        standard = standard.set_email(Some(EndUserEmail::new(email.clone())));

        // `email_verified` of the further claims wins (e.g. `false`)
        if !grant.claims.contains_key("email_verified") {
            standard = standard.set_email_verified(Some(true));
        }
    }

    let claims = IdTokenClaims::<MockClaims, CoreGenderClaim>::new(
        IssuerUrl::new(if m(Misbehave::WrongIssuer) { format!("{issuer}/other") } else { issuer }).unwrap(),
        vec![Audience::new(if m(Misbehave::WrongAudience) { "other-client".to_string() } else { grant.client_id })],
        if m(Misbehave::Expired) { now - chrono::Duration::minutes(5) } else { now + chrono::Duration::minutes(5) },
        now - chrono::Duration::minutes(if m(Misbehave::Expired) { 10 } else { 0 }),
        standard,
        MockClaims { sid: grant.sid.clone(), groups: grant.groups.clone(), extra: grant.claims.clone() },
    )
        .set_nonce(match m(Misbehave::WrongNonce) {
            true	=> Some(Nonce::new("wrong".to_string())),
            false	=> grant.nonce.map(Nonce::new),
        })
        .set_auth_method_refs(grant.amr.map(|l| l.into_iter().map(AuthenticationMethodReference::new).collect()))
        .set_auth_time(match m(Misbehave::NoAuthTime) {
            true	=> None,
            false	=> chrono::DateTime::from_timestamp(grant.auth_time, 0),
        });

    let access_token = AccessToken::new(format!("access-{}", grant.uid));
    let current = provider.keys.current();
    let key = match misbehave {
        Some(Misbehave::BadSignature)	=> signing_key(1, current),
        Some(Misbehave::UnknownKey)	=> signing_key(1, 1),
        _				=> signing_key(current, current),
    };

    let id_token = MockIdToken::new(claims, &key, CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                                    Some(&access_token), Some(&AuthorizationCode::new(form.code.clone())))
        .expect("failed to sign id token");

    axum::Json(serde_json::json!({
        "access_token":	access_token.secret(),
        "token_type":	"Bearer",
        "expires_in":	300,
        "id_token":	id_token.to_string(),
    })).into_response()
}

/// A logout token of the back-channel logout (OpenID Connect
/// Back-Channel Logout 1.0); the fields can be set to invalid values
#[derive(Debug, Clone)]
pub struct LogoutToken {
    pub iss:		String,
    pub aud:		String,
    /// issued at (Unix time)
    pub iat:		i64,
    pub sub:		Option<String>,
    pub sid:		Option<String>,
    /// the claim `events` with the back-channel logout event
    pub events:		bool,
    /// must not be part of a logout token
    pub nonce:		Option<String>,
    /// signed with a key which is not in the JWKS (key id of the
    /// published key)
    pub bad_signature:	bool,
}

impl LogoutToken {
    /// The JWT, RS256 signed
    pub fn sign(&self) -> String {
        use rsa::pkcs1::DecodeRsaPrivateKey as _;
        use rsa::signature::{ SignatureEncoding as _, Signer as _ };

        let b64 = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        let header = serde_json::json!({ "alg": "RS256", "typ": "logout+jwt", "kid": "test-0" });
        let mut claims = serde_json::json!({
            "iss":	self.iss,
            "aud":	self.aud,
            "iat":	self.iat,
            "exp":	self.iat + 120,
            "jti":	format!("jti-{}-{:?}-{:?}", self.iat, self.sub, self.sid),
        });

        let c = claims.as_object_mut().unwrap();

        if let Some(sub) = &self.sub {
            c.insert("sub".into(), sub.clone().into());
        }

        if let Some(sid) = &self.sid {
            c.insert("sid".into(), sid.clone().into());
        }

        if self.events {
            c.insert("events".into(), serde_json::json!({ "http://schemas.openid.net/event/backchannel-logout": {} }));
        }

        if let Some(nonce) = &self.nonce {
            c.insert("nonce".into(), nonce.clone().into());
        }

        let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
        let key = rsa::PrivateKey::from_pkcs1_pem(&KEYS[usize::from(self.bad_signature)])
            .expect("invalid test key");
        let signature = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key).sign(input.as_bytes());

        format!("{input}.{}", b64(&signature.to_bytes()))
    }
}

impl MockOidc {
    /// A valid logout token of this provider for the session `sid` of the
    /// user `sub` (`mock-sub-<uid>`), for the first client
    pub fn logout_token(&self, sub: Option<&str>, sid: Option<&str>) -> LogoutToken {
        LogoutToken {
            iss:		self.issuer.clone(),
            aud:		self.client().id.clone(),
            iat:		chrono::Utc::now().timestamp(),
            sub:		sub.map(String::from),
            sid:		sid.map(String::from),
            events:		true,
            nonce:		None,
            bad_signature:	false,
        }
    }
}

#[cfg(test)]
mod test;
