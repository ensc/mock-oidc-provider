// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use openidconnect::core::{ CoreIdToken, CoreIdTokenClaims, CoreIdTokenVerifier, CoreJsonWebKeySet };
use openidconnect::{ ClientId, ClientSecret, JsonWebKey as _ };

use super::*;

const REDIRECT: &str = "http://app.localhost:1/auth/callback";
const VERIFIER: &str = "verifier-0123456789-0123456789-0123456789-0123";

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The authorization request of a backend (PKCE S256, nonce)
fn request(mock: &MockOidc) -> String {
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(VERIFIER.as_bytes()));
    let mut url = url::Url::parse(&format!("{}/authorize", mock.issuer())).unwrap();

    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &mock.client().id)
        .append_pair("redirect_uri", REDIRECT)
        .append_pair("scope", "openid profile email")
        .append_pair("state", "the-state")
        .append_pair("nonce", "the-nonce")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    url.to_string()
}

/// `code` and `state` of the redirect to the backend
async fn authorize(url: &str) -> (String, String) {
    let resp = client().get(url).send().await.unwrap();

    assert!(resp.status().is_redirection(), "{}", resp.status());

    let location = url::Url::parse(resp.headers()[LOCATION].to_str().unwrap()).unwrap();
    let param = |n: &str| location.query_pairs().find(|(k, _)| k == n).unwrap().1.into_owned();

    assert!(location.as_str().starts_with(REDIRECT));
    (param("code"), param("state"))
}

async fn token(mock: &MockOidc, code: &str, secret: &str, verifier: &str) -> reqwest::Response {
    client().post(format!("{}/token", mock.issuer()))
        .basic_auth(&mock.client().id, Some(secret))
        .form(&[("grant_type", "authorization_code"), ("code", code),
                ("redirect_uri", REDIRECT), ("code_verifier", verifier)])
        .send().await.unwrap()
}

/// The verified claims of the ID token of a login of `user`
async fn login(mock: &MockOidc, user: &MockUser, misbehave: Option<Misbehave>)
               -> Result<CoreIdTokenClaims, String> {
    let (code, state) = authorize(&user.authorize_url(&request(mock), misbehave)).await;

    assert_eq!(state, "the-state");

    let resp = token(mock, &code, &mock.client().secret, VERIFIER).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let body: serde_json::Value = resp.json().await.unwrap();
    let id_token: CoreIdToken = body["id_token"].as_str().unwrap().parse().unwrap();
    let jwks: CoreJsonWebKeySet = client().get(format!("{}/jwks", mock.issuer()))
        .send().await.unwrap()
        .json().await.unwrap();
    let verifier = CoreIdTokenVerifier::new_confidential_client(
        ClientId::new(mock.client().id.clone()),
        ClientSecret::new(mock.client().secret.clone()),
        IssuerUrl::new(mock.issuer().into()).unwrap(),
        jwks);

    id_token.claims(&verifier, &Nonce::new("the-nonce".into()))
        .cloned()
        .map_err(|e| e.to_string())
}

/// The `error` of a refused token request
async fn error(resp: reqwest::Response) -> String {
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    resp.json::<serde_json::Value>().await.unwrap()["error"].as_str().unwrap().to_string()
}

fn amr(claims: &CoreIdTokenClaims) -> Option<Vec<String>> {
    claims.auth_method_refs().map(|l| l.iter().map(|m| m.to_string()).collect())
}

#[tokio::test]
async fn test_00() {
    let mock = MockOidc::start().await;
    let user = MockUser::new("jdoe", "Jane Doe").with_email("jane.doe@example.org");
    let claims = login(&mock, &user, None).await.unwrap();

    assert_eq!(claims.preferred_username().map(|u| u.as_str()), Some("jdoe"));
    assert_eq!(claims.subject().as_str(), "mock-sub-jdoe");
    assert_eq!(claims.name().and_then(|n| n.get(None)).map(|n| n.as_str()), Some("Jane Doe"));
    assert_eq!(claims.email().map(|e| e.as_str()), Some("jane.doe@example.org"));
    assert_eq!(amr(&claims), Some(vec!["pwd".to_string(), "mfa".to_string()]));

    // without email, password only, without amr
    let claims = login(&mock, &MockUser::new("x/y z", "X").with_amr(Some(&["pwd"])), None).await.unwrap();

    assert_eq!(claims.preferred_username().map(|u| u.as_str()), Some("x/y z"));
    assert_eq!(claims.email(), None);
    assert_eq!(amr(&claims), Some(vec!["pwd".to_string()]));

    let claims = login(&mock, &MockUser::new("jdoe", "Jane").with_sub("s-42"), None).await.unwrap();

    assert_eq!(claims.subject().as_str(), "s-42");

    let claims = login(&mock, &MockUser::new("jdoe", "Jane").with_amr(None), None).await.unwrap();

    assert_eq!(amr(&claims), None);
}

/// Every kind of invalid ID token is rejected by the verification
#[tokio::test]
async fn test_01() {
    let mock = MockOidc::start().await;
    let user = MockUser::new("jdoe", "Jane Doe");

    for m in Misbehave::ALL {
        match m {
            // a valid token; the client must require auth_time
            Misbehave::NoAuthTime	=> assert_eq!(login(&mock, &user, Some(m)).await.unwrap().auth_time(), None),
            _				=> assert!(login(&mock, &user, Some(m)).await.is_err(), "{m:?} accepted"),
        }
    }
}

/// Wrong client secret, PKCE verifier or unknown code
#[tokio::test]
async fn test_02() {
    let mock = MockOidc::start().await;
    let user = MockUser::new("jdoe", "Jane Doe");
    let (code, _) = authorize(&user.authorize_url(&request(&mock), None)).await;

    assert_eq!(error(token(&mock, &code, "wrong", VERIFIER).await).await, "invalid_client");
    assert_eq!(error(token(&mock, &code, &mock.client().secret, "wrong-verifier").await).await, "invalid_grant");
    assert_eq!(error(token(&mock, "garbage", &mock.client().secret, VERIFIER).await).await, "invalid_grant");

    // an invalid authorization request
    let bad = request(&mock).replace(&mock.client().id, "other");
    let resp = client().get(user.authorize_url(&bad, None)).send().await.unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

/// Manual login: the form submits the user to the authorization endpoint
#[tokio::test]
async fn test_03() {
    let mock = MockOidc::start().await;
    let resp = client().get(request(&mock)).send().await.unwrap();

    assert_eq!(resp.status(), StatusCode::OK);

    let form = resp.text().await.unwrap();

    assert!(form.contains(r#"name="mock_uid""#), "{form}");
    assert!(form.contains(r#"name="state" value="the-state""#), "{form}");

    // as the browser submits it: empty email, password only
    let mut submit = url::Url::parse(&request(&mock)).unwrap();

    submit.query_pairs_mut()
        .append_pair("mock_uid", "jdoe")
        .append_pair("mock_name", "")
        .append_pair("mock_email", "")
        .append_pair("mock_amr", "pwd");

    let (code, _) = authorize(submit.as_str()).await;
    let resp = token(&mock, &code, &mock.client().secret, VERIFIER).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let grant = Grant::decode(&code).unwrap();

    assert_eq!((grant.uid.as_str(), grant.name.as_str()), ("jdoe", "jdoe"));
    assert_eq!(grant.email, None);
    assert_eq!(grant.amr, Some(vec!["pwd".to_string()]));
}

/// `auth_time`: the age of the login; a new login with `prompt=login` or
/// a `max_age` below the age (not with `max_age=0`)
#[tokio::test]
async fn test_04() {
    let mock = MockOidc::start().await;
    let user = MockUser::new("jdoe", "Jane Doe").with_auth_age(3600);
    let age = async |extra: &str| {
        let url = user.authorize_url(&format!("{}{extra}", request(&mock)), None);
        let (code, _) = authorize(&url).await;

        chrono::Utc::now().timestamp() - Grant::decode(&code).unwrap().auth_time
    };

    assert!((3600..3610).contains(&age("").await));
    assert!((3600..3610).contains(&age("&max_age=7200").await));
    assert!((3600..3610).contains(&age("&max_age=0").await));
    assert!((0..10).contains(&age("&max_age=300").await));
    assert!((0..10).contains(&age("&prompt=login").await));

    let claims = login(&mock, &user, None).await.unwrap();
    let auth_age = chrono::Utc::now() - claims.auth_time().unwrap();

    assert!((3600..3610).contains(&auth_age.num_seconds()));
}

/// The claim `sid`; logout tokens are signed with the published key
#[tokio::test]
async fn test_05() {
    use openidconnect::JsonWebKey as _;

    let mock = MockOidc::start().await;
    let payload = |jwt: &str| -> serde_json::Value {
        let part = jwt.split('.').nth(1).unwrap();

        serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    let id_token = async |user: &MockUser| {
        let (code, _) = authorize(&user.authorize_url(&request(&mock), None)).await;
        let body: serde_json::Value = token(&mock, &code, &mock.client().secret, VERIFIER).await.json().await.unwrap();

        payload(body["id_token"].as_str().unwrap())
    };

    let user = MockUser::new("jdoe", "Jane Doe");

    assert_eq!(id_token(&user).await["sid"], "mock-sid-jdoe");
    assert_eq!(id_token(&user.clone().with_sid(Some("s1"))).await["sid"], "s1");
    assert!(id_token(&user.with_sid(None)).await.get("sid").is_none());

    let jwks: CoreJsonWebKeySet = client().get(format!("{}/jwks", mock.issuer()))
        .send().await.unwrap()
        .json().await.unwrap();
    let verify = |jwt: &str| {
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(sig).unwrap();

        jwks.keys()[0].verify_signature(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256, input.as_bytes(), &sig)
    };

    let good = mock.logout_token(Some("mock-sub-jdoe"), Some("s1"));
    let claims = payload(&good.sign());

    assert!(verify(&good.sign()).is_ok());
    assert_eq!((claims["sub"].as_str(), claims["sid"].as_str()), (Some("mock-sub-jdoe"), Some("s1")));
    assert!(claims["events"].get("http://schemas.openid.net/event/backchannel-logout").is_some());

    let bad = LogoutToken { bad_signature: true, ..good };

    assert!(verify(&bad.sign()).is_err());
}

/// Several clients: each with its own secret; further claims of the ID
/// token
#[tokio::test]
async fn test_06() {
    let mock = MockOidc::start_with(vec![ Client::new("app-a", "secret-a"), Client::new("app-b", "secret-b") ]).await;
    let user = MockUser::new("jdoe", "Jane Doe")
        .with_claim("department", "it")
        .with_claim("level", 3);

    assert_eq!(mock.client().id, "app-a");
    login(&mock, &user, None).await.unwrap();

    // the code of app-a with the credentials of app-b, of an unknown client
    let (code, _) = authorize(&user.authorize_url(&request(&mock), None)).await;
    let with = |id: &str, secret: &str| client().post(format!("{}/token", mock.issuer()))
        .basic_auth(id, Some(secret))
        .form(&[("grant_type", "authorization_code"), ("code", code.as_str()),
                ("redirect_uri", REDIRECT), ("code_verifier", VERIFIER)])
        .send();

    assert_eq!(error(with("app-b", "secret-b").await.unwrap()).await, "invalid_client");
    assert_eq!(error(with("app-a", "secret-b").await.unwrap()).await, "invalid_client");

    // app-b itself; the further claims in the ID token
    let url = user.authorize_url(&request(&mock).replace("client_id=app-a", "client_id=app-b"), None);
    let (code, _) = authorize(&url).await;
    let resp = client().post(format!("{}/token", mock.issuer()))
        .basic_auth("app-b", Some("secret-b"))
        .form(&[("grant_type", "authorization_code"), ("code", code.as_str()),
                ("redirect_uri", REDIRECT), ("code_verifier", VERIFIER)])
        .send().await.unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let payload = body["id_token"].as_str().unwrap().split('.').nth(1).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD
                                                           .decode(payload).unwrap()).unwrap();

    assert_eq!(claims["aud"], serde_json::json!([ "app-b" ]));
    assert_eq!(claims["department"], "it");
    assert_eq!(claims["level"], 3);
    assert_eq!(claims["preferred_username"], "jdoe");

    // an unknown client, invalid further claims: no authorization
    for url in [ request(&mock).replace("client_id=app-a", "client_id=other"),
                 format!("{}&mock_uid=jdoe&mock_claims=%5B1%5D", request(&mock)) ] {
        assert_eq!(client().get(&url).send().await.unwrap().status(), StatusCode::BAD_REQUEST, "{url}");
    }

    // the option of the binary
    assert_eq!("id:s:x".parse::<Client>(), Ok(Client::new("id", "s:x")));
    assert!(":s".parse::<Client>().is_err() && "id".parse::<Client>().is_err());
}

/// Key rotation: the JWKS requests are counted per mock; after
/// `rotate()` a new key (`test-2`) signs and is the only one in the JWKS,
/// a token of the old key does not verify with it; another mock keeps
/// its key
#[tokio::test]
async fn test_07() {
    let mock = MockOidc::start().await;
    let other = MockOidc::start().await;
    let user = MockUser::new("jdoe", "Jane Doe");
    let kid = |jwks: &CoreJsonWebKeySet| jwks.keys().iter()
        .map(|k| k.key_id().unwrap().to_string())
        .collect::<Vec<_>>();
    let jwks = async |mock: &MockOidc| -> CoreJsonWebKeySet {
        client().get(format!("{}/jwks", mock.issuer())).send().await.unwrap().json().await.unwrap()
    };

    assert_eq!(mock.jwks_fetches(), 0);
    login(&mock, &user, None).await.unwrap();
    assert_eq!(mock.jwks_fetches(), 1);
    assert_eq!(kid(&jwks(&mock).await), ["test-0"]);
    assert_eq!(mock.jwks_fetches(), 2);

    // a token of the old key
    let (code, _) = authorize(&user.authorize_url(&request(&mock), None)).await;
    let old: serde_json::Value = token(&mock, &code, &mock.client().secret, VERIFIER).await.json().await.unwrap();
    let old: CoreIdToken = old["id_token"].as_str().unwrap().parse().unwrap();

    mock.rotate();
    assert_eq!(kid(&jwks(&mock).await), ["test-2"]);
    login(&mock, &user, None).await.unwrap();

    let verifier = CoreIdTokenVerifier::new_confidential_client(
        ClientId::new(mock.client().id.clone()),
        ClientSecret::new(mock.client().secret.clone()),
        IssuerUrl::new(mock.issuer().into()).unwrap(),
        jwks(&mock).await);

    assert!(old.claims(&verifier, &Nonce::new("the-nonce".into())).is_err());

    // the other mock: its key, its count
    assert_eq!(other.jwks_fetches(), 0);
    assert_eq!(kid(&jwks(&other).await), ["test-0"]);
    login(&other, &user, None).await.unwrap();
    assert_eq!(other.jwks_fetches(), 2);
}

/// `email_verified`: `true` with an email, a further claim replaces it
#[tokio::test]
async fn test_08() {
    let mock = MockOidc::start().await;
    let user = MockUser::new("jdoe", "Jane Doe").with_email("jane.doe@example.org");
    let claims = login(&mock, &user, None).await.unwrap();

    assert_eq!(claims.email_verified(), Some(true));

    let claims = login(&mock, &user.with_claim("email_verified", false), None).await.unwrap();

    assert_eq!(claims.email().map(|e| e.as_str()), Some("jane.doe@example.org"));
    assert_eq!(claims.email_verified(), Some(false));
}
