//! Time-limited operator confirmation for one compiled-in public client.
use crate::{
    admin_oidc_client::{self, LookupOutcome},
    admin_suspend::{self, Preflight},
    cache_store::CacheStore,
    logout_http::cookie_value,
    me_http::{make_cookie, new_csrf_secret},
    oidc_client_operator::{self, ClientSpec, Creation},
    session_store::session_codec_from_env,
};
use anyhow::Result;
use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, State, rejection::FormRejection},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use cookie::SameSite;
use id_compat::{csrf, session::SessionCodec};
use serde::Deserialize;
use std::{
    env,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use ydb::Client;

const PATH: &str = "/api/v1/auth/admin/clients/universe";
const CSRF: &str = "__Host-universe-review";
const LOGIN: &str = r#"<p>Для подключения сервиса нужна учётная запись администратора ID с подтверждённым вторым фактором.</p>
<p><a href="/login" target="_blank" rel="noopener noreferrer">Войти в UPD Space ID в новой вкладке</a></p>
<p>После входа вернись сюда и нажми <a href="">Проверить доступ</a>.</p>"#;
const UNAVAILABLE: &str = "<p>Не удалось проверить состояние ID. Попробуй позже.</p>";
struct Config {
    client: Arc<Client>,
    codec: Arc<SessionCodec>,
    budget: CacheStore,
    session_cookie: String,
    spec: ClientSpec,
    digest: String,
    until: u64,
}

pub fn router(client: Arc<Client>) -> Result<Option<Router>> {
    let Ok(value) = env::var("ID_UNIVERSE_REGISTRATION_UNTIL") else {
        return Ok(None);
    };
    let spec: ClientSpec = serde_json::from_str(include_str!("../data/universe-client.json"))?;
    let table = env::var("YDB_CACHE_TABLE").unwrap_or_else(|_| "id_shared_cache".into());
    let config = Config {
        digest: spec.review_digest()?,
        spec,
        budget: CacheStore::new(client.clone(), &table, "", 1)?,
        codec: session_codec_from_env()?,
        client,
        session_cookie: env::var("SESSION_COOKIE_NAME").unwrap_or_else(|_| "sessionid".into()),
        until: value.parse()?,
    };
    Ok(Some(
        Router::new()
            .route(PATH, get(review).post(register))
            .layer(DefaultBodyLimit::max(16 * 1024))
            .with_state(Arc::new(config)),
    ))
}

fn page(status: StatusCode, content: &str) -> Response {
    let html = include_str!("../data/universe-registration.html").replace("{{content}}", content);
    (status, [
        (header::CACHE_CONTROL,"private, no-store"),
        (header::CONTENT_SECURITY_POLICY,"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::HeaderName::from_static("x-robots-tag"),"noindex, nofollow"),
    ],Html(html)).into_response()
}

async fn operator(config: &Config, headers: &HeaderMap) -> Result<(String, i32), Box<Response>> {
    let now = SystemTime::now();
    if now
        .duration_since(UNIX_EPOCH)
        .map_or(true, |d| d.as_secs() >= config.until)
    {
        return Err(Box::new(StatusCode::NOT_FOUND.into_response()));
    }
    let Some(token) = cookie_value(headers, &config.session_cookie) else {
        return Err(Box::new(page(StatusCode::UNAUTHORIZED, LOGIN)));
    };
    match admin_suspend::preflight(&config.client, config.codec.clone(), &token, now).await {
        Ok(Preflight::Ready { actor_id, .. }) => Ok((token, actor_id)),
        Ok(Preflight::Unauthorized) => Err(Box::new(page(StatusCode::UNAUTHORIZED, LOGIN))),
        Ok(Preflight::Forbidden) => Err(Box::new(page(
            StatusCode::FORBIDDEN,
            "<p>Нужна активная сессия сотрудника с правами суперпользователя и подтверждённым MFA.</p>",
        ))),
        Err(_) => Err(Box::new(page(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE))),
    }
}

fn preview(digest: &str) -> Response {
    let nonce = new_csrf_secret();
    let content = format!(
        r#"<p>Подключить вход для портала и лаунчера? Это одноразовая регистрация сервиса. Каждый игрок сам разрешит вход.</p>
<p>Публичный клиент <code>universe</code> · <code>authorization_code</code> с PKCE S256. Только <code>openid</code>, без доступа к почте и без секрета клиента.</p>
<p>Единственный адрес возврата<br><code>https://universe.updspace.com/api/v1/universe/oidc/callback</code></p>
<form method="post" action="{PATH}">
<input type="hidden" name="csrf" value="{nonce}"><input type="hidden" name="digest" value="{digest}">
<label>Текущий пароль администратора ID<input type="password" name="password" autocomplete="current-password" maxlength="512" required></label>
<button>Подключить Universe</button></form>"#
    );
    let mut response = page(StatusCode::OK, &content);
    let cookie = make_cookie(CSRF, &nonce, true, true, SameSite::Strict, None, Some(600));
    if let Ok(value) = cookie.parse() {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

async fn review(State(config): State<Arc<Config>>, headers: HeaderMap) -> Response {
    if let Err(response) = operator(&config, &headers).await {
        return *response;
    }
    let spec = &config.spec;
    match admin_oidc_client::by_client_id(&config.client, spec.client_id.clone()).await {
        Ok(LookupOutcome::NotFound) => preview(&config.digest),
        Ok(LookupOutcome::Found(client))
            if client.is_public
                && !client.is_first_party
                && client.redirect_uris == spec.redirect_uris
                && client.allowed_scopes == spec.allowed_scopes
                && client.grant_types == spec.grant_types
                && client.response_types == ["code"] =>
        {
            page(
                StatusCode::OK,
                r#"<p>Клиент зарегистрирован в ID. Портал проверяет подключение каждые две минуты.</p><a href="https://universe.updspace.com/account">Открыть личный кабинет</a>"#,
            )
        }
        Ok(_) => page(
            StatusCode::CONFLICT,
            "<p>Идентификатор universe занят. Существующие настройки сохранены.</p>",
        ),
        Err(_) => page(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    csrf: String,
    digest: String,
    password: String,
}

fn verified(headers: &HeaderMap, input: &Confirmation, digest: &str) -> bool {
    headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin == "https://id.updspace.com")
        && input.digest == digest
        && !input.password.is_empty()
        && input.password.len() <= 4096
        && cookie_value(headers, CSRF)
            .is_some_and(|cookie| csrf::matches(&cookie, &input.csrf).unwrap_or(false))
}

async fn register(
    State(config): State<Arc<Config>>,
    headers: HeaderMap,
    form: Result<Form<Confirmation>, FormRejection>,
) -> Response {
    let Ok(Form(input)) = form else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !verified(&headers, &input, &config.digest) {
        return page(
            StatusCode::FORBIDDEN,
            r#"<p>Подтверждение устарело. <a href="">Открыть заново</a></p>"#,
        );
    }
    let (token, actor) = match operator(&config, &headers).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    match config
        .budget
        .advance_window(
            &format!("rl:admin_universe:operator:{actor}"),
            300,
            SystemTime::now(),
        )
        .await
    {
        Ok(value) if value.count <= 5 => {}
        Ok(_) => {
            return page(
                StatusCode::TOO_MANY_REQUESTS,
                "<p>Попробуй снова через пять минут.</p>",
            );
        }
        Err(_) => return page(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE),
    }
    for apply in [false, true] {
        let result = oidc_client_operator::create(
            &config.client,
            config.codec.clone(),
            token.clone(),
            input.password.clone(),
            Creation {
                spec: config.spec.clone(),
                expected_config_digest: Some(input.digest.clone()),
                apply,
                secret_output: None,
            },
        )
        .await;
        match result {
            Ok(report)
                if report.review_digest.as_ref() == Some(&input.digest)
                    && !report.secret_generated => {}
            _ => {
                return page(
                    StatusCode::CONFLICT,
                    r#"<p>Не удалось подтвердить регистрацию. Проверь пароль, сессию и <a href="">текущее состояние клиента</a>.</p>"#,
                );
            }
        }
    }
    Redirect::to(PATH).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn review_matches_portal() -> Result<()> {
        let spec: ClientSpec = serde_json::from_str(include_str!("../data/universe-client.json"))?;
        assert!(spec.is_public && !spec.is_first_party);
        assert_eq!(spec.client_id, "universe");
        assert_eq!(
            spec.redirect_uris,
            ["https://universe.updspace.com/api/v1/universe/oidc/callback"]
        );
        assert_eq!(spec.allowed_scopes, ["openid"]);
        assert_eq!(spec.grant_types, ["authorization_code"]);
        let digest = spec.review_digest()?;
        let response = preview(&digest);
        let cookie = response.headers()[header::SET_COOKIE].to_str()?;
        for flag in ["HttpOnly", "SameSite=Strict", "Secure", "Max-Age=600"] {
            assert!(cookie.contains(flag));
        }
        let html = String::from_utf8(to_bytes(response.into_body(), 8192).await?.to_vec())?;
        for field in [
            digest.as_str(),
            spec.redirect_uris[0].as_str(),
            PATH,
            "openid",
            "authorization_code",
        ] {
            assert!(html.contains(field));
        }
        Ok(())
    }

    #[test]
    fn only_same_origin_review_can_confirm() -> Result<()> {
        let nonce = new_csrf_secret();
        let mut headers = HeaderMap::new();
        let mut input = Confirmation {
            csrf: nonce.clone(),
            digest: "review".into(),
            password: "example".into(),
        };
        headers.insert(header::COOKIE, format!("{CSRF}={nonce}").parse()?);
        assert!(!verified(&headers, &input, "review"));
        headers.insert(header::ORIGIN, "https://universe.updspace.com".parse()?);
        assert!(!verified(&headers, &input, "review"));
        headers.insert(header::ORIGIN, "https://id.updspace.com".parse()?);
        assert!(verified(&headers, &input, "review"));
        assert!(!verified(&headers, &input, "changed"));
        input.csrf.clear();
        assert!(!verified(&headers, &input, "review"));
        assert!(
            serde_json::from_str::<Confirmation>(
                r#"{"digest":"review","csrf":"","password":"a","client_id":"different"}"#
            )
            .is_err()
        );
        Ok(())
    }
}
