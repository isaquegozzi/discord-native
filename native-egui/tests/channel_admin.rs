//! Independent offline/loopback channel administration regressions.
use discord_native_egui::{
    access,
    channel_admin::Operation as O,
    permissions::Decision as D,
    protocol::GatewayEvent as E,
    rest::{AuthSession, RestClient, RestError},
    state::AppState,
    worker::Command,
};
use serde_json::{Value, json};
fn create() -> O {
    O::Create {
        guild: "10".into(),
        kind: 0,
        name: "novo-canal".into(),
        parent: None,
    }
}
fn rename() -> O {
    O::Rename {
        guild: "10".into(),
        channel: "100".into(),
        kind: 0,
        name: "novo-nome".into(),
    }
}
fn state(bits: &str) -> AppState {
    let mut s = AppState::default();
    s.user.id = "1".into();
    let data = json!({"id":"10","name":"Sintético","owner_id":"99","roles":[{"id":"10","permissions":bits}],"members":[{"user":{"id":"1","username":"Sintético"},"roles":[],"communication_disabled_until":null}],"channels":[{"id":"100","type":0,"permission_overwrites":[]},{"id":"101","type":4,"permission_overwrites":[]}]});
    let guild = serde_json::from_str(&data.to_string()).unwrap();
    s.apply_gateway(E::GuildCreate(guild));
    s
}
#[test]
fn inputs_are_bounded_and_ids_cannot_escape_paths() {
    assert!(create().validate());
    for name in [
        "".into(),
        " ".into(),
        " x".into(),
        "x ".into(),
        "x\nq".into(),
        "é".repeat(101),
    ] {
        let mut o = create();
        if let O::Create { name: n, .. } = &mut o {
            *n = name
        };
        assert!(!o.validate());
    }
    let mut o = create();
    if let O::Create { name, .. } = &mut o {
        *name = "é".repeat(100)
    };
    assert!(o.validate());
    for id in ["0", "../x", "10?x", "18446744073709551616"] {
        let mut o = create();
        if let O::Create { guild, .. } = &mut o {
            *guild = id.into()
        };
        assert!(!o.validate());
    }
    for kind in [1, 3, 5, 13, 15, 255] {
        let mut o = create();
        if let O::Create { kind: k, .. } = &mut o {
            *k = kind
        };
        assert!(!o.validate());
    }
}
#[test]
fn guild_creation_ignores_unrelated_channel_overwrites() {
    let mut s = state("1040");
    assert_eq!(create().decision(&s), D::Allowed);
    let c=serde_json::from_str(r#"{"id":"100","guild_id":"10","type":0,"permission_overwrites":[{"id":"10","type":0,"allow":"0","deny":"16"}]}"#).unwrap();
    s.apply_gateway(E::ChannelUpsert(c));
    assert_eq!(create().decision(&s), D::Allowed);
    assert_eq!(rename().decision(&s), D::Denied);
}
#[test]
fn gates_unknown_revocation_parent_scope_and_reconnect() {
    assert_eq!(create().decision(&AppState::default()), D::Unknown);
    let mut s = state("1040");
    let command = Command::ChannelAdmin {
        account: "1".into(),
        epoch: 7,
        request: 1,
        operation: rename(),
    };
    assert_eq!(access::command_decision(&s, &command), D::Allowed);
    let mut nested = create();
    if let O::Create { parent, .. } = &mut nested {
        *parent = Some("101".into())
    };
    assert_eq!(nested.decision(&s), D::Allowed);
    if let O::Create { parent, .. } = &mut nested {
        *parent = Some("100".into())
    };
    assert_eq!(nested.decision(&s), D::Unknown);
    if let O::Create { parent, .. } = &mut nested {
        *parent = Some("999".into())
    };
    assert_eq!(nested.decision(&s), D::Unknown);
    s.apply_gateway(E::Reconnecting);
    assert_eq!(access::command_decision(&s, &command), D::Unknown);
    assert_eq!(create().decision(&s), D::Unknown);
    assert_eq!(create().decision(&state("1024")), D::Denied);
    let mut owner = state("0");
    owner.guilds[0].access.owner_id = "1".parse().ok();
    owner.guilds[0].channels.clear();
    assert_eq!(create().decision(&owner), D::Allowed);
}
#[test]
fn category_parent_and_rename_kind_are_checked() {
    let s = state("1040");
    let invalid = O::Create {
        guild: "10".into(),
        kind: 4,
        name: "Categoria".into(),
        parent: Some("101".into()),
    };
    assert!(!invalid.validate());
    let invalid = O::Rename {
        guild: "10".into(),
        channel: "100".into(),
        kind: 2,
        name: "Voz".into(),
    };
    assert_eq!(invalid.decision(&s), D::Unknown);
    let mut s = s;
    s.user.id = "2".into();
    s.guilds[0].access.member = None;
    assert_eq!(create().decision(&s), D::Unknown);
}
#[test]
fn malformed_or_unavailable_context_cannot_grant_admin() {
    let mut s = state("1040");
    s.guilds[0].unavailable = true;
    assert_eq!(create().decision(&s), D::Unknown);
    assert_eq!(rename().decision(&s), D::Unknown);
    let mut s = state("1040");
    s.guilds[0].access.roles = Default::default();
    assert!(!create().decision(&s).is_allowed());
    let mut s = state("1040");
    s.guilds[0].channels[0].guild_id = Some("999".into());
    assert_eq!(rename().decision(&s), D::Unknown);
}
#[test]
fn response_scope_kind_and_parent_are_mandatory() {
    use discord_native_egui::model::Channel;
    let op = create();
    let c = Channel {
        id: "200".into(),
        guild_id: Some("10".into()),
        name: "normalizado".into(),
        kind: 0,
        ..Default::default()
    };
    assert!(op.accepts(&c));
    for bad in [
        Channel {
            guild_id: None,
            ..c.clone()
        },
        Channel {
            guild_id: Some("999".into()),
            ..c.clone()
        },
        Channel {
            kind: 2,
            ..c.clone()
        },
        Channel {
            parent_id: Some("101".into()),
            ..c.clone()
        },
        Channel {
            id: "0".into(),
            ..c.clone()
        },
    ] {
        assert!(!op.accepts(&bad));
    }
    assert!(!rename().accepts(&c));
    let matching=Channel {id:"100".into(), name:"novo-nome".into(), ..c.clone()};
    assert!(rename().accepts(&matching));
    assert!(!rename().accepts(&Channel{name:"outro-nome".into(), ..matching}));
}
async fn fixture() -> (
    RestClient,
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use axum::{
        Json, Router,
        extract::{Path, State},
        routing::{patch, post},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let count = Arc::new(AtomicUsize::new(0));
    async fn handler(
        Path(id): Path<String>,
        State(count): State<Arc<AtomicUsize>>,
        headers: axum::http::HeaderMap,
        Json(body): Json<Value>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        count.fetch_add(1, Ordering::SeqCst);
        if headers.get("authorization").and_then(|h| h.to_str().ok())
            != Some("synthetic-local-token")
        {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        }
        if body["name"] == "challenge" {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({"captcha_key":[]})),
            )
                .into_response();
        }
        if body["name"] == "limited" {
            return axum::http::StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        if body["name"] == "wrong-guild" {
            return Json(json!({"id":"100","guild_id":"999","type":0,"name":"x"})).into_response();
        }
        if body["name"] == "wrong-channel" {
            return Json(json!({"id":"999","guild_id":"10","type":0,"name":"x"})).into_response();
        }
        if body["name"] == "missing-type" {
            return Json(json!({"id":"100","guild_id":"10","name":"x"})).into_response();
        }
        if body["name"] == "wrong-name" {
            return Json(json!({"id":"100","guild_id":"10","type":0,"name":"outro-nome"})).into_response();
        }
        Json(json!({"id":if id=="10"{"100"}else{&id},"guild_id":"10","type":body.get("type").cloned().unwrap_or(json!(0)),"name":body["name"],"parent_id":body.get("parent_id").cloned().unwrap_or(Value::Null),"permission_overwrites":[]})).into_response()
    }
    let app = Router::new()
        .route("/guilds/{id}/channels", post(handler))
        .route("/channels/{id}", patch(handler))
        .with_state(count.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (
        RestClient::new(&format!("http://{addr}/"))
            .unwrap()
            .with_session(AuthSession::new("synthetic-local-token").unwrap()),
        task,
        count,
    )
}
#[tokio::test]
async fn loopback_single_request_and_response_binding() {
    use std::sync::atomic::Ordering;
    let (rest, task, count) = fixture().await;
    assert_eq!(
        rest.channel_admin(&create()).await.unwrap().name,
        "novo-canal"
    );
    assert_eq!(rest.channel_admin(&rename()).await.unwrap().id, "100");
    for name in ["wrong-guild", "wrong-channel", "missing-type", "wrong-name"] {
        let mut op = rename();
        if let O::Rename { name: n, .. } = &mut op {
            *n = name.into()
        };
        assert!(matches!(
            rest.channel_admin(&op).await,
            Err(RestError::InvalidResponse)
        ));
    }
    let mut nested = create();
    if let O::Create { parent, .. } = &mut nested {
        *parent = Some("101".into())
    };
    assert_eq!(
        rest.channel_admin(&nested)
            .await
            .unwrap()
            .parent_id
            .as_deref(),
        Some("101")
    );
    assert_eq!(count.load(Ordering::SeqCst), 7);
    task.abort();
}
#[tokio::test]
async fn challenge_and_rate_limit_never_retry_and_invalid_never_sends() {
    use std::sync::atomic::Ordering;
    let (rest, task, count) = fixture().await;
    for name in ["challenge", "limited"] {
        let mut op = create();
        if let O::Create { name: n, .. } = &mut op {
            *n = name.into()
        };
        let error = rest.channel_admin(&op).await.unwrap_err();
        assert!(matches!(
            error,
            RestError::AuthenticationChallenge | RestError::Status(429)
        ));
    }
    let mut invalid = create();
    if let O::Create { guild, .. } = &mut invalid {
        *guild = "../x".into()
    };
    assert!(matches!(
        rest.channel_admin(&invalid).await,
        Err(RestError::InvalidInput)
    ));
    assert_eq!(count.load(Ordering::SeqCst), 2);
    task.abort();
}

#[test]
fn guild_creation_timeout_matches_conservative_policy_and_admin_exemption() {
    use discord_native_egui::access::Deadline;
    let mut s = state("1040");
    for deadline in [Deadline::Until(i64::MAX), Deadline::Unknown] {
        s.guilds[0].access.member.as_mut().unwrap().timeout = deadline;
        assert!(!create().decision(&s).is_allowed());
        assert!(
            !access::command_decision(
                &s,
                &Command::ChannelAdmin {
                    account: "1".into(),
                    epoch: 7,
                    request: 1,
                    operation: create()
                }
            )
            .is_allowed()
        );
    }
    s.guilds[0].access.owner_id = "1".parse().ok();
    assert_eq!(create().decision(&s), D::Allowed);
    let mut s = state("8");
    s.guilds[0].access.member.as_mut().unwrap().timeout = Deadline::Until(i64::MAX);
    assert_eq!(create().decision(&s), D::Allowed);
    assert_eq!(
        access::command_decision(
            &s,
            &Command::ChannelAdmin {
                account: "2".into(),
                epoch: 7,
                request: 2,
                operation: create()
            }
        ),
        D::Unknown
    );
}
