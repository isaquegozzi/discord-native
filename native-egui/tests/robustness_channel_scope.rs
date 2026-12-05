//! Isolated loopback REST contract: a channel page cannot silently contain
//! an explicitly different guild. Payload and session are synthetic.
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use discord_native_egui::rest::{AuthSession, RestClient, RestError};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{net::TcpListener, task::JoinHandle};

#[derive(Clone)]
struct Reply {
    channels: Value,
    requests: Arc<AtomicUsize>,
}

struct Fixture {
    base: String,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fixture {
    async fn start(channels: Value) -> Self {
        async fn handler(
            State(reply): State<Reply>,
            headers: HeaderMap,
        ) -> (StatusCode, Json<Value>) {
            assert_eq!(
                headers.get("authorization").unwrap(),
                "synthetic-channels-token"
            );
            reply.requests.fetch_add(1, Ordering::SeqCst);
            (StatusCode::OK, Json(reply.channels))
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route("/api/v10/guilds/10/channels", get(handler))
            .with_state(Reply {
                channels,
                requests: requests.clone(),
            });
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            base: format!("http://{address}/api/v10/"),
            requests,
            task,
        }
    }

    fn client(&self) -> RestClient {
        RestClient::new(&self.base)
            .unwrap()
            .with_session(AuthSession::new("synthetic-channels-token").unwrap())
    }
    fn assert_one_get(&self) {
        assert_eq!(self.requests.load(Ordering::SeqCst), 1);
    }
}

fn channel(id: &str, guild: Option<&str>) -> Value {
    let mut value = json!({"id":id,"type":0,"name":"fixture-channel"});
    if let Some(guild) = guild {
        value["guild_id"] = json!(guild);
    }
    value
}

#[tokio::test]
async fn mixed_guild_response_is_rejected_atomically() {
    // A wrong-guild entry in the middle must invalidate the whole response,
    // including the valid records around it.
    let fixture = Fixture::start(json!([
        channel("100", Some("10")),
        channel("101", Some("11")),
        channel("102", None)
    ]))
    .await;
    assert!(matches!(
        fixture.client().fetch_guild_channels("10").await,
        Err(RestError::InvalidResponse)
    ));
    fixture.assert_one_get();
}

#[tokio::test]
async fn missing_guild_metadata_is_scoped_and_valid_entries_are_kept() {
    let fixture = Fixture::start(json!([channel("100", Some("10")), channel("101", None)])).await;
    let channels = fixture.client().fetch_guild_channels("10").await.unwrap();
    assert_eq!(
        channels.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        vec!["100", "101"]
    );
    assert!(channels.iter().all(|c| c.guild_id.as_deref() == Some("10")));
    fixture.assert_one_get();
}
