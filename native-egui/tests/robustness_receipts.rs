//! Reproducible, loopback-only receipts: a success body from an unrelated
//! account must never acknowledge a local reply. No real account I/O.
use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::any,
};
use discord_native_egui::{
    model::User,
    rest::{AuthSession, RestClient, RestError},
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{net::TcpListener, task::JoinHandle};

const TOKEN: &str = "synthetic-receipt-token";

#[derive(Clone)]
struct Response {
    receipt: Value,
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
    async fn start(receipt: Value) -> Self {
        async fn handle(
            State(state): State<Response>,
            headers: HeaderMap,
            _body: Bytes,
        ) -> (StatusCode, Json<Value>) {
            assert_eq!(headers.get("authorization").unwrap(), TOKEN);
            state.requests.fetch_add(1, Ordering::SeqCst);
            (StatusCode::OK, Json(state.receipt))
        }
        let requests = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().fallback(any(handle)).with_state(Response {
            receipt,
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
        let mut session = AuthSession::new(TOKEN).unwrap();
        session.user = Some(User {
            id: "1".into(),
            username: "Fixture".into(),
            ..Default::default()
        });
        RestClient::new(&self.base).unwrap().with_session(session)
    }

    fn sent_once(&self) {
        assert_eq!(
            self.requests.load(Ordering::SeqCst),
            1,
            "a rejected receipt must never cause an automatic retry"
        );
    }
}

fn message(author: &str) -> Value {
    let mut value = json!({
        "id": "21",
        "channel_id": "10",
        "content": "synthetic updated text",
        "author": {"id":author,"username":"Fixture"},
        "timestamp": "2026-10-17T00:00:00Z",
    });
    value["message_reference"] = json!({"type":0,"message_id":"20","channel_id":"10"});
    value
}

#[tokio::test]
async fn reply_receipt_must_bind_author_to_authenticated_session() {
    for author in ["2", "not-a-snowflake"] {
        let fixture = Fixture::start(message(author)).await;
        assert!(
            matches!(
                fixture
                    .client()
                    .reply_message("10", "20", "synthetic updated text")
                    .await,
                Err(RestError::InvalidResponse)
            ),
            "a 200 receipt from wrong/invalid author ({author}) is not confirmation"
        );
        fixture.sent_once();
    }
    let fixture = Fixture::start(message("1")).await;
    assert_eq!(
        fixture
            .client()
            .reply_message("10", "20", "synthetic updated text")
            .await
            .unwrap()
            .id,
        "21"
    );
    fixture.sent_once();
}
