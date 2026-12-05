//! Offline/loopback adversarial tests for the REST rate-limit policy.
//!
//! Every test drives the real `RestClient` against a local counting server.
//! Request counts and arrival timestamps at the fixture prove the absence of
//! automatic retries and the absence of traffic during cooldowns. No real
//! account, credential, device or external network is involved.
use discord_native_egui::rest::{AuthSession, RestClient, RestError};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Clone, Debug)]
enum Reply {
    /// Complete HTTP response with explicit headers.
    Status {
        code: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Read the request, then close without responding (lost response).
    CloseAfterRequest,
    /// Write this exact head and close (truncated/oversized/redirect shapes).
    RawHeadThenClose { head: String },
    /// Wait, then answer (slow but complete server).
    SlowStatus {
        delay: Duration,
        code: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Hold the connection open without answering until cancelled.
    Hang,
}

impl Reply {
    fn json(code: u16, headers: &[(&str, &str)], body: &str) -> Self {
        Self::Status {
            code,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn empty(code: u16) -> Self {
        Self::json(code, &[], "")
    }
}

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    body: Vec<u8>,
    at: Instant,
}

struct Fixture {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Recorded>>>,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fixture {
    async fn start(replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
        let task = tokio::spawn({
            let seen = seen.clone();
            async move {
                loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        break;
                    };
                    // One scripted reply per connection; extra connections are
                    // answered with 500 so unexpected traffic is still recorded.
                    let reply = queue
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_else(|| Reply::empty(500));
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        if let Some(recorded) = read_request(&mut socket).await {
                            seen.lock().unwrap().push(recorded);
                        }
                        respond(&mut socket, &reply).await;
                    });
                }
            }
        });
        Self { addr, seen, task }
    }

    fn client_with_token(&self, token: &str) -> RestClient {
        RestClient::new(&format!("http://{}/", self.addr))
            .unwrap()
            .with_session(AuthSession::new(token).unwrap())
    }

    fn client(&self) -> RestClient {
        self.client_with_token("fixture-rate-limit-token")
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn seen(&self) -> Vec<Recorded> {
        self.seen.lock().unwrap().clone()
    }
}

async fn read_request(socket: &mut TcpStream) -> Option<Recorded> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 8192];
    let head_end = loop {
        let read = socket.read(&mut buffer).await.ok()?;
        if read == 0 {
            return None;
        }
        data.extend_from_slice(&buffer[..read]);
        if let Some(position) = find_bytes(&data, b"\r\n\r\n") {
            break position + 4;
        }
        if data.len() > 256 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while data.len() < head_end + content_length {
        let read = socket.read(&mut buffer).await.ok()?;
        if read == 0 {
            break;
        }
        data.extend_from_slice(&buffer[..read]);
    }
    let request_line = head.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    Some(Recorded {
        method,
        path,
        body: data[head_end..].to_vec(),
        at: Instant::now(),
    })
}

async fn respond(socket: &mut TcpStream, reply: &Reply) {
    match reply {
        Reply::Status { code, headers, body } => {
            write_status(socket, *code, headers, body).await;
        }
        Reply::CloseAfterRequest => {}
        Reply::RawHeadThenClose { head } => {
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.flush().await;
        }
        Reply::SlowStatus {
            delay,
            code,
            headers,
            body,
        } => {
            tokio::time::sleep(*delay).await;
            write_status(socket, *code, headers, body).await;
        }
        Reply::Hang => tokio::time::sleep(Duration::from_secs(30)).await,
    }
}

async fn write_status(socket: &mut TcpStream, code: u16, headers: &[(String, String)], body: &[u8]) {
    let mut head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        reason(code),
        body.len()
    );
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let _ = socket.write_all(head.as_bytes()).await;
    let _ = socket.write_all(body).await;
    let _ = socket.flush().await;
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        302 => "Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A bucket 429 delays the next explicit request for the server-provided
/// fraction and produces no early traffic; the request itself is not retried.
#[tokio::test]
async fn bucket_retry_after_delays_the_next_explicit_request_without_early_traffic() {
    let fixture = Fixture::start(vec![
        Reply::json(
            429,
            &[
                ("Retry-After", "0.3"),
                ("X-RateLimit-Bucket", "bkt-a"),
                ("X-RateLimit-Scope", "user"),
            ],
            r#"{"message":"limited","retry_after":0.3,"global":false}"#,
        ),
        Reply::json(200, &[], "[]"),
    ])
    .await;
    let client = fixture.client();
    assert!(matches!(
        client.fetch_messages("100").await,
        Err(RestError::Status(429))
    ));
    assert_eq!(fixture.count(), 1, "a 429 is surfaced, never retried");
    let started = Instant::now();
    assert!(client.fetch_messages("100").await.unwrap().is_empty());
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "the recorded cooldown must be honored before sending"
    );
    assert_eq!(fixture.count(), 2);
    let seen = fixture.seen();
    assert!(
        seen[1].at.duration_since(seen[0].at) >= Duration::from_millis(250),
        "the fixture must observe no traffic during the cooldown"
    );
}

/// A global 429 blocks unrelated routes locally with a typed error and zero
/// network traffic.
#[tokio::test]
async fn global_429_blocks_unrelated_routes_without_network() {
    let fixture = Fixture::start(vec![Reply::json(
        429,
        &[
            ("X-RateLimit-Global", "true"),
            ("X-RateLimit-Scope", "global"),
        ],
        r#"{"message":"limited","retry_after":60,"global":true}"#,
    )])
    .await;
    let client = fixture.client();
    assert!(matches!(
        client.fetch_messages("100").await,
        Err(RestError::Status(429))
    ));
    assert_eq!(fixture.count(), 1);
    let started = Instant::now();
    let error = client.fetch_dm_channels().await.unwrap_err();
    assert!(
        matches!(&error, RestError::RateLimited { retry_after_ms } if (59_000..=60_000).contains(retry_after_ms)),
        "typed cooldown error expected: {error:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(fixture.count(), 1, "no traffic while the global cooldown is active");
}

/// A success that exhausts the bucket (`Remaining: 0`) delays the following
/// request for `Reset-After`; the successful response itself is returned.
#[tokio::test]
async fn exhausted_bucket_on_success_delays_the_following_request() {
    let fixture = Fixture::start(vec![
        Reply::json(
            200,
            &[
                ("X-RateLimit-Remaining", "0"),
                ("X-RateLimit-Reset-After", "0.25"),
                ("X-RateLimit-Bucket", "bkt-b"),
            ],
            "[]",
        ),
        Reply::json(200, &[], "[]"),
    ])
    .await;
    let client = fixture.client();
    assert!(client.fetch_messages("100").await.unwrap().is_empty());
    let started = Instant::now();
    assert!(client.fetch_messages("100").await.unwrap().is_empty());
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "an exhausted bucket must reset before the next request"
    );
    assert_eq!(fixture.count(), 2);
}

/// The same bucket hash with a different top-level resource (channel) is not
/// blocked: Discord scopes limits per major parameter.
#[tokio::test]
async fn same_bucket_with_a_different_major_parameter_is_not_blocked() {
    let fixture = Fixture::start(vec![
        Reply::json(
            429,
            &[("Retry-After", "60"), ("X-RateLimit-Bucket", "bkt-shared")],
            r#"{"retry_after":60}"#,
        ),
        Reply::json(200, &[], "[]"),
    ])
    .await;
    let client = fixture.client();
    assert!(matches!(
        client.fetch_messages("100").await,
        Err(RestError::Status(429))
    ));
    let started = Instant::now();
    assert!(client.fetch_messages("200").await.unwrap().is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a different major parameter must not wait"
    );
    assert_eq!(fixture.count(), 2);
}

/// Clones of one session share the cooldown; a new session/client starts clean.
#[tokio::test]
async fn a_new_session_client_starts_without_the_previous_cooldown_and_clones_share() {
    let fixture = Fixture::start(vec![
        Reply::json(
            429,
            &[("Retry-After", "60"), ("X-RateLimit-Bucket", "bkt-c")],
            r#"{"retry_after":60}"#,
        ),
        Reply::json(200, &[], "[]"),
    ])
    .await;
    let first = fixture.client_with_token("session-one-token");
    assert!(matches!(
        first.fetch_messages("100").await,
        Err(RestError::Status(429))
    ));
    let clone = first.clone();
    assert!(
        matches!(
            clone.fetch_messages("100").await,
            Err(RestError::RateLimited { .. })
        ),
        "clones must share the recorded cooldown"
    );
    assert_eq!(fixture.count(), 1, "the blocked clone must not reach the wire");
    let second = fixture.client_with_token("session-two-token");
    assert!(
        second.fetch_messages("100").await.unwrap().is_empty(),
        "a fresh session must not inherit the cooldown"
    );
    assert_eq!(fixture.count(), 2);
}

/// Hostile, absent and non-numeric retry information falls back to a
/// conservative wait instead of retrying early; still no retry of the 429.
#[tokio::test]
async fn hostile_or_missing_headers_fall_back_conservatively_without_retry() {
    for reply in [
        Reply::json(429, &[("Retry-After", "NaN")], r#"{"retry_after":"infinity"}"#),
        Reply::empty(429),
    ] {
        let fixture = Fixture::start(vec![reply, Reply::json(200, &[], "[]")]).await;
        let client = fixture.client();
        assert!(matches!(
            client.fetch_messages("100").await,
            Err(RestError::Status(429))
        ));
        assert_eq!(fixture.count(), 1);
        let started = Instant::now();
        assert!(client.fetch_messages("100").await.unwrap().is_empty());
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "the conservative fallback must delay the next request"
        );
        assert_eq!(fixture.count(), 2);
    }
}

/// A cooldown beyond the 10 s operation deadline fails locally with the
/// remaining wait and touches no network, on this and later attempts.
#[tokio::test]
async fn cooldown_beyond_the_operation_deadline_returns_typed_error_without_traffic() {
    let fixture = Fixture::start(vec![Reply::json(
        429,
        &[("Retry-After", "60")],
        r#"{"retry_after":60}"#,
    )])
    .await;
    let client = fixture.client();
    assert!(matches!(
        client.fetch_messages("100").await,
        Err(RestError::Status(429))
    ));
    let started = Instant::now();
    let error = client.fetch_messages("100").await.unwrap_err();
    assert!(
        matches!(&error, RestError::RateLimited { retry_after_ms } if (59_000..=60_000).contains(retry_after_ms)),
        "typed cooldown error expected: {error:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(matches!(
        client.fetch_messages("100").await,
        Err(RestError::RateLimited { .. })
    ));
    assert_eq!(fixture.count(), 1, "no request during the cooldown");
}

/// A 429 on a non-idempotent POST records the cooldown: the mutation is
/// surfaced as an error and the next explicit attempt is blocked locally with
/// zero traffic, never replayed automatically.
#[tokio::test]
async fn a_post_429_records_the_cooldown_and_the_mutation_is_never_resent() {
    let fixture = Fixture::start(vec![Reply::json(
        429,
        &[("Retry-After", "60"), ("X-RateLimit-Bucket", "bkt-post")],
        r#"{"message":"limited","retry_after":60,"global":false}"#,
    )])
    .await;
    let client = fixture.client();
    let sent = client.send_message("100", "synthetic message").await;
    assert!(matches!(sent, Err(RestError::Status(429))), "{sent:?}");
    assert_eq!(fixture.count(), 1, "a 429 on a POST is surfaced, never retried");
    let started = Instant::now();
    let blocked = client.send_message("100", "synthetic message").await;
    assert!(
        matches!(&blocked, Err(RestError::RateLimited { retry_after_ms }) if (59_000..=60_000).contains(retry_after_ms)),
        "typed cooldown error expected: {blocked:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(fixture.count(), 1, "the blocked POST must not reach the wire");
    assert_eq!(fixture.seen()[0].method, "POST");
}

/// A 429 on a multipart upload records the cooldown as well: the multipart
/// mutation is never automatically resent and the next attempt is blocked
/// locally with zero traffic.
#[tokio::test]
async fn a_multipart_429_records_the_cooldown_and_the_upload_is_never_resent() {
    let fixture = Fixture::start(vec![Reply::json(
        429,
        &[("Retry-After", "60"), ("X-RateLimit-Bucket", "bkt-upload")],
        r#"{"retry_after":60}"#,
    )])
    .await;
    let client = fixture.client();
    let uploaded = client
        .upload("100", "fixture.bin", b"synthetic upload".to_vec())
        .await;
    assert!(matches!(uploaded, Err(RestError::Status(429))), "{uploaded:?}");
    assert_eq!(fixture.count(), 1, "a 429 on an upload is surfaced, never retried");
    let started = Instant::now();
    let blocked = client
        .upload("100", "fixture.bin", b"synthetic upload".to_vec())
        .await;
    assert!(
        matches!(&blocked, Err(RestError::RateLimited { retry_after_ms }) if (59_000..=60_000).contains(retry_after_ms)),
        "typed cooldown error expected: {blocked:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(fixture.count(), 1, "the blocked upload must not reach the wire");
    assert_eq!(fixture.seen()[0].method, "POST");
}

/// A POST whose body reached the server but whose response was lost remains an
/// uncertain failure: exactly one request, no fabricated success, no replay.
#[tokio::test]
async fn a_lost_post_response_is_never_replayed_and_never_fabricates_success() {
    let fixture = Fixture::start(vec![Reply::CloseAfterRequest]).await;
    let client = fixture.client();
    let result = client.send_message("100", "synthetic lost response").await;
    assert!(
        matches!(&result, Err(RestError::Transport) | Err(RestError::Timeout)),
        "an uncertain mutation must fail closed: {result:?}"
    );
    assert_eq!(fixture.count(), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fixture.count(), 1, "an uncertain POST must not be retried");
    let seen = fixture.seen();
    assert_eq!(seen[0].method, "POST");
    assert!(
        String::from_utf8_lossy(&seen[0].body).contains("synthetic lost response"),
        "the fixture must have received the body"
    );
}

/// Slow-but-complete and truncated responses behave as a single request each:
/// no retry, no fabricated body.
#[tokio::test]
async fn slow_and_truncated_responses_are_single_requests_without_retry() {
    let slow = Fixture::start(vec![Reply::SlowStatus {
        delay: Duration::from_millis(300),
        code: 200,
        headers: Vec::new(),
        body: b"[]".to_vec(),
    }])
    .await;
    let slow_client = slow.client();
    let started = Instant::now();
    assert!(slow_client.fetch_messages("100").await.unwrap().is_empty());
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert_eq!(slow.count(), 1);

    let truncated = Fixture::start(vec![Reply::RawHeadThenClose {
        head: "HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n[".into(),
    }])
    .await;
    let truncated_client = truncated.client();
    assert!(matches!(
        truncated_client.fetch_messages("100").await,
        Err(RestError::Transport)
    ));
    assert_eq!(truncated.count(), 1, "a truncated body is not retried");
}

/// A response that merely declares an oversized body is rejected without
/// reading it and without any further request.
#[tokio::test]
async fn oversized_declared_body_is_rejected_without_retry() {
    let fixture = Fixture::start(vec![Reply::RawHeadThenClose {
        head: format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            discord_native_egui::protocol::MAX_BODY_BYTES + 1
        ),
    }])
    .await;
    let client = fixture.client();
    assert!(matches!(
        client.fetch_messages("100").await,
        Err(RestError::BodyTooLarge)
    ));
    assert_eq!(fixture.count(), 1);
}

/// Redirects are not followed; the target sees no traffic at all.
#[tokio::test]
async fn redirects_are_not_followed_and_the_target_sees_nothing() {
    let target = Fixture::start(Vec::new()).await;
    let location = format!("http://{}/channels/100/messages", target.addr);
    let source = Fixture::start(vec![Reply::json(302, &[("Location", &location)], "")]).await;
    let client = source.client();
    let error = client.fetch_messages("100").await.unwrap_err();
    assert!(matches!(&error, RestError::Status(302)), "{error:?}");
    assert_eq!(source.count(), 1);
    assert_eq!(target.count(), 0, "redirect target must never be contacted");
}

/// Cancelling a request during its cooldown wait or during the network wait
/// leaves no extra traffic behind and does not duplicate the operation.
#[tokio::test]
async fn cancellation_during_cooldown_and_during_network_leaves_no_extra_traffic() {
    // (a) cancelled while honoring a cooldown: nothing is sent.
    let fixture = Fixture::start(vec![
        Reply::json(429, &[("Retry-After", "2")], r#"{"retry_after":2}"#),
        Reply::json(200, &[], "[]"),
    ])
    .await;
    let client = fixture.client();
    assert!(matches!(
        client.fetch_messages("100").await,
        Err(RestError::Status(429))
    ));
    let waiting = {
        let client = client.clone();
        tokio::spawn(async move { client.fetch_messages("100").await })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    waiting.abort();
    let _ = waiting.await;
    assert_eq!(fixture.count(), 1, "a cancelled cooldown wait must not send");
    // The cooldown still applies to the next explicit request.
    assert!(client.fetch_messages("100").await.unwrap().is_empty());
    assert_eq!(fixture.count(), 2);

    // (b) cancelled while the server holds the connection open.
    let fixture2 = Fixture::start(vec![Reply::Hang, Reply::json(200, &[], "[]")]).await;
    let client2 = fixture2.client();
    let inflight = {
        let client = client2.clone();
        tokio::spawn(async move { client.fetch_messages("100").await })
    };
    for _ in 0..50 {
        if fixture2.count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(fixture2.count(), 1);
    inflight.abort();
    let _ = inflight.await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fixture2.count(), 1, "a cancelled network request must not be replayed");
    assert!(client2.fetch_messages("100").await.unwrap().is_empty());
    assert_eq!(fixture2.count(), 2);
}

/// Locally blocked requests never carry private data outward.
#[tokio::test]
async fn typed_cooldown_errors_do_not_disclose_secrets_or_bodies() {
    let fixture = Fixture::start(vec![Reply::json(
        429,
        &[("Retry-After", "45"), ("X-RateLimit-Bucket", "bkt-secret")],
        r#"{"message":"provider text","retry_after":45,"global":false}"#,
    )])
    .await;
    let client = fixture.client_with_token("super-secret-session-token");
    assert!(matches!(
        client.fetch_messages("100").await,
        Err(RestError::Status(429))
    ));
    let error = client.fetch_messages("100").await.unwrap_err();
    let rendered = format!("{error:?} {error}");
    assert!(matches!(error, RestError::RateLimited { .. }));
    for secret in ["super-secret-session-token", "provider text", "bkt-secret"] {
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
    }
}
