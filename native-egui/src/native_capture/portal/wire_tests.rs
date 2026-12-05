//! Strict public ScreenCast signatures on a PRIVATE bus. No desktop portal,
//! screen, PipeWire source, account, or user-session bus is contacted.
use super::*;
use std::{
    os::unix::net::UnixStream,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const SESSION: &str = "/org/freedesktop/portal/desktop/session/mock/session";
struct PrivateBus(Child);
impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[derive(Clone)]
struct FakePortal {
    calls: Arc<Mutex<Vec<&'static str>>>,
    start_response: u32,
}
impl FakePortal {
    async fn respond(
        &self,
        connection: &zbus::Connection,
        header: &zbus::message::Header<'_>,
        options: &HashMap<String, OwnedValue>,
        status: u32,
        fields: HashMap<String, OwnedValue>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let sender = header.sender().unwrap();
        let token = <&str>::try_from(options.get("handle_token").unwrap()).unwrap();
        let path = format!(
            "/org/freedesktop/portal/desktop/request/{}/{}",
            sender.as_str().trim_start_matches(':').replace('.', "_"),
            token
        );
        connection
            .emit_signal(
                Some(sender.as_str()),
                path.as_str(),
                REQUEST_IFACE,
                "Response",
                &(status, fields),
            )
            .await
            .map_err(|_| zbus::fdo::Error::Failed("fake signal failed".into()))?;
        Ok(OwnedObjectPath::try_from(path).unwrap())
    }
}
#[zbus::interface(name = "org.freedesktop.portal.ScreenCast")]
impl FakePortal {
    async fn create_session(
        &self,
        options: HashMap<String, OwnedValue>,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        self.calls.lock().unwrap().push("create");
        let mut fields = HashMap::new();
        // The public API explicitly specifies s here, despite its path value.
        fields.insert(
            "session_handle".into(),
            Value::from(SESSION).try_to_owned().unwrap(),
        );
        self.respond(connection, &header, &options, 0, fields).await
    }
    async fn select_sources(
        &self,
        session: OwnedObjectPath,
        options: HashMap<String, OwnedValue>,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        assert_eq!(session.as_str(), SESSION);
        assert_eq!(u32::try_from(options.get("types").unwrap()).unwrap(), 1);
        assert!(!bool::try_from(options.get("multiple").unwrap()).unwrap());
        self.calls.lock().unwrap().push("select");
        self.respond(connection, &header, &options, 0, HashMap::new())
            .await
    }
    async fn start(
        &self,
        session: OwnedObjectPath,
        parent_window: String,
        options: HashMap<String, OwnedValue>,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        assert_eq!(session.as_str(), SESSION);
        assert!(parent_window.is_empty());
        self.calls.lock().unwrap().push("start");
        let mut fields = HashMap::new();
        if self.start_response == 0 {
            let streams = vec![(42u32, HashMap::<String, OwnedValue>::new())];
            fields.insert(
                "streams".into(),
                Value::from(streams).try_to_owned().unwrap(),
            );
        }
        self.respond(connection, &header, &options, self.start_response, fields)
            .await
    }
    async fn open_pipe_wire_remote(
        &self,
        session: OwnedObjectPath,
        _options: HashMap<String, OwnedValue>,
    ) -> zbus::fdo::Result<zbus::zvariant::OwnedFd> {
        assert_eq!(session.as_str(), SESSION);
        self.calls.lock().unwrap().push("remote");
        let (remote, _other) = UnixStream::pair().unwrap();
        Ok(zbus::zvariant::OwnedFd::from(OwnedFd::from(remote)))
    }
}
struct FakeSession(Arc<AtomicBool>);
#[zbus::interface(name = "org.freedesktop.portal.Session")]
impl FakeSession {
    fn close(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn fixture(
    status: u32,
) -> (
    PrivateBus,
    zbus::Connection,
    zbus::Connection,
    Arc<Mutex<Vec<&'static str>>>,
    Arc<AtomicBool>,
) {
    let address = format!(
        "unix:abstract=dn_portal_test_{}_{}",
        std::process::id(),
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
    );
    let bus = PrivateBus(
        Command::new("/usr/bin/dbus-daemon")
            .args([
                "--session",
                "--nofork",
                "--nopidfile",
                "--address",
                address.as_str(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("private dbus-daemon"),
    );
    let calls = Arc::new(Mutex::new(Vec::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let server = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let built = zbus::connection::Builder::address(address.as_str())
                .unwrap()
                .name(DEST)
                .unwrap()
                .serve_at(
                    ROOT_PATH,
                    FakePortal {
                        calls: calls.clone(),
                        start_response: status,
                    },
                )
                .unwrap()
                .serve_at(SESSION, FakeSession(closed.clone()))
                .unwrap()
                .build()
                .await;
            if let Ok(server) = built {
                break server;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("private portal ready");
    let client = zbus::connection::Builder::address(address.as_str())
        .unwrap()
        .build()
        .await
        .unwrap();
    (bus, server, client, calls, closed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_bus_accepts_string_result_then_object_path_arguments_and_fd() {
    let (_bus, _server, client, calls, closed) = fixture(0).await;
    let cancel = CaptureCancel::new();
    let mut granted = tokio::time::timeout(
        Duration::from_secs(5),
        open_on_connection(client, Source::Monitor, Cursor::Embedded, cancel.receiver()),
    )
    .await
    .expect("fake portal response")
    .expect("correct public ScreenCast wire types");
    assert_eq!(granted.node_id(), 42);
    assert!(granted.take_pipewire_fd().is_some());
    assert_eq!(
        *calls.lock().unwrap(),
        vec!["create", "select", "start", "remote"]
    );
    tokio::task::spawn_blocking(move || granted.stop())
        .await
        .unwrap();
    assert!(closed.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_bus_rejects_the_legacy_string_arguments_before_invoking_methods() {
    let (_bus, _server, client, calls, _closed) = fixture(0).await;
    let proxy = zbus::Proxy::new(&client, DEST, ROOT_PATH, SCREENCAST_IFACE)
        .await
        .unwrap();
    let mut options = HashMap::new();
    options.insert(
        "handle_token".to_owned(),
        Value::from("legacy").try_to_owned().unwrap(),
    );
    options.insert(
        "types".to_owned(),
        Value::from(1u32).try_to_owned().unwrap(),
    );
    options.insert(
        "multiple".to_owned(),
        Value::from(false).try_to_owned().unwrap(),
    );
    let select: Result<OwnedObjectPath, _> = tokio::time::timeout(
        Duration::from_secs(2),
        proxy.call("SelectSources", &(SESSION, &options)),
    )
    .await
    .unwrap();
    assert!(
        select.is_err(),
        "legacy s must not be accepted where o is required"
    );
    let start: Result<OwnedObjectPath, _> = tokio::time::timeout(
        Duration::from_secs(2),
        proxy.call("Start", &(SESSION, "", &options)),
    )
    .await
    .unwrap();
    assert!(start.is_err());
    let remote: Result<zbus::zvariant::OwnedFd, _> = tokio::time::timeout(
        Duration::from_secs(2),
        proxy.call(
            "OpenPipeWireRemote",
            &(SESSION, HashMap::<String, OwnedValue>::new()),
        ),
    )
    .await
    .unwrap();
    assert!(remote.is_err());
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_rejection_and_chooser_cancellation_close_session_without_pipewire() {
    for (response, expected) in [(1, PortalError::Cancelled), (2, PortalError::Rejected)] {
        let (_bus, _server, client, calls, closed) = fixture(response).await;
        let cancel = CaptureCancel::new();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            open_on_connection(client, Source::Monitor, Cursor::Embedded, cancel.receiver()),
        )
        .await
        .expect("fake response");
        assert!(matches!(result,Err(error)if error==expected));
        assert_eq!(*calls.lock().unwrap(), vec!["create", "select", "start"]);
        assert!(closed.load(Ordering::SeqCst));
    }
}
