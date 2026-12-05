//! Linux xdg-desktop-portal ScreenCast request protocol.
//!
//! IMPORTANT: open_cancelable() is a HUMAN-TRIGGERED operation: call only from
//! a dedicated capture worker AFTER the user clicked "Compartilhar tela".
//! Automated tests must never grant or open a real desktop source.
//! Video bytes are supplied by the PipeWire node; this file does not record,
//! copy or upload screen data.

use std::{
    collections::HashMap,
    os::fd::OwnedFd,
    sync::atomic::{AtomicU64, Ordering},
};

use zbus::{
    blocking::Connection,
    zvariant::{Array, OwnedObjectPath, OwnedValue, Value},
};
use futures_util::StreamExt;
use tokio::sync::watch;

static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);
const DEST: &str = "org.freedesktop.portal.Desktop";
const ROOT_PATH: &str = "/org/freedesktop/portal/desktop";
const REQUEST_IFACE: &str = "org.freedesktop.portal.Request";
const SCREENCAST_IFACE: &str = "org.freedesktop.portal.ScreenCast";
const SESSION_IFACE: &str = "org.freedesktop.portal.Session";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Monitor,
    Window,
}

impl Source {
    const fn flags(self) -> u32 {
        match self {
            Self::Monitor => 1,
            Self::Window => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cursor {
    Hidden,
    Embedded,
}

impl Cursor {
    const fn code(self) -> u32 {
        match self {
            Self::Hidden => 1,
            Self::Embedded => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortalError {
    Unavailable,
    Cancelled,
    Rejected,
    Protocol,
}

pub struct PortalStream {
    connection: Connection,
    session_handle: OwnedObjectPath,
    node: u32,
    remote: Option<OwnedFd>,
    closed: bool,
}

impl PortalStream {
    /// PipeWire node explicitly selected by the operating system's chooser.
    pub fn node_id(&self) -> u32 { self.node }

    /// Moves the authorised PipeWire socket to the video backend. A moved FD
    /// is no longer available to this session object; closing the portal
    /// session still revokes its capture capability.
    pub fn take_pipewire_fd(&mut self) -> Option<OwnedFd> { self.remote.take() }

    pub fn stop(&mut self) {
        // Idempotent even if the portal already revoked or closed the session.
        // Restrict the Session.Close wait to 1 second; closing a UI window
        // must never hang for the default D-Bus method timeout.
        if self.closed { return; }
        self.closed = true;
        self.remote.take();
        let conn = self.connection.inner().clone();
        let session = self.session_handle.clone();
        if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all().build()
        {
            runtime.block_on(async {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    async {
                        let proxy = zbus::Proxy::new(
                            &conn, DEST, session.as_str(), SESSION_IFACE,
                        ).await?;
                        let _: () = proxy.call("Close", &()).await?;
                        Ok::<_, zbus::Error>(())
                    },
                ).await;
            });
        }
    }
}

impl Drop for PortalStream {
    fn drop(&mut self) { self.stop(); }
}

fn request_token(name: &str) -> String {
    format!(
        "native_media_{name}_{}_{}",
        std::process::id(),
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed),
    )
}

fn parse_single_node(mut fields: HashMap<String, OwnedValue>) -> Result<u32, PortalError> {
    let streams: Array<'static> = fields.remove("streams")
        .ok_or(PortalError::Protocol)?
        .try_into().map_err(|_| PortalError::Protocol)?;
    let [Value::Structure(entry)] = streams.inner() else {
        return Err(PortalError::Protocol);
    };
    let Some(Value::U32(node)) = entry.fields().first() else {
        return Err(PortalError::Protocol);
    };
    if *node == 0 { return Err(PortalError::Protocol); }
    Ok(*node)
}

fn parse_session_handle(fields: &HashMap<String, OwnedValue>) -> Result<OwnedObjectPath, PortalError> {
    let value=fields.get("session_handle").ok_or(PortalError::Protocol)?;
    // ScreenCast.CreateSession historically returns this object path as a
    // string variant (s), deliberately preserved by the portal specification.
    // Subsequent methods require an actual object-path argument (o).
    match &**value {
        Value::Str(path)=>OwnedObjectPath::try_from(path.as_str()).map_err(|_|PortalError::Protocol),
        Value::ObjectPath(path)=>OwnedObjectPath::try_from(path.as_str()).map_err(|_|PortalError::Protocol),
        _=>Err(PortalError::Protocol),
    }
}

/// Cancellation token for the desktop source-picker operation. It may be
/// triggered from egui without blocking on a D-Bus method or waiting for
/// the user to interact with the chooser.
#[derive(Clone)]
pub struct CaptureCancel(watch::Sender<bool>);

impl CaptureCancel {
    pub fn new() -> Self {
        let (sender, _) = watch::channel(false);
        Self(sender)
    }

    pub fn stop(&self) { self.0.send_replace(true); }

    pub fn cancelled(&self) -> bool { *self.0.borrow() }

    pub fn receiver(&self) -> watch::Receiver<bool> { self.0.subscribe() }
}

impl Default for CaptureCancel {
    fn default() -> Self { Self::new() }
}

async fn await_cancel(cancel: &mut watch::Receiver<bool>) {
    while !*cancel.borrow() {
        if cancel.changed().await.is_err() { break; }
    }
}

/// Async, cancellable variant used by the UI media worker. On Cancel/Stop,
/// pending D-Bus requests are closed even if the chooser does not emit a
/// response. The newly created ScreenCast session is explicitly closed on
/// subsequent cancellation or errors.
pub async fn open_cancelable(
    source: Source,
    cursor: Cursor,
    mut cancel: watch::Receiver<bool>,
) -> Result<PortalStream, PortalError> {
    if *cancel.borrow() { return Err(PortalError::Cancelled); }
    let connection = tokio::select! {
        _ = await_cancel(&mut cancel) => return Err(PortalError::Cancelled),
        result = zbus::Connection::session() => result.map_err(|_| PortalError::Unavailable)?,
    };
    open_on_connection(connection, source, cursor, cancel).await
}

// Private seam for a strict mock portal on an isolated D-Bus. Production
// reaches this only through open_cancelable after the explicit Share intent.
async fn open_on_connection(
    connection:zbus::Connection, source:Source, cursor:Cursor,
    mut cancel:watch::Receiver<bool>,
)->Result<PortalStream,PortalError>{
    if *cancel.borrow(){return Err(PortalError::Cancelled);}
    let sender = connection.unique_name()
        .ok_or(PortalError::Unavailable)?.as_str()
        .trim_start_matches(':').replace('.', "_");
    let portal = zbus::Proxy::new(&connection, DEST, ROOT_PATH, SCREENCAST_IFACE)
        .await.map_err(|_| PortalError::Unavailable)?;
    let create_token = request_token("create");
    let session_token = request_token("session");
    let mut create_opts = HashMap::new();
    create_opts.insert("handle_token", Value::from(create_token.as_str()));
    create_opts.insert("session_handle_token", Value::from(session_token.as_str()));
    let created = async_request(
        &connection, &portal, &sender, &create_token,
        "CreateSession", &(create_opts,), &mut cancel,
    ).await?;
    let session_handle=parse_session_handle(&created)?;

    // This scope always closes the session on error; it is transferred to the
    // returned PortalStream only after all consented setup is successful.
    let result = async {
        let select_token = request_token("select");
        let mut select_opts = HashMap::new();
        select_opts.insert("handle_token", Value::from(select_token.as_str()));
        select_opts.insert("types", Value::from(source.flags()));
        select_opts.insert("multiple", Value::from(false));
        select_opts.insert("cursor_mode", Value::from(cursor.code()));
        async_request(
            &connection, &portal, &sender, &select_token, "SelectSources",
            &(&session_handle, select_opts), &mut cancel,
        ).await?;
        let start_token = request_token("start");
        let mut start_opts = HashMap::new();
        start_opts.insert("handle_token", Value::from(start_token.as_str()));
        let started = async_request(
            &connection, &portal, &sender, &start_token, "Start",
            &(&session_handle, "", start_opts), &mut cancel,
        ).await?;
        let node = parse_single_node(started)?;
        let empty: HashMap<&str, Value<'_>> = HashMap::new();
        let remote_args = (&session_handle, empty);
        let fd: zbus::zvariant::OwnedFd = tokio::select! {
            _ = await_cancel(&mut cancel) => return Err(PortalError::Cancelled),
            result = portal.call("OpenPipeWireRemote", &remote_args) =>
                result.map_err(|_| PortalError::Unavailable)?,
        };
        if *cancel.borrow() { return Err(PortalError::Cancelled); }
        Ok::<_, PortalError>((node, fd))
    }.await;
    match result {
        Ok((node, fd)) => Ok(PortalStream {
            connection: Connection::from(connection),
            session_handle,
            node,
            remote: Some(fd.into()),
            closed: false,
        }),
        Err(error) => {
            if let Ok(session) = zbus::Proxy::new(
                &connection, DEST, session_handle.as_str(), SESSION_IFACE,
            ).await {
                // Closing is best effort. The connection also goes out of
                // scope, releasing the portal's sender-owned session.
                let _: Result<(), _> = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    session.call("Close", &()),
                ).await.unwrap_or(Err(zbus::Error::Failure("cancelled".into())));
            }
            Err(error)
        }
    }
}

async fn async_request<B>(
    connection: &zbus::Connection,
    portal: &zbus::Proxy<'_>,
    sender: &str,
    token: &str,
    method: &str,
    body: &B,
    cancel: &mut watch::Receiver<bool>,
) -> Result<HashMap<String, OwnedValue>, PortalError>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let expected = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
    let request = zbus::Proxy::new(connection, DEST, expected.as_str(), REQUEST_IFACE)
        .await.map_err(|_| PortalError::Unavailable)?;
    let mut responses = request.receive_signal("Response")
        .await.map_err(|_| PortalError::Unavailable)?;
    let handle: OwnedObjectPath = tokio::select! {
        _ = await_cancel(cancel) => {
            // The method may already have reached the portal, even when the
            // caller stops waiting for its D-Bus reply. Close the request by
            // its predictable, token-scoped path so the chooser does not live
            // past Cancel. This is best effort and bounded to one second.
            close_request_quick(&request).await;
            return Err(PortalError::Cancelled);
        },
        result = portal.call(method, body) => result.map_err(|_| PortalError::Unavailable)?,
    };
    if handle.as_str() != expected {
        close_request_quick(&request).await;
        return Err(PortalError::Protocol);
    }
    let reply = tokio::select! {
        _ = await_cancel(cancel) => {
            // Never wait for Request.Close on the GUI thread.
            close_request_quick(&request).await;
            return Err(PortalError::Cancelled);
        },
        reply = responses.next() => reply.ok_or(PortalError::Unavailable)?,
    };
    let (status, fields): (u32, HashMap<String, OwnedValue>) = reply
        .body().deserialize().map_err(|_| PortalError::Protocol)?;
    match status {
        0 => Ok(fields),
        1 => Err(PortalError::Cancelled),
        2 => Err(PortalError::Rejected),
        _ => Err(PortalError::Protocol),
    }
}

async fn close_request_quick(request: &zbus::Proxy<'_>) {
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        async { let _: Result<(), _> = request.call("Close", &()).await; },
    ).await;
}

#[cfg(test)]
mod wire_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_string_session_handle_is_validated_and_converted_to_an_object_path(){
        let path="/org/freedesktop/portal/desktop/session/mock/session";
        let mut fields=HashMap::new();
        fields.insert("session_handle".to_owned(),Value::from(path).try_to_owned().unwrap());
        assert_eq!(parse_session_handle(&fields).unwrap().as_str(),path);
        fields.insert("session_handle".to_owned(),Value::from("not/an/object/path").try_to_owned().unwrap());
        assert_eq!(parse_session_handle(&fields),Err(PortalError::Protocol));
        fields.insert("session_handle".to_owned(),Value::from(42u32).try_to_owned().unwrap());
        assert_eq!(parse_session_handle(&fields),Err(PortalError::Protocol));
    }

    #[test]
    fn capture_sources_are_consent_scoped_and_never_all_desktop_types_by_default() {
        assert_eq!(Source::Monitor.flags(), 1);
        assert_eq!(Source::Window.flags(), 2);
        assert_eq!(Cursor::Embedded.code(), 2);
        assert_eq!(Cursor::Hidden.code(), 1);
        let a = request_token("select");
        let b = request_token("select");
        assert_ne!(a, b);
        assert!(a.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'));
    }

    #[test]
    fn missing_selected_pipewire_stream_must_not_return_fake_media() {
        assert_eq!(parse_single_node(HashMap::new()), Err(PortalError::Protocol));
    }

    #[test]
    fn cancel_before_open_never_contacts_desktop_bus_or_prompts() {
        let cancel = CaptureCancel::new();
        cancel.stop();
        assert!(cancel.cancelled());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all().build().unwrap();
        let result = runtime.block_on(open_cancelable(
            Source::Monitor, Cursor::Embedded, cancel.receiver(),
        ));
        assert!(matches!(result, Err(PortalError::Cancelled)));
    }
}
