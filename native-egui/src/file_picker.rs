//! File selection through the desktop's XDG FileChooser portal on Unix.
//! Other targets report unavailability until a native chooser is implemented.
//! Never reads an arbitrary path: only one URI chosen in the system dialog
//! is handed to the existing bounded upload worker.
use std::path::PathBuf;
#[cfg(unix)]
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
};
#[cfg(unix)]
use zbus::{
    blocking::{Connection, Proxy},
    zvariant::{OwnedObjectPath, OwnedValue, Value},
};

#[cfg(unix)]
const UNAVAILABLE: &str = "Não foi possível abrir o seletor de arquivos do sistema.";
#[cfg(unix)]
const INVALID_SELECTION: &str = "O seletor não retornou um arquivo local válido.";
#[cfg(unix)]
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);

pub fn can_upload_selection(
    requested_channel: &str,
    current_channel: &str,
    authenticated: bool,
    demo: bool,
    busy: bool,
    conversation_visible: bool,
) -> bool {
    !demo && authenticated && !busy && conversation_visible && !requested_channel.is_empty() && requested_channel == current_channel
}

#[cfg(unix)]
fn chosen_files(code: u32, uris: Vec<String>) -> Result<Option<Vec<PathBuf>>, &'static str> {
    if code==1{return Ok(None);}
    if code!=0||uris.is_empty()||uris.len()>discord_native_egui::rest::MAX_UPLOAD_FILES {return Err(INVALID_SELECTION);}
    let mut selected=Vec::with_capacity(uris.len());
    for uri in uris {
        let uri=url::Url::parse(&uri).map_err(|_|INVALID_SELECTION)?;
        if uri.scheme()!="file"||uri.path().ends_with('/') {return Err(INVALID_SELECTION);}
        let path=uri.to_file_path().map_err(|_|INVALID_SELECTION)?;
        if !path.is_absolute()||path.as_os_str().len()>4096||path.file_name().is_none()
            ||selected.contains(&path){return Err(INVALID_SELECTION);}
        selected.push(path);
    }
    Ok(Some(selected))
}
#[cfg(unix)]
fn chosen_file(code: u32, uris: Vec<String>) -> Result<Option<PathBuf>, &'static str> {
    let files=chosen_files(code,uris)?;
    match files {
        Some(mut files) if files.len()==1=>Ok(files.pop()),
        None=>Ok(None),
        _=>Err(INVALID_SELECTION),
    }
}

/// Blocking call: ALWAYS invoke from an explicitly user-triggered background
/// thread, never on egui's frame thread. An absent portal fails visibly.
#[cfg(unix)]
pub fn choose_files() -> Result<Option<Vec<PathBuf>>, &'static str> {
    let connection = Connection::session().map_err(|_| UNAVAILABLE)?;
    let sender = connection
        .unique_name()
        .ok_or(UNAVAILABLE)?
        .as_str()
        .trim_start_matches(':')
        .replace('.', "_");
    let token = format!("file_{}_{}", std::process::id(), NEXT_REQUEST.fetch_add(1, Ordering::Relaxed));
    let request_path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");

    // Subscribe before opening: a very fast user response must not be lost.
    let request = Proxy::new(
        &connection,
        "org.freedesktop.portal.Desktop",
        request_path.as_str(),
        "org.freedesktop.portal.Request",
    ).map_err(|_| UNAVAILABLE)?;
    let mut replies = request.receive_signal("Response").map_err(|_| UNAVAILABLE)?;
    let chooser = Proxy::new(
        &connection,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.FileChooser",
    ).map_err(|_| UNAVAILABLE)?;
    let mut options = HashMap::new();
    options.insert("handle_token", Value::from(token.as_str()));
    options.insert("multiple", Value::from(true));
    let handle: OwnedObjectPath = chooser
        .call("OpenFile", &( "", "Selecionar arquivo para enviar", options))
        .map_err(|_| UNAVAILABLE)?;
    if handle.as_str() != request_path {
        return Err(UNAVAILABLE);
    }

    let reply = replies.next().ok_or(UNAVAILABLE)?;
    let (code, mut fields): (u32, HashMap<String, OwnedValue>) =
        reply.body().deserialize().map_err(|_| INVALID_SELECTION)?;
    if code == 1 {
        return Ok(None);
    }
    if code != 0 {
        return Err(UNAVAILABLE);
    }
    let uris = fields.remove("uris").ok_or(INVALID_SELECTION)?;
    let uris: Vec<String> = uris.try_into().map_err(|_| INVALID_SELECTION)?;
    chosen_files(code, uris)
}

/// No native chooser is implemented on this target; never fabricate a selection
/// or report this failure as a user's cancellation.
#[cfg(not(unix))]
pub fn choose_files() -> Result<Option<Vec<PathBuf>>, &'static str> {
    Err("O seletor de arquivos ainda não está disponível nesta plataforma.")
}

/// Compatibility for callers that explicitly need a single file.
pub fn choose_file() -> Result<Option<PathBuf>, &'static str> {
    match choose_files()? {
        Some(mut files) if files.len()==1=>Ok(files.pop()),
        None=>Ok(None),
        _=>Err("Selecione apenas um arquivo para esta operação."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn cancelled_picker_never_selects_anything() {
        assert_eq!(chosen_file(1, vec!["file:///tmp/ignored.txt".into()]).unwrap(), None);
    }

    #[test]
    #[cfg(unix)]
    fn multi_chooser_accepts_only_unique_local_files_with_limit() {
        let files=chosen_files(0,vec!["file:///tmp/áudio.wav".into(),"file:///tmp/foto.png".into()]).unwrap().unwrap();
        assert_eq!(files.len(),2);
        assert_eq!(files[1],PathBuf::from("/tmp/foto.png"));
        assert!(chosen_files(0,vec!["file:///tmp/x".into();discord_native_egui::rest::MAX_UPLOAD_FILES+1]).is_err());
        assert!(chosen_files(0,vec!["file:///tmp/x".into(),"file:///tmp/x".into()]).is_err());
        assert!(chosen_files(0,vec![]).is_err());
    }
    #[test]
    #[cfg(unix)]
    fn selected_file_uri_decodes_unicode_spaces_and_keeps_one_local_path() {
        let selected = chosen_file(0, vec!["file:///tmp/relat%C3%B3rio%20final.pdf".into()]).unwrap();
        assert_eq!(selected, Some(PathBuf::from("/tmp/relatório final.pdf")));
    }

    #[test]
    #[cfg(unix)]
    fn unsupported_or_ambiguous_selection_fails_closed() {
        for uris in [
            vec![],
            vec!["https://example.invalid/document.pdf".into()],
            vec!["file://another-host/home/demo".into()],
            vec!["file:///tmp/one".into(), "file:///tmp/two".into()],
            vec!["file:///tmp/".into()],
        ] {
            assert!(chosen_file(0, uris).is_err());
        }
        assert!(chosen_file(2, vec![]).is_err());
    }

    #[test]
    fn result_must_belong_to_the_still_authenticated_and_idle_conversation() {
        assert!(can_upload_selection("400", "400", true, false, false,true));
        assert!(!can_upload_selection("400", "400", true, false, false,false),"Home must invalidate a portal result even if the selected channel ID is unchanged");
        for (channel, active, authenticated, demo, busy) in [
            ("400", "401", true, false, false),
            ("400", "400", false, false, false),
            ("400", "400", true, true, false),
            ("400", "400", true, false, true),
            ("", "", true, false, false),
        ] {
            assert!(!can_upload_selection(channel, active, authenticated, demo, busy,true));
        }
    }
}
