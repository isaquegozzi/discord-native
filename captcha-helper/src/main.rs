//! Independent GTK/WebKit wrapper, invoked only after an explicit manual action.
//! No account keys/tickets/cookies are accepted. Stdout is exclusively one pipe reply.
#[path = "../../native-egui/src/captcha_protocol.rs"]
mod protocol;
use protocol::{AUTH_USER_AGENT, Config, HelperFailure, MAX_CONFIG, MAX_REPLY, Reply};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    io::{IsTerminal, Read, Write},
    ptr,
};
use zeroize::Zeroizing;
type P = *mut c_void;
unsafe extern "C" {
    fn gtk_init_check(argc: *mut i32, argv: *mut *mut *mut c_char) -> i32;
    fn gtk_window_new(kind: i32) -> P;
    fn gtk_window_set_title(window: P, title: *const c_char);
    fn gtk_window_set_default_size(window: P, w: i32, h: i32);
    fn gtk_container_add(container: P, widget: P);
    fn gtk_widget_show_all(widget: P);
    fn gtk_widget_destroy(widget: P);
    fn gtk_main();
    fn gtk_main_quit();
    fn g_signal_connect_data(
        instance: P,
        signal: *const c_char,
        callback: P,
        data: P,
        destroy: P,
        flags: u32,
    ) -> u64;
    fn g_timeout_add_seconds(interval: u32, callback: P, data: P) -> u32;
    fn g_source_remove(id: u32) -> i32;
    fn g_object_unref(object: P);
    fn g_free(memory: P);
    fn webkit_web_context_new_ephemeral() -> P;
    fn webkit_web_context_set_sandbox_enabled(context: P, enabled: i32);
    fn webkit_web_view_new_with_context(context: P) -> P;
    fn webkit_web_view_get_user_content_manager(view: P) -> P;
    fn webkit_web_view_get_settings(view: P) -> P;
    fn webkit_settings_set_enable_developer_extras(settings: P, enabled: i32);
    fn webkit_settings_set_user_agent(settings: P, user_agent: *const c_char);
    fn webkit_settings_get_user_agent(settings: P) -> *const c_char;
    fn webkit_settings_set_hardware_acceleration_policy(settings: P, policy: i32);
    fn webkit_web_view_load_uri(view: P, uri: *const c_char);
    fn webkit_web_view_load_html(view: P, html: *const c_char, base: *const c_char);
    fn webkit_web_view_get_uri(view: P) -> *const c_char;
    fn webkit_web_view_terminate_web_process(view: P);
    fn webkit_user_content_manager_register_script_message_handler(
        manager: P,
        name: *const c_char,
    ) -> i32;
    fn webkit_user_content_manager_add_script(manager: P, script: P);
    fn webkit_user_script_new(
        source: *const c_char,
        frames: i32,
        time: i32,
        allow: *const *const c_char,
        block: *const *const c_char,
    ) -> P;
    fn webkit_user_script_unref(script: P);
    fn webkit_javascript_result_get_js_value(result: P) -> P;
    fn jsc_value_to_string(value: P) -> *mut c_char;
    fn webkit_permission_request_deny(request: P);
    fn webkit_network_error_quark() -> u32;
}
struct State {
    config: Config,
    view: P,
    offline: bool,
    reply: Option<Reply>,
    timer_expired: bool,
}
unsafe extern "C" fn receive(_: P, result: P, data: P) {
    unsafe {
        let state = &mut *(data as *mut State);
        if state.reply.is_some() {
            return;
        }
        let uri = webkit_web_view_get_uri(state.view);
        if uri.is_null() {
            return;
        }
        let uri = CStr::from_ptr(uri).to_string_lossy();
        if !(uri.starts_with("https://discord.com/") || state.offline && uri == "about:blank") {
            return;
        }
        let raw = jsc_value_to_string(webkit_javascript_result_get_js_value(result));
        if raw.is_null() {
            return;
        }
        let bytes = CStr::from_ptr(raw).to_bytes();
        let reply = if bytes.len() <= MAX_REPLY {
            serde_json::from_slice::<Reply>(bytes).ok()
        } else {
            None
        };
        g_free(raw.cast());
        if let Some(reply) = reply {
            if reply.version == 1 && reply.nonce == state.config.nonce {
                if reply.token_valid(&state.config.nonce)
                    || reply
                        .error
                        .as_deref()
                        .is_some_and(|s| s == "cancelled" || HelperFailure::from_code(s).is_some())
                {
                    state.reply = Some(reply);
                    gtk_main_quit();
                }
            }
        }
    }
}
unsafe extern "C" fn close(_: P, _: P, data: P) -> i32 {
    unsafe {
        finish(data, "cancelled");
    }
    1
}
unsafe extern "C" fn expire(data: P) -> i32 {
    unsafe {
        (*(data as *mut State)).timer_expired = true;
        finish(data, "expired");
    }
    0
}
unsafe extern "C" fn web_process_terminated(_: P, reason: i32, data: P) {
    let error = match reason {
        0 => "web_process_crashed",
        1 => "web_process_memory",
        _ => "web_process_terminated",
    };
    unsafe {
        finish(data, error);
    }
}
unsafe extern "C" fn load_failed(_: P, _: i32, _: *const c_char, error: P, data: P) -> i32 {
    // Never serialize GError's message or the failing URI. Cancellation by our
    // widget's window.stop() is WebKit's NETWORK_ERROR_CANCELLED (302).
    #[repr(C)]
    struct GError {
        domain: u32,
        code: i32,
        message: *const c_char,
    }
    unsafe {
        if !error.is_null()
            && (*(error as *const GError)).domain == webkit_network_error_quark()
            && (*(error as *const GError)).code == 302
        {
            return 1;
        }
        finish(data, "page_load");
    }
    1
}
unsafe extern "C" fn deny_permission(_: P, request: P, _: P) -> i32 {
    unsafe {
        webkit_permission_request_deny(request);
    }
    1
}
unsafe extern "C" fn no_window(_: P, _: P, _: P) -> P {
    ptr::null_mut()
}
unsafe fn finish(data: P, error: &str) {
    unsafe {
        let s = &mut *(data as *mut State);
        if s.reply.is_none() {
            s.reply = Some(Reply {
                version: 1,
                nonce: s.config.nonce.clone(),
                token: None,
                error: Some(error.into()),
            });
            gtk_main_quit();
        }
    }
}
fn script(config: &Config, offline: bool) -> String {
    let mut data = serde_json::to_string(config).unwrap();
    data = data
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    if offline {
        return format!(
            "(()=>{{if(window.top!==window)return;const c={data};document.addEventListener('DOMContentLoaded',()=>{{window.webkit.messageHandlers.captcha.postMessage(JSON.stringify({{version:1,nonce:c.nonce,token:'synthetic-offline-proof',error:null}}));}},{{once:true}});}})();"
        );
    }
    include_str!("widget.js").replace("__CONFIG__", &data)
}
fn main() {
    if let Err(code) = run() {
        eprintln!("CAPTCHA_HELPER_{code}");
        std::process::exit(2)
    }
}
fn run() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().collect();
    let offline = args.get(1).is_some_and(|a| a == "--offline-smoke");
    if args.len() != 2
        || (!offline && args[1] != "--manual-captcha")
        || std::io::stdin().is_terminal()
    {
        return Err("INVALID_INVOCATION");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((MAX_CONFIG + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "INPUT")?;
    if bytes.len() > MAX_CONFIG {
        return Err("INPUT");
    }
    let config: Config = serde_json::from_slice(&bytes).map_err(|_| "INPUT")?;
    if !config.valid() {
        return Err("INPUT");
    }
    let reply = match run_window(config, offline) {
        Ok(reply) => reply,
        Err((config, code)) => Reply {
            version: 1,
            nonce: config.nonce.clone(),
            token: None,
            error: Some(code.into()),
        },
    };
    let output = Zeroizing::new(serde_json::to_vec(&reply).map_err(|_| "PROTOCOL")?);
    std::io::stdout().write_all(&output).map_err(|_| "PIPE")?;
    std::io::stdout().write_all(b"\n").map_err(|_| "PIPE")?;
    std::io::stdout().flush().map_err(|_| "PIPE")?;
    if reply.error.is_none() {
        Ok(())
    } else {
        Err("UNSUCCESSFUL")
    }
}
fn run_window(config: Config, offline: bool) -> Result<Reply, (Config, &'static str)> {
    unsafe {
        if gtk_init_check(ptr::null_mut(), ptr::null_mut()) == 0 {
            return Err((config, "display"));
        }
        let context = webkit_web_context_new_ephemeral();
        if context.is_null() {
            return Err((config, "engine"));
        }
        webkit_web_context_set_sandbox_enabled(context, 1);
        let view = webkit_web_view_new_with_context(context);
        if view.is_null() {
            g_object_unref(context);
            return Err((config, "engine"));
        }
        let settings = webkit_web_view_get_settings(view);
        webkit_settings_set_enable_developer_extras(settings, 0);
        let user_agent = CString::new(AUTH_USER_AGENT).expect("static User-Agent");
        webkit_settings_set_user_agent(settings, user_agent.as_ptr());
        let actual = webkit_settings_get_user_agent(settings);
        if actual.is_null() || CStr::from_ptr(actual).to_bytes() != AUTH_USER_AGENT.as_bytes() {
            g_object_unref(context);
            return Err((config, "engine"));
        }
        // WebKitHardwareAccelerationPolicy::NEVER from the installed API (2).
        // This disposable widget uses software compositing on all backends.
        webkit_settings_set_hardware_acceleration_policy(settings, 2);
        let manager = webkit_web_view_get_user_content_manager(view);
        let state = Box::into_raw(Box::new(State {
            config,
            view,
            offline,
            reply: None,
            timer_expired: false,
        }));
        let window = gtk_window_new(0);
        gtk_window_set_title(
            window,
            c"Verificação hCaptcha — cliente nativo independente".as_ptr(),
        );
        gtk_window_set_default_size(window, 580, 640);
        gtk_container_add(window, view);
        g_signal_connect_data(
            manager,
            c"script-message-received::captcha".as_ptr(),
            receive as *const () as P,
            state.cast(),
            ptr::null_mut(),
            0,
        );
        if webkit_user_content_manager_register_script_message_handler(manager, c"captcha".as_ptr())
            == 0
        {
            gtk_widget_destroy(window);
            g_object_unref(context);
            let state = Box::from_raw(state);
            return Ok(Reply {
                version: 1,
                nonce: state.config.nonce.clone(),
                token: None,
                error: Some("engine".into()),
            });
        }
        g_signal_connect_data(
            window,
            c"delete-event".as_ptr(),
            close as *const () as P,
            state.cast(),
            ptr::null_mut(),
            0,
        );
        g_signal_connect_data(
            view,
            c"permission-request".as_ptr(),
            deny_permission as *const () as P,
            state.cast(),
            ptr::null_mut(),
            0,
        );
        g_signal_connect_data(
            view,
            c"create".as_ptr(),
            no_window as *const () as P,
            state.cast(),
            ptr::null_mut(),
            0,
        );
        g_signal_connect_data(
            view,
            c"web-process-terminated".as_ptr(),
            web_process_terminated as *const () as P,
            state.cast(),
            ptr::null_mut(),
            0,
        );
        g_signal_connect_data(
            view,
            c"load-failed".as_ptr(),
            load_failed as *const () as P,
            state.cast(),
            ptr::null_mut(),
            0,
        );
        // serde JSON escapes NUL, so the independently generated script cannot
        // contain a literal NUL even when optional provider data is present.
        let source = CString::new(script(&(*state).config, offline)).expect("JSON escaped script");
        let allowed = if offline {
            c"about:blank"
        } else {
            c"https://discord.com/*"
        };
        let list = [allowed.as_ptr(), ptr::null()];
        // WebKit URL patterns do not match about:blank. Offline mode loads only
        // the literal local fixture; the receive callback still checks its URI.
        let allow = if offline { ptr::null() } else { list.as_ptr() };
        let user_script = webkit_user_script_new(source.as_ptr(), 1, 0, allow, ptr::null());
        webkit_user_content_manager_add_script(manager, user_script);
        webkit_user_script_unref(user_script);
        let timer = g_timeout_add_seconds(
            (*state).config.timeout_seconds as u32,
            expire as *const () as P,
            state.cast(),
        );
        gtk_widget_show_all(window);
        if offline {
            webkit_web_view_load_html(view,c"<!doctype html><title>Offline helper lifecycle test</title><p>Fixture local, sem conta ou CAPTCHA real.</p>".as_ptr(),c"about:blank".as_ptr());
        } else {
            webkit_web_view_load_uri(view, c"https://discord.com/login".as_ptr());
        }
        gtk_main();
        if !(*state).timer_expired {
            g_source_remove(timer);
        }
        webkit_web_view_terminate_web_process(view);
        gtk_widget_destroy(window);
        g_object_unref(context);
        let mut state = Box::from_raw(state);
        Ok(state.reply.take().unwrap_or_else(|| Reply {
            version: 1,
            nonce: state.config.nonce.clone(),
            token: None,
            error: Some("engine".into()),
        }))
    }
}
