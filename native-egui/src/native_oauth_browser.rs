//! Explicit browser handoff for real Discord OAuth. No browser opens from a
//! background event: only the human's click calls `open`. Never log the URL,
//! as the short-lived OAuth `state` must stay in the browser/user session.
use url::Url;

/// Do not hand a URL from a signalling service to the shell or clipboard
/// without validating the *exact* Discord authorization origin and the
/// expected OAuth code-flow structure. The client already checks the origin;
/// this is a second guard at the GUI/OS trust boundary.
pub(crate) fn trusted_discord_oauth_url(value: &str) -> bool {
    let Ok(issuer_base) = std::env::var("DISCORD_NATIVE_SIGNALLING_URL") else { return false };
    trusted_discord_oauth_url_for_issuer(value, &issuer_base)
}

fn trusted_discord_oauth_url_for_issuer(value: &str, issuer_base: &str) -> bool {
    if value.len() > 4096 || value.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let Ok(url) = Url::parse(value) else { return false };
    if url.scheme() != "https" || url.host_str() != Some("discord.com")
        || url.path() != "/oauth2/authorize" || !url.username().is_empty()
        || url.password().is_some() || url.port().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    let mut response_type = None;
    let mut client_id = None;
    let mut scope = None;
    let mut redirect_uri = None;
    let mut state = None;
    let mut prompt = None;
    for (key, value) in url.query_pairs() {
        let target = match key.as_ref() {
            "response_type" => &mut response_type,
            "client_id" => &mut client_id,
            "scope" => &mut scope,
            "redirect_uri" => &mut redirect_uri,
            "state" => &mut state,
            "prompt" => &mut prompt,
            _ => return false,
        };
        if target.replace(value.into_owned()).is_some() {
            return false;
        }
    }
    if response_type.as_deref() != Some("code")
        || scope.as_deref() != Some("identify")
        || prompt.as_deref() != Some("consent")
        || !client_id.as_deref().is_some_and(|s: &str|
            (1..=24).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && s != "0")
        || !state.as_deref().is_some_and(|s: &str|
            (16..=128).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    {
        return false;
    }
    let Some(callback) = redirect_uri.as_deref().and_then(|v| Url::parse(v).ok()) else {
        return false;
    };
    let Ok(issuer) = Url::parse(issuer_base) else { return false };
    let local = callback.scheme() == "http"
        && matches!(callback.host_str(), Some("127.0.0.1" | "localhost" | "[::1]" | "::1"));
    (local || callback.scheme() == "https")
        && callback.origin() == issuer.origin()
        && issuer.path() == "/"
        && callback.path() == "/v1/identity/callback"
        && callback.query().is_none() && callback.fragment().is_none()
        && callback.username().is_empty() && callback.password().is_none()
}

pub(crate) fn open(value: &str) -> Result<(), ()> {
    if !trusted_discord_oauth_url(value) { return Err(()); }
    #[cfg(target_os = "linux")]
    {
        use std::process::{Command, Stdio};
        // The process receives the URL as one literal argument, never via
        // shell interpretation. Do not print command arguments or stderr.
        let mut process = Command::new("xdg-open")
            .arg(value)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|_| ())?;
        // Reap the launcher without blocking the GUI or retaining OAuth URLs.
        std::thread::Builder::new().name("native-oauth-opener".into())
            .spawn(move || { let _ = process.wait(); }).map_err(|_| ())?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Other desktops can still copy/paste the vetted link. Do not claim
        // that an OS launcher was started on an unsupported platform.
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_url() -> String {
        let mut url = Url::parse("https://discord.com/oauth2/authorize").unwrap();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", "1561892151531405412")
            .append_pair("scope", "identify")
            .append_pair("redirect_uri", "http://127.0.0.1:39675/v1/identity/callback")
            .append_pair("state", "abcdefghijklmnopQRSTUV")
            .append_pair("prompt", "consent");
        url.to_string()
    }

    #[test]
    fn only_official_discord_oauth_code_flow_can_reach_native_opener() {
        let good = valid_url();
        let service="http://127.0.0.1:39675/";
        let valid=|value: &str| trusted_discord_oauth_url_for_issuer(value,service);
        assert!(valid(&good));
        assert!(!valid(&good.replace("discord.com", "discord.com.attacker.test")));
        assert!(!valid(&good.replace("https://discord.com", "http://discord.com")));
        assert!(!valid(&good.replace("https://discord.com", "https://discord.com:8443")));
        assert!(!valid(&good.replace("scope=identify", "scope=bot")));
        assert!(!valid(&good.replace("response_type=code", "response_type=token")));
        assert!(!valid(&format!("{good}&state=duplicate")));
        assert!(!valid(&format!("{good}#fragment")));
        assert!(!valid(&good.replace("127.0.0.1", "evil.test")));
        assert!(!valid(&good.replace("callback", "wrong")));
        assert!(!trusted_discord_oauth_url_for_issuer(&good,"https://evil.test/"));
        assert!(!trusted_discord_oauth_url_for_issuer(&good,"http://127.0.0.1:4455/"));
        assert!(open("https://evil.test/oauth2/authorize").is_err());
    }
}
