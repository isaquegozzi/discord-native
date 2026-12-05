//! Independent local invitation parser and confirmation workflow.
//! No outgoing requests and no authorization/session APIs. In particular a
//! `BrowserOpen` is only a user-initiated external handoff, never a join result.

pub const MAX_INPUT_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Empty,
    TooLong,
    BadFormat,
    UntrustedHost,
    UnsupportedScheme,
    InvalidCode,
    WrongAccount,
    WrongRequest,
    InvalidPreview,
    NoPreview,
    NoConsent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteCode(String);
impl InviteCode {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn browser_url(&self) -> String {
        format!("https://discord.com/invite/{}", self.0)
    }
}

pub fn parse_invite(raw: &str) -> Result<InviteCode, Error> {
    // Budget the original text, before trimming or dropping URL suffixes.
    if raw.len() > MAX_INPUT_BYTES {
        return Err(Error::TooLong);
    }
    let input = raw.trim();
    if input.is_empty() {
        return Err(Error::Empty);
    }
    if raw.chars().any(char::is_control) {
        return Err(Error::BadFormat);
    }

    let code = if let Some(pos) = input.find("://") {
        let (scheme, remainder) = input.split_at(pos);
        if scheme != "https" {
            return Err(Error::UnsupportedScheme);
        }
        parse_url_path(&remainder[3..])?
    } else if input.contains('/') || input.contains('.') {
        // Scheme-less URL support, but only from an allowlisted exact hostname.
        parse_url_path(input)?
    } else {
        input
    };

    if !(2..=64).contains(&code.len())
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::InvalidCode);
    }
    Ok(InviteCode(code.to_owned()))
}

fn parse_url_path(input: &str) -> Result<&str, Error> {
    let host_end = input.find(['/', '?', '#']).ok_or(Error::BadFormat)?;
    let host = &input[..host_end];
    if host.contains([':', '@', '\\']) || host.is_empty() {
        return Err(Error::UntrustedHost);
    }
    let lower = host.to_ascii_lowercase();
    let prefix = match lower.as_str() {
        "discord.gg" | "www.discord.gg" => "",
        "discord.com" | "www.discord.com" | "discordapp.com" | "www.discordapp.com" => "invite/",
        _ => return Err(Error::UntrustedHost),
    };
    let path = &input[host_end..];
    if !path.starts_with('/') {
        return Err(Error::BadFormat);
    }
    let path = &path[1..];
    let path = path.split(['?', '#']).next().unwrap_or("");
    let path = path.strip_suffix('/').unwrap_or(path);
    let value = path.strip_prefix(prefix).ok_or(Error::BadFormat)?;
    if value.is_empty() || value.contains(['/', '%', '\\']) {
        return Err(Error::BadFormat);
    }
    Ok(value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub account: u64,
    pub epoch: u64,
}

/// Keep normal multilingual names and emoji sequences, but do not allow
/// directional formatting controls to rewrite the displayed preview identity.
pub fn valid_guild_name(name:&str)->bool {
    !name.trim().is_empty()&&name.chars().count()<=100
        &&!name.chars().any(|c|c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'
            |'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preview {
    pub code: InviteCode,
    pub guild_id: u64,
    pub guild_name: String,
    pub approximate_members: Option<u32>,
    /// Set by the trusted transport adapter only after recognizing type=GUILD.
    pub guild_invite: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewError {
    InvalidOrExpired,
    NotPermitted,
    RateLimited,
    VerificationRequired,
    Network,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Empty,
    Parsed(InviteCode),
    PreviewPending {
        code: InviteCode,
        request: u64,
    },
    Review(Preview),
    Failed {
        code: InviteCode,
        reason: PreviewError,
    },
    BrowserOpen {
        code: InviteCode,
    },
}

/// The UI/controller owns the `Session` and increments its epoch across
/// reconnect/account switches. This reducer never stores tokens or invites on disk.
pub struct InviteFlow {
    session: Session,
    phase: Phase,
    next_request: u64,
    consent: bool,
}

impl InviteFlow {
    pub fn new(session: Session) -> Self {
        Self {
            session,
            phase: Phase::Empty,
            next_request: 1,
            consent: false,
        }
    }
    pub fn phase(&self) -> &Phase {
        &self.phase
    }
    pub fn consent(&self) -> bool {
        self.consent
    }
    pub fn reset_session(&mut self, session: Session) {
        self.session = session;
        self.phase = Phase::Empty;
        self.consent = false;
        // Monotonic request IDs; never reuse across account changes.
    }
    pub fn set_input(&mut self, input: &str) -> Result<(), Error> {
        // Clear an existing approved preview even if the replacement text is bad.
        self.phase = Phase::Empty;
        self.consent = false;
        let code = parse_invite(input)?;
        self.phase = Phase::Parsed(code);
        Ok(())
    }
    pub fn request_preview(&mut self) -> Result<(Session, u64, InviteCode), Error> {
        let (Phase::Parsed(code) | Phase::Failed { code, .. }) = &self.phase else {
            return Err(Error::NoPreview);
        };
        let request = self.next_request;
        self.next_request = self.next_request.checked_add(1).ok_or(Error::TooLong)?;
        let code = code.clone();
        self.phase = Phase::PreviewPending {
            code: code.clone(),
            request,
        };
        self.consent = false;
        Ok((self.session, request, code))
    }
    pub fn receive_preview(
        &mut self,
        session: Session,
        request: u64,
        response: Result<Preview, PreviewError>,
    ) -> Result<(), Error> {
        if session != self.session {
            return Err(Error::WrongAccount);
        }
        let Phase::PreviewPending {
            code,
            request: pending,
        } = &self.phase
        else {
            return Err(Error::WrongRequest);
        };
        if request != *pending {
            return Err(Error::WrongRequest);
        }
        let expected = code.clone();
        self.consent = false;
        self.phase = match response {
            Ok(preview) => {
                if preview.code != expected
                    || !preview.guild_invite
                    || preview.guild_id == 0
                    || !valid_guild_name(&preview.guild_name)
                {
                    self.phase = Phase::Failed {
                        code: expected,
                        reason: PreviewError::Unsupported,
                    };
                    return Err(Error::InvalidPreview);
                }
                Phase::Review(preview)
            }
            Err(reason) => Phase::Failed {
                code: expected,
                reason,
            },
        };
        Ok(())
    }
    pub fn set_consent(&mut self, consent: bool) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Review(_) | Phase::Parsed(_)) {
            return Err(Error::NoPreview);
        }
        self.consent = consent;
        Ok(())
    }
    /// This returns a normal browser URL for a REAL user click only. No HTTP
    /// mutation, optimistic membership update or hidden automated join occurs.
    pub fn confirm_open_in_browser(&mut self, session: Session) -> Result<String, Error> {
        if session != self.session {
            return Err(Error::WrongAccount);
        }
        if !self.consent {
            return Err(Error::NoConsent);
        }
        let Phase::Review(preview) = &self.phase else {
            return Err(Error::NoPreview);
        };
        let code = preview.code.clone();
        self.phase = Phase::BrowserOpen { code: code.clone() };
        self.consent = false;
        Ok(code.browser_url())
    }

    /// Explicit fallback when there is no authorized preview adapter. The user
    /// consents to OPEN a normal browser page with unknown destination details.
    /// There is no claim of guild identity or successful membership; the official
    /// site handles review and any required verification interactively.
    pub fn confirm_external_unverified(&mut self, session: Session) -> Result<String, Error> {
        if session != self.session {
            return Err(Error::WrongAccount);
        }
        if !self.consent {
            return Err(Error::NoConsent);
        }
        let Phase::Parsed(code) = &self.phase else {
            return Err(Error::NoPreview);
        };
        let code = code.clone();
        self.phase = Phase::BrowserOpen { code: code.clone() };
        self.consent = false;
        Ok(code.browser_url())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: Session = Session { account: 10, epoch: 1 };

    fn preview(code: InviteCode) -> Preview {
        Preview {
            code,
            guild_id: 9,
            guild_name: "Servidor sintético".into(),
            approximate_members: Some(0),
            guild_invite: true,
        }
    }

    fn parsed() -> InviteFlow {
        let mut flow = InviteFlow::new(SESSION);
        flow.set_input("Ab_12").unwrap();
        flow
    }

    #[test]
    fn accepted_aliases_produce_only_a_canonical_code_url() {
        for input in [
            " Ab_12 ", "https://discord.gg/Ab_12", "discord.gg/Ab_12",
            "https://www.discord.gg/Ab_12/", "https://DISCORD.COM/invite/Ab_12",
            "https://www.discord.com/invite/Ab_12?redirect=https://example.invalid/",
            "https://discordapp.com/invite/Ab_12#fragment",
            "www.discordapp.com/invite/Ab_12/?ignored=true",
        ] {
            let code = parse_invite(input).unwrap();
            assert_eq!(code.as_str(), "Ab_12");
            assert_eq!(code.browser_url(), "https://discord.com/invite/Ab_12");
        }
    }

    #[test]
    fn ambiguous_authorities_paths_and_schemes_fail_closed() {
        for input in [
            "http://discord.gg/ok", "ftp://discord.gg/ok", "javascript:alert(1)",
            "//discord.gg/ok", "https://discord.gg.evil.invalid/ok",
            "https://discord.gg@evil.invalid/ok", "https://evil.invalid@discord.gg/ok",
            "https://discord.gg:443/ok", "https://discord.gg./ok",
            "https://dіscord.gg/ok", "https://discord.gg\\evil.invalid/ok",
            "https://discord.gg/%61bc", "https://discord.gg/ab%2fcd",
            "https://discord.gg/ab/extra", "https://discord.gg//ab",
            "https://discord.com/channels/ab", "https://discord.com/invite/ab//",
            "https://discord.gg?code=ab", "https://discord.gg/", "ab cd",
        ] {
            assert!(parse_invite(input).is_err(), "accepted {input:?}");
        }
    }

    #[test]
    fn raw_byte_budget_and_controls_are_checked_before_normalization() {
        let prefix = "https://discord.gg/Ab_12?ignored=";
        let boundary = format!("{prefix}{}", "x".repeat(MAX_INPUT_BYTES - prefix.len()));
        assert!(parse_invite(&boundary).is_ok());
        assert_eq!(parse_invite(&(boundary + "x")), Err(Error::TooLong));
        assert_eq!(parse_invite(&format!("{}Ab_12", " ".repeat(MAX_INPUT_BYTES))), Err(Error::TooLong));
        assert_eq!(parse_invite(&"é".repeat(MAX_INPUT_BYTES / 2 + 1)), Err(Error::TooLong));
        for suffix in ["?x=\nignored", "#\0ignored", "?x=\tignored", "\r\n"] {
            assert_eq!(parse_invite(&format!("https://discord.gg/Ab_12{suffix}")), Err(Error::BadFormat));
        }
        assert_eq!(parse_invite("   "), Err(Error::Empty));
        assert_eq!(parse_invite("a"), Err(Error::InvalidCode));
        assert!(parse_invite("a_").is_ok());
        assert!(parse_invite(&"a".repeat(64)).is_ok());
        assert_eq!(parse_invite(&"a".repeat(65)), Err(Error::InvalidCode));
    }

    #[test]
    fn every_replacement_including_equivalent_and_invalid_input_revokes_consent() {
        for replacement in ["Ab_12", " https://discord.gg/Ab_12 ", "Other", "", "https://evil.invalid/ab"] {
            let mut flow = parsed();
            flow.set_consent(true).unwrap();
            let _ = flow.set_input(replacement);
            assert!(!flow.consent());
            assert_eq!(flow.confirm_external_unverified(SESSION), Err(Error::NoConsent));
            if parse_invite(replacement).is_err() {
                assert_eq!(flow.phase(), &Phase::Empty);
                assert_eq!(flow.set_consent(true), Err(Error::NoPreview));
            }
        }
    }

    #[test]
    fn external_handoff_is_scoped_explicit_and_single_use() {
        let mut flow = parsed();
        assert_eq!(flow.confirm_external_unverified(SESSION), Err(Error::NoConsent));
        flow.set_consent(true).unwrap();
        for session in [Session { account: 20, ..SESSION }, Session { epoch: 2, ..SESSION }] {
            assert_eq!(flow.confirm_external_unverified(session), Err(Error::WrongAccount));
            assert!(matches!(flow.phase(), Phase::Parsed(_)));
        }
        assert_eq!(flow.confirm_open_in_browser(SESSION), Err(Error::NoPreview));
        assert_eq!(flow.confirm_external_unverified(SESSION).unwrap(), "https://discord.com/invite/Ab_12");
        assert!(matches!(flow.phase(), Phase::BrowserOpen { .. }));
        assert!(!flow.consent());
        assert_eq!(flow.set_consent(true), Err(Error::NoPreview));
        assert_eq!(flow.confirm_external_unverified(SESSION), Err(Error::NoConsent));
    }

    #[test]
    fn same_code_replacement_rejects_an_old_response_without_consuming_the_new_request() {
        let mut flow = parsed();
        let (session, old_request, code) = flow.request_preview().unwrap();
        flow.set_input("Ab_12").unwrap();
        let (_, new_request, _) = flow.request_preview().unwrap();
        assert!(new_request > old_request);
        assert_eq!(flow.receive_preview(session, old_request, Ok(preview(code.clone()))), Err(Error::WrongRequest));
        assert!(matches!(flow.phase(), Phase::PreviewPending { request, .. } if *request == new_request));
        flow.receive_preview(session, new_request, Ok(preview(code))).unwrap();
        assert!(!flow.consent());
        assert_eq!(flow.confirm_open_in_browser(session), Err(Error::NoConsent));
        flow.set_consent(true).unwrap();
        assert_eq!(flow.confirm_external_unverified(session), Err(Error::NoPreview));
        assert_eq!(flow.confirm_open_in_browser(session).unwrap(), "https://discord.com/invite/Ab_12");
        assert!(!flow.consent());
    }

    #[test]
    fn malformed_edit_after_a_review_revokes_identity_and_pending_consent_is_rejected() {
        let mut flow = parsed();
        let (session, request, code) = flow.request_preview().unwrap();
        assert_eq!(flow.set_consent(true), Err(Error::NoPreview));
        assert_eq!(flow.confirm_external_unverified(session), Err(Error::NoConsent));
        flow.receive_preview(session, request, Ok(preview(code.clone()))).unwrap();
        flow.set_consent(true).unwrap();
        assert!(flow.set_input("https://evil.invalid/Ab_12").is_err());
        assert_eq!(flow.phase(), &Phase::Empty);
        assert!(!flow.consent());
        assert_eq!(flow.receive_preview(session, request, Ok(preview(code))), Err(Error::WrongRequest));
        assert_eq!(flow.set_consent(true), Err(Error::NoPreview));
        assert_eq!(flow.confirm_open_in_browser(session), Err(Error::NoConsent));
    }

    #[test]
    fn epoch_reset_rejects_late_responses_and_never_reuses_request_ids() {
        let mut flow = parsed();
        let (old_session, old_request, code) = flow.request_preview().unwrap();
        let session = Session { epoch: 2, ..SESSION };
        flow.reset_session(session);
        assert_eq!(flow.phase(), &Phase::Empty);
        assert!(!flow.consent());
        flow.set_input("Ab_12").unwrap();
        let (_, new_request, _) = flow.request_preview().unwrap();
        assert!(new_request > old_request);
        assert_eq!(flow.receive_preview(old_session, old_request, Ok(preview(code.clone()))), Err(Error::WrongAccount));
        flow.receive_preview(session, new_request, Ok(preview(code))).unwrap();
        flow.set_consent(true).unwrap();
        flow.reset_session(session);
        assert_eq!(flow.confirm_open_in_browser(session), Err(Error::NoConsent));
    }

    #[test]
    fn invalid_preview_identity_cannot_enable_either_handoff_path() {
        for case in 0..7 {
            let mut flow = parsed();
            flow.set_consent(true).unwrap();
            let (session, request, code) = flow.request_preview().unwrap();
            assert!(!flow.consent());
            let mut reply = preview(code);
            match case {
                0 => reply.code = parse_invite("Other").unwrap(),
                1 => reply.guild_invite = false,
                2 => reply.guild_id = 0,
                3 => reply.guild_name = "   ".into(),
                4 => reply.guild_name = "x".repeat(101),
                5 => reply.guild_name = "name\0hidden".into(),
                _ => reply.guild_name = "name\nsecond line".into(),
            }
            assert_eq!(flow.receive_preview(session, request, Ok(reply)), Err(Error::InvalidPreview));
            assert!(matches!(flow.phase(), Phase::Failed { reason: PreviewError::Unsupported, .. }));
            assert_eq!(flow.set_consent(true), Err(Error::NoPreview));
            assert!(flow.confirm_open_in_browser(session).is_err());
            assert!(flow.confirm_external_unverified(session).is_err());
        }
    }

    #[test]
    fn all_preview_failures_require_an_explicit_new_request_or_edit() {
        for reason in [PreviewError::InvalidOrExpired, PreviewError::NotPermitted,
            PreviewError::RateLimited, PreviewError::VerificationRequired,
            PreviewError::Network, PreviewError::Unsupported] {
            let mut flow = parsed();
            let (session, request, code) = flow.request_preview().unwrap();
            flow.receive_preview(session, request, Err(reason)).unwrap();
            assert!(matches!(flow.phase(), Phase::Failed { reason: actual, .. } if *actual == reason));
            assert_eq!(flow.set_consent(true), Err(Error::NoPreview));
            assert!(flow.confirm_external_unverified(session).is_err());
            let (_, retry, _) = flow.request_preview().unwrap();
            assert!(retry > request);
            assert_eq!(flow.receive_preview(session, request, Ok(preview(code.clone()))), Err(Error::WrongRequest));
            flow.receive_preview(session, retry, Ok(preview(code))).unwrap();
            assert!(!flow.consent());
        }
    }
}
