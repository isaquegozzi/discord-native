//! Fixed local termination categories: no wire text, account IDs or URLs.
use discord_native_media::contract::MediaError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Termination {
    RemoteStreamStop,
    RemoteWatchLeave,
    ControlClosed,
    TicketExpired,
    CapabilityExpired,
    AuthorityLost,
    CaptureStart,
    CaptureFailed,
    SourceQuiet,
}

impl Termination {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::RemoteStreamStop => "remote_stream_stop",
            Self::RemoteWatchLeave => "remote_watch_leave",
            Self::ControlClosed => "control_channel_closed",
            Self::TicketExpired => "signed_ticket_expired",
            Self::CapabilityExpired => "capability_expired",
            Self::AuthorityLost => "authority_lost",
            Self::CaptureStart => "capture_start_failed",
            Self::CaptureFailed => "capture_failed",
            Self::SourceQuiet => "capture_frames_stalled",
        }
    }

    pub(super) fn message(self) -> &'static str {
        match self {
            Self::RemoteStreamStop => "Quem compartilhava encerrou esta transmissão.",
            Self::RemoteWatchLeave => "O espectador parou de assistir. Inicie outra transmissão para compartilhar novamente.",
            Self::ControlClosed => "A conexão de controle da transmissão foi encerrada. Tente novamente sem sair da voz.",
            Self::TicketExpired => "A autorização desta transmissão expirou. Inicie uma nova transmissão.",
            Self::CapabilityExpired => "A permissão de mídia expirou antes de ser renovada. Inicie uma nova transmissão.",
            Self::AuthorityLost => "A autorização ou as chaves da sessão de voz mudaram. Vincule novamente a identidade Native.",
            Self::CaptureStart => "Não foi possível iniciar a captura. Tente compartilhar e escolha a fonte novamente.",
            Self::CaptureFailed => "A captura de tela terminou ou falhou. Tente compartilhar e escolha a fonte novamente.",
            Self::SourceQuiet => "A captura deixou de produzir quadros. Tente compartilhar a fonte novamente.",
        }
    }
}

pub(super) fn authority_end(now: u64, capability: u64, ticket: u64) -> Termination {
    if now >= ticket { Termination::TicketExpired }
    else if now >= capability { Termination::CapabilityExpired }
    else { Termination::AuthorityLost }
}

// Renew a local lease only within its existing signed ticket. This is NOT
// a ticket refresh and cannot resurrect expired authority or extend consent.
pub(super) fn bounded_renewal(now: u64, current: u64, ticket: u64, max_ttl: u64) -> Option<u64> {
    if now >= current || now >= ticket || current.saturating_sub(now) > 5_000 { return None; }
    let next = ticket.min(now.saturating_add(max_ttl));
    (next > current).then_some(next)
}

pub(super) fn fallback_message(error: MediaError) -> &'static str {
    match error {
        MediaError::Stale => "A transmissão não foi encontrada ou expirou.",
        MediaError::Cancelled => "A transmissão foi interrompida.",
        MediaError::Unavailable => "A captura ou a saída de mídia está indisponível.",
        MediaError::Transport | MediaError::Disconnected => "Não foi possível estabelecer transporte de mídia Native.",
        MediaError::Codec => "O processamento do vídeo falhou. Tente compartilhar novamente.",
        _ => "Não foi possível autenticar a transmissão Native nesta sessão.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renewal_uses_only_remaining_signed_time_and_never_revives_expiry() {
        assert_eq!(bounded_renewal(54_999, 60_000, 65_000, 60_000), None);
        assert_eq!(bounded_renewal(55_000, 60_000, 65_000, 60_000), Some(65_000));
        assert_eq!(bounded_renewal(60_000, 60_000, 65_000, 60_000), None);
        assert_eq!(bounded_renewal(59_999, 60_000, 59_999, 60_000), None);
        assert_eq!(bounded_renewal(55_000, 60_000, 58_000, 60_000), None);
        assert_eq!(authority_end(65_000, 60_000, 65_000), Termination::TicketExpired);
        assert_eq!(authority_end(60_000, 60_000, 65_000), Termination::CapabilityExpired);
        assert_eq!(authority_end(59_000, 60_000, 65_000), Termination::AuthorityLost);
    }
}
