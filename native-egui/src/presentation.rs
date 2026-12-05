//! UI guards shared with regression tests; no side effects or fake operations.
use crate::{voice::AudioSessionPhase, worker::Command};

pub fn command_allowed(demo: bool, local_test: bool, command: &Command) -> bool {
    if demo {
        return false;
    }
    !matches!(
        command,
        Command::AudioStart { .. } | Command::VoiceStart { .. } | Command::VoiceProbe(_)
    ) || local_test
}

/// The native UI and integration fixtures use the same screen-selection guard.
pub fn authenticated_view(demo: bool, state: &crate::state::AppState) -> bool {
    demo || state.locally_authenticated
}

/// Voice cleanup often happens in the same UI frame as a failed login. The
/// structured session diagnostic must survive that later watch notification.
pub fn voice_status_update(
    state: &crate::state::AppState,
    auth_pending: bool,
    current_status: &str,
    phase: AudioSessionPhase,
) -> Option<String> {
    if !state.locally_authenticated || auth_pending || current_status.contains("(fase: ") || current_status.contains("fase_voz:") {
        return None;
    }
    // Recovery keeps the connection alive. Its last rejection must still be
    // available if cleanup arrives before a successful transition to Active.
    if current_status.contains("rejeitado_op=")
        && matches!(phase, AudioSessionPhase::Idle | AudioSessionPhase::Stopped | AudioSessionPhase::Failed)
    {
        return None;
    }
    Some(match phase {
        AudioSessionPhase::Negotiating => "Conectando transporte de voz…",
        AudioSessionPhase::AwaitingKeys { stage, progress, .. } => {
            return Some(format!("{}\n{}", stage.message(), progress.ui_message()));
        }
        AudioSessionPhase::Active => "Áudio nativo ativo na sessão de voz.",
        AudioSessionPhase::Stopped => "Voz e dispositivos liberados.",
        AudioSessionPhase::Failed => "Sessão de voz falhou; dispositivos liberados.",
        _ => "Áudio inativo.",
    }.to_owned())
}

pub fn voice_label(demo: bool, phase: AudioSessionPhase) -> &'static str {
    if demo {
        return "Voz · simulação local";
    }
    match phase {
        AudioSessionPhase::Idle => "Voz · desconectada",
        AudioSessionPhase::Negotiating => "Voz · negociando sessão",
        AudioSessionPhase::AwaitingKeys { .. } => "Voz · conectada, aguardando DAVE",
        AudioSessionPhase::Active => "Voz · áudio ativo",
        AudioSessionPhase::Stopped => "Voz · dispositivos liberados",
        AudioSessionPhase::Failed => "Voz · conexão falhou",
    }
}

/// The only two screen-share labels the voice UI may show. "AO VIVO" requires a
/// proven live stream (`ScreenShare::is_proven_live`), which no current code
/// path can produce; otherwise the honest label is the unavailable one, and a
/// demonstration never claims a live stream.
pub fn broadcast_badge(demo: bool, share: &crate::state::ScreenShare) -> &'static str {
    if !demo && share.is_proven_live() {
        return "AO VIVO";
    }
    "Transmissão indisponível"
}

/// `Blocked` carries a static, non-identifying reason and is never clickable.
pub fn watch_label(phase: &crate::state::WatchPhase) -> &'static str {
    use crate::state::WatchPhase;
    match *phase {
        WatchPhase::Unavailable => "Transmissão indisponível",
        WatchPhase::Announced { .. } => "Assistir",
        WatchPhase::Joining => "Verificando a sessão de voz…",
        WatchPhase::Blocked { reason } => reason,
        WatchPhase::Watching => "Assistindo (verificado)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stopped_voice_notification_cannot_hide_post_qr_error_or_pending_phase() {
        use crate::remote_auth::{AuthError, AuthFailure, AuthPhase};
        let mut state = crate::state::AppState::default();
        let failure = AuthFailure {
            phase: AuthPhase::GatewayReadyParse,
            error: AuthError::ParseData,
        };
        let mut status = failure.ui_message();
        if let Some(update) =
            voice_status_update(&state, false, &status, AudioSessionPhase::Stopped)
        {
            status = update.into();
        }
        assert_eq!(status, failure.ui_message());
        assert!(status.contains("gateway_ready_parse") && status.contains("parse_data"));
        state.locally_authenticated = true;
        assert!(
            voice_status_update(
                &state,
                false,
                "Sessão conectada (fase: ui_session_transition).",
                AudioSessionPhase::Stopped
            )
            .is_none()
        );
        assert!(
            voice_status_update(
                &state,
                true,
                "Conectando sessão.",
                AudioSessionPhase::Stopped
            )
            .is_none()
        );
        assert_eq!(
            voice_status_update(&state, false, "", AudioSessionPhase::Stopped),
            Some("Voz e dispositivos liberados.".to_string())
        );
    }

    #[test]
    fn detailed_voice_failure_survives_all_cleanup_notifications() {
        let mut state = crate::state::AppState::default();
        state.locally_authenticated = true;
        let status = crate::voice_session::SessionError::Upgrade(403).diagnostic().ui_message();
        for phase in [AudioSessionPhase::Failed, AudioSessionPhase::Stopped, AudioSessionPhase::Idle] {
            assert!(voice_status_update(&state, false, &status, phase).is_none());
        }
    }

    #[test]
    fn dave_recovery_detail_survives_cleanup_and_clears_on_active() {
        let state = crate::state::AppState { locally_authenticated: true, ..Default::default() };
        let phase = AudioSessionPhase::AwaitingKeys {
            stage: crate::voice::DaveWait::WelcomeRecovery,
            devices_open: false,
            progress: crate::voice::DaveProgress {
                key_packages_sent: 2, welcomes_received: 1, recoveries: 1,
                last_rejected_opcode: Some(30), last_recovery_code: Some("dave_native_operation"),
                ..Default::default()
            },
        };
        let detail = voice_status_update(&state, false, "", phase).unwrap();
        assert!(detail.contains("Welcome rejeitado"));
        assert!(detail.contains("rx30=1"));
        assert!(detail.contains("rejeitado_op=30 codigo=dave_native_operation"));
        for cleanup in [AudioSessionPhase::Idle, AudioSessionPhase::Stopped, AudioSessionPhase::Failed] {
            assert_eq!(voice_status_update(&state, false, &detail, cleanup), None);
        }
        assert_eq!(voice_status_update(&state, false, &detail, AudioSessionPhase::Active), Some("Áudio nativo ativo na sessão de voz.".into()));
    }
    #[test]
    fn demo_never_submits_network_or_hardware_commands() {
        for command in [
            Command::AudioStart {
                capture: true,
                output: true,
            },
            Command::VoiceStart {
                endpoint: "ws://127.0.0.1:1".into(),
                capture: true,
                output: true,
            },
            Command::VoiceProbe("ws://127.0.0.1:1".into()),
            Command::Fetch("100".into()),
        ] {
            assert!(!command_allowed(true, true, &command));
        }
        assert!(!command_allowed(
            false,
            false,
            &Command::AudioStart {
                capture: false,
                output: true
            }
        ));
        assert!(command_allowed(
            false,
            true,
            &Command::AudioStart {
                capture: false,
                output: true
            }
        ));
    }
    #[test]
    fn voice_labels_distinguish_all_real_phases_from_simulation() {
        assert_eq!(
            voice_label(true, AudioSessionPhase::Active),
            "Voz · simulação local"
        );
        let labels = [
            AudioSessionPhase::Idle,
            AudioSessionPhase::Negotiating,
            AudioSessionPhase::AwaitingKeys {stage:crate::voice::DaveWait::Group,devices_open:false,progress:Default::default()},
            AudioSessionPhase::Active,
            AudioSessionPhase::Stopped,
            AudioSessionPhase::Failed,
        ]
        .map(|phase| voice_label(false, phase));
        assert_eq!(
            labels
                .into_iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            6
        );
    }

    #[test]
    fn broadcast_badge_only_claims_live_with_a_proven_stream() {
        let mut share = crate::state::ScreenShare::default();
        assert_eq!(broadcast_badge(false, &share), "Transmissão indisponível");
        assert_eq!(broadcast_badge(true, &share), "Transmissão indisponível");
        share.watch = crate::state::WatchPhase::Watching;
        assert!(!share.is_proven_live());
        assert_eq!(broadcast_badge(false, &share), "Transmissão indisponível");
    }

    #[test]
    fn watch_label_never_promises_an_unavailable_stream() {
        use crate::state::WatchPhase;
        assert_eq!(watch_label(&WatchPhase::Unavailable), "Transmissão indisponível");
        assert_eq!(watch_label(&WatchPhase::Announced { stream_id: [0; 16] }), "Assistir");
        assert_eq!(
            watch_label(&WatchPhase::Blocked { reason: "Transmissão indisponível" }),
            "Transmissão indisponível"
        );
    }
}
