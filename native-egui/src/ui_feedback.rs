//! User-facing copy only. The original typed failures remain in application state.
use discord_native_egui::voice::AudioSessionPhase;
use std::borrow::Cow;

/// `Event::Failure` has no channel/request identifier. REST sends, fetches
/// and uploads are now settled by their typed events and must never be
/// retired here. Keep only the remaining auth/voice UI state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UntaggedFailureTarget {
    Auth,
    Voice,
    Unrelated,
}

pub fn untagged_failure_target(message: &str) -> UntaggedFailureTarget {
    use UntaggedFailureTarget as Target;
    match message {
        "Cliente REST local indisponível."
        | "Autenticação local falhou ou exige outra etapa."
        | "A verificação expirou. Entre novamente para continuar."
        | "A verificação expirou. Solicite um novo QR."
        | "Nenhuma sessão salva neste dispositivo. Adicione uma conta para entrar por QR."
        | "Não foi possível restaurar a sessão do keyring."
        | "Gateway encerrou a sessão em memória." => Target::Auth,
        "Alocação de voz mudou; solicite a entrada no canal novamente."
        | "Aguarde READY antes de solicitar voz."
        | "Pedido de entrada em voz não enviado. Aguarde o Gateway estar pronto."
        | "Gateway autenticado necessário para solicitar voz."
        | "Teste de voz local falhou; conexão externa não foi tentada."
        | "Encerre a solicitação de voz manual antes de iniciar o teste local."
        | "Uma sessão de voz local já está em andamento."
        | "Não foi possível abrir o dispositivo de áudio solicitado." => Target::Voice,
        _ => Target::Unrelated,
    }
}

pub fn voice_label(demo: bool, phase: AudioSessionPhase) -> &'static str {
    if demo {
        return "Voz · demonstração";
    }
    match phase {
        AudioSessionPhase::Active => "Voz conectada",
        AudioSessionPhase::Negotiating => "Conectando…",
        AudioSessionPhase::AwaitingKeys{stage:discord_native_egui::voice::DaveWait::Alone,devices_open:true,..}=>"Voz conectada",
        AudioSessionPhase::AwaitingKeys { progress, .. } if progress.recoveries > 0 => {
            "Restabelecendo o áudio…"
        }
        AudioSessionPhase::AwaitingKeys { .. } => "Preparando o áudio…",
        AudioSessionPhase::Failed => "Falha na conexão",
        _ => "Voz desconectada",
    }
}
pub fn voice_error() -> &'static str {
    "Não foi possível conectar o áudio. Tente entrar na chamada novamente."
}

pub fn status(message: &str) -> Option<Cow<'_, str>> {
    let message = message.trim();
    if message.is_empty()||message.starts_with("Canal de voz conectado; aguardando outros participantes.") {
        return None;
    }
    let readable = match message {
        "Aguarde READY antes de solicitar voz."
        | "Pedido de entrada em voz não enviado. Aguarde o Gateway estar pronto." => {
            Some("Sua conta ainda está conectando. Aguarde antes de entrar na chamada.")
        }
        "Gateway autenticado necessário para solicitar voz." => {
            Some("Entre na sua conta para iniciar uma chamada.")
        }
        "Gateway encerrou a sessão em memória." => {
            Some("A conexão foi encerrada. Entre novamente para continuar.")
        }
        "Não foi possível restaurar a sessão do keyring." => Some(
            "Não foi possível acessar a conta salva. Desbloqueie o chaveiro do sistema ou entre novamente.",
        ),
        "Persistência não permitida nesta policy." => {
            Some("Não foi possível salvar a sessão neste modo.")
        }
        "Histórico indisponível." => {
            Some("Não foi possível carregar as mensagens. Confira a conexão e tente novamente.")
        }
        "Mensagem não enviada." => {
            Some("Não foi possível enviar. Seu texto foi mantido; tente novamente.")
        }
        "Cliente REST local indisponível." => Some("O servidor de teste não está disponível."),
        _ => None,
    };
    if let Some(readable) = readable {
        return Some(Cow::Borrowed(readable));
    }
    if matches!(
        message,
        "Enviando…"
            | "Abrindo conversa…"
            | "Carregando histórico…"
            | "Áudio inativo."
            | "Áudio nativo ativo na sessão de voz."
            | "Voz e dispositivos liberados."
            | "Conectando transporte de voz…"
            | "Aguardando a alocação do servidor de voz…"
            | "Mensagem fixada."
            | "Mensagem desafixada."
    ) {
        return None;
    }
    if message.contains("fase_voz:") {
        return Some(Cow::Borrowed(voice_error()));
    }
    if message.contains("rejeitado_op=")
        || message.contains("rx30=")
        || message.contains("DAVE")
        || message.contains("MLS")
    {
        return Some(Cow::Borrowed(
            "O áudio ainda não está disponível. Confira a conexão da chamada.",
        ));
    }
    if message.starts_with("Conectando sessão (fase:") {
        return Some(Cow::Borrowed("Conectando sua conta…"));
    }
    if message.starts_with("Sessão conectada (fase:") {
        return None;
    }
    if message.starts_with("Verificação pendente (fase:") {
        return Some(Cow::Borrowed(
            "Conclua a verificação na janela aberta para continuar.",
        ));
    }
    // Diagnostics use static phase/code names. Keep a useful recovery message,
    // never expose those names as routine product copy or change auth behavior.
    if let Some((human, _)) = message.split_once(" (fase:") {
        return Some(Cow::Borrowed(
            if human == "Login por QR falhou" || human == "Entrada falhou" {
                "Não foi possível entrar. Tente novamente ou escolha outra forma de entrada."
            } else {
                human
            },
        ));
    }
    Some(Cow::Borrowed(message))
}

/// A repeated READY for the same account must not send an active conversation
/// back to Home. The received state must still contain the selected channel.
pub fn keep_navigation(
    previous_user: &str,
    was_authenticated: bool,
    channel: &str,
    state: &discord_native_egui::state::AppState,
) -> bool {
    was_authenticated
        && !previous_user.is_empty()
        && state.user.id == previous_user
        && state.locally_authenticated
        && !channel.is_empty()
        && state.selected_channel == channel
        && state
            .guilds
            .iter()
            .flat_map(|g| &g.channels)
            .chain(&state.private_channels)
            .any(|c| c.id == channel)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generic_rest_failures_do_not_complete_other_pending_operations() {
        use UntaggedFailureTarget as Target;
        for message in [
            "Histórico indisponível.",
            "Não foi possível confirmar o envio. Confira a conversa antes de tentar novamente.",
            "Há muitas operações pendentes. Aguarde antes de tentar novamente.",
            "A conexão está sendo restabelecida. Aguarde para continuar.",
            "Sessão autenticada necessária.",
            "Não foi possível ler o arquivo selecionado.",
            "Não foi possível confirmar o anexo. Confira a conversa antes de tentar novamente.",
        ] {
            assert_eq!(untagged_failure_target(message),Target::Unrelated,"{}",message);
        }
        assert_eq!(untagged_failure_target("Pedido de entrada em voz não enviado. Aguarde o Gateway estar pronto."),Target::Voice);
        assert_eq!(untagged_failure_target("A verificação expirou. Solicite um novo QR."),Target::Auth);
    }
    #[test]
    fn solo_transport_has_connected_copy_without_claiming_group_media_or_recovery_success(){
        use discord_native_egui::voice::{DaveWait,DaveProgress};
        let solo=AudioSessionPhase::AwaitingKeys{stage:DaveWait::Alone,devices_open:true,progress:DaveProgress::default()};
        assert_eq!(voice_label(false,solo),"Voz conectada");
        let closed=AudioSessionPhase::AwaitingKeys{stage:DaveWait::Alone,devices_open:false,progress:DaveProgress::default()};
        assert_ne!(voice_label(false,closed),"Voz conectada");
        assert!(status(&format!("{}\n{}",DaveWait::Alone.message(),DaveProgress::default().ui_message())).is_none());
        let recovery=AudioSessionPhase::AwaitingKeys{stage:DaveWait::WelcomeRecovery,devices_open:false,progress:DaveProgress{recoveries:1,..Default::default()}};
        assert_eq!(voice_label(false,recovery),"Restabelecendo o áudio…");
    }
    #[test]
    fn transient_status_cannot_resize_chat_but_actionable_failures_survive() {
        for text in [
            "Enviando…",
            "Áudio nativo ativo na sessão de voz.",
            "Carregando histórico…",
        ] {
            assert!(status(text).is_none());
        }
        let failure = "Não foi possível enviar a mensagem. Seu rascunho foi preservado.";
        assert_eq!(status(failure).as_deref(), Some(failure));
        let diagnostic = "Falha na voz (fase_voz: handshake codigo=403)";
        assert_eq!(status(diagnostic).as_deref(), Some(voice_error()));
        assert!(
            !status("Conectando sessão (fase: gateway_ready_parse).")
                .unwrap()
                .contains("gateway")
        );
    }
    #[test]
    fn reconnect_keeps_only_the_same_accounts_existing_conversation() {
        let mut state = discord_native_egui::state::AppState::demo();
        state.locally_authenticated = true;
        let user = state.user.id.clone();
        let channel = state.selected_channel.clone();
        assert!(keep_navigation(&user, true, &channel, &state));
        assert!(!keep_navigation("other-account", true, &channel, &state));
        assert!(!keep_navigation(&user, false, &channel, &state));
        state.selected_channel = "removed-channel".into();
        assert!(!keep_navigation(&user, true, &channel, &state));
    }
    #[test]
    fn protected_voice_never_becomes_connected_while_waiting() {
        use discord_native_egui::voice::{DaveProgress, DaveWait};
        let waiting = AudioSessionPhase::AwaitingKeys {
            stage: DaveWait::WelcomeRecovery,
            devices_open: false,
            progress: DaveProgress::default(),
        };
        assert_eq!(voice_label(false, waiting), "Preparando o áudio…");
        assert_eq!(
            voice_label(false, AudioSessionPhase::Active),
            "Voz conectada"
        );
    }
}
