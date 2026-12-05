//! Private, memory-only composer recovery. Never serialized, logged or written
//! to disk. A channel switch restores only that channel's accepted draft.
use crate::chat_ui::EditDraft;
use std::collections::BTreeMap;

const CHANNEL_LIMIT: usize = 64;
const BYTE_LIMIT: usize = 512 * 1024;

#[derive(Clone, Default, PartialEq)]
pub struct Draft {
    pub text: String,
    pub reply: Option<(String, String)>,
    pub edit: Option<EditDraft>,
}
impl Draft {
    fn empty(&self) -> bool {
        self.text.is_empty() && self.reply.is_none() && self.edit.is_none()
    }
    fn bytes(&self) -> usize {
        self.text.len()
            + self.reply.as_ref().map_or(0, |(c, m)| c.len() + m.len())
            + self
                .edit
                .as_ref()
                .map_or(0, |d| d.channel.len() + d.message.len() + d.content.len())
    }
}

#[derive(Default)]
pub struct Drafts {
    account: String,
    channel: String,
    entries: BTreeMap<String, Draft>,
    generations:BTreeMap<String,u64>,
    next_generation:u64,
}
impl Drafts {
    pub fn new(account: String, channel: String) -> Self {
        Self {
            account,
            channel,
            ..Self::default()
        }
    }
    pub fn matches(&self, account: &str, channel: &str) -> bool {
        self.account == account && self.channel == channel
    }
    pub fn channel(&self) -> &str {
        &self.channel
    }
    /// Account changes erase all private drafts, including an active editor.
    /// Repeated READY for the same account preserves them through reconnect.
    pub fn account(&mut self, account: &str) -> bool {
        if self.account == account {
            return false;
        }
        self.entries.clear();
        self.generations.clear();
        self.next_generation=0;
        self.channel.clear();
        self.account = account.into();
        true
    }
    pub fn reset(&mut self) {
        *self = Self::default();
    }
    pub fn select(&mut self, channel: &str) -> Draft {
        self.channel = channel.into();
        self.current()
    }
    pub fn current(&self) -> Draft {
        self.entries.get(&self.channel).cloned().unwrap_or_default()
    }
    pub fn clear_channel(&mut self, channel: &str) {
        self.entries.remove(channel);
        self.generations.remove(channel);
    }
    pub fn generation(&self,channel:&str)->Option<u64>{self.generations.get(channel).copied()}
    fn mark_changed(&mut self,channel:&str){
        self.next_generation=self.next_generation.checked_add(1).unwrap_or(1);
        self.generations.insert(channel.into(),self.next_generation);
    }
    /// An ACK may be semantically identical after the user edits and restores
    /// a draft; its operation is still older than the new draft generation.
    pub fn confirm_if_generation(&mut self,channel:&str,
        action:&discord_native_egui::message_actions::MessageAction,expected:u64)->bool{
        if self.generation(channel)!=Some(expected){return false;}
        self.confirm(channel,action);
        true
    }
    pub fn acknowledge_plain_if_generation(&mut self,channel:&str,content:&str,expected:u64)->bool{
        self.generation(channel)==Some(expected)&&self.acknowledge_plain(channel,content)
    }
    pub fn confirm(
        &mut self,
        channel: &str,
        action: &discord_native_egui::message_actions::MessageAction,
    ) {
        use discord_native_egui::message_actions::MessageAction as A;
        let Some(draft) = self.entries.get_mut(channel) else {
            return;
        };
        let original=draft.clone();
        match action {
            A::Reply { message, content } => {
                // A matching receipt can arrive after the user rewrites the
                // draft. Keep the new reply target and text together.
                if draft.text == *content
                    && draft.reply.as_ref().is_some_and(|(c, id)| c == channel && id == message)
                {
                    draft.text.clear();
                    draft.reply = None;
                }
            }
            A::Edit { message, content } => {
                if draft.edit.as_ref().is_some_and(|d| d.channel == channel && &d.message == message && &d.content == content) {
                    draft.edit = None;
                }
            }
            A::Delete { message } => {
                if draft.reply.as_ref().is_some_and(|(_, id)| id == message) {
                    draft.reply = None;
                }
            }
            A::React { .. } => {}
        }
        let changed=*draft!=original;
        let empty=draft.empty();
        if empty {self.clear_channel(channel);}
        else if changed {self.mark_changed(channel);}
    }
    /// A plain send receipt cannot delete a later reply/edit, even if the
    /// user typed the exact same text again while the request was pending.
    pub fn acknowledge_plain(&mut self, channel: &str, content: &str) -> bool {
        let Some(draft)=self.entries.get(channel) else {return false};
        if draft.text != content || draft.reply.is_some() || draft.edit.is_some() {
            return false;
        }
        self.clear_channel(channel);
        true
    }
    /// Reject only the new edit when memory is full; older drafts are never
    /// silently evicted. Navigation remains available to send/clear an old one.
    pub fn save(&mut self, draft: Draft) -> Result<(), &'static str> {
        if self.channel.is_empty() {
            return Ok(());
        }
        if draft.reply.as_ref().is_some_and(|(c, _)| c != &self.channel)
            || draft.edit.as_ref().is_some_and(|d| d.channel != self.channel)
        {
            return Err("Rascunho pertence a outra conversa. Abra a conversa de origem antes de editar.");
        }
        if draft.empty() {
            self.clear_channel(&self.channel.clone());
            return Ok(());
        }
        let present = self.entries.get(&self.channel);
        if present == Some(&draft) {
            return Ok(());
        }
        let bytes = self
            .entries
            .iter()
            .map(|(id, d)| id.len() + d.bytes())
            .sum::<usize>();
        let previous = present.map_or(0, |d| self.channel.len() + d.bytes());
        if (present.is_none() && self.entries.len() >= CHANNEL_LIMIT)
            || bytes
                .saturating_sub(previous)
                .saturating_add(self.channel.len() + draft.bytes())
                > BYTE_LIMIT
        {
            return Err(
                "Limite de rascunhos em memória. Envie ou apague um rascunho para continuar escrevendo.",
            );
        }
        self.entries.insert(self.channel.clone(), draft);
        self.mark_changed(&self.channel.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn text(s: &str) -> Draft {
        Draft {
            text: s.into(),
            ..Default::default()
        }
    }
    #[test]
    fn channel_switch_never_carries_text_reply_or_edit_to_another_recipient() {
        let mut store = Drafts::new("account-a".into(), "100".into());
        let a = Draft {
            text: "Synthetic A".into(),
            reply: Some(("100".into(), "900".into())),
            edit: Some(EditDraft {
                channel: "100".into(),
                message: "901".into(),
                content: "Synthetic edit".into(),
            }),
        };
        store.save(a.clone()).unwrap();
        assert!(store.select("200").empty());
        store.save(text("Synthetic B")).unwrap();
        assert!(store.select("100") == a);
        assert_eq!(store.select("200").text, "Synthetic B");
    }
    #[test]
    fn reconnect_preserves_but_other_account_and_logout_erase_drafts() {
        let mut store = Drafts::new("a".into(), "100".into());
        store.save(text("Synthetic A")).unwrap();
        assert!(!store.account("a"));
        assert_eq!(store.select("100").text, "Synthetic A");
        assert!(store.account("b"));
        assert!(store.select("100").empty());
        store.save(text("Synthetic B")).unwrap();
        store.reset();
        assert!(store.select("100").empty());
    }
    #[test]
    fn acknowledged_send_clears_only_its_channel_after_forced_navigation() {
        let mut store = Drafts::new("a".into(), "100".into());
        store.save(text("Sending synthetic A")).unwrap();
        store.select("200");
        store.save(text("New synthetic B")).unwrap();
        store.clear_channel("100");
        assert_eq!(store.current().text, "New synthetic B");
        assert!(store.select("100").empty());
    }
    #[test]
    fn restoring_identical_text_after_an_intermediate_edit_keeps_new_generation() {
        use discord_native_egui::message_actions::MessageAction;
        let mut store=Drafts::new("a".into(),"100".into());
        store.save(text("identical again")).unwrap();
        let old=store.generation("100").unwrap();
        store.save(text("intermediate edit")).unwrap();
        store.save(text("identical again")).unwrap();
        assert_ne!(store.generation("100"),Some(old));
        assert!(!store.acknowledge_plain_if_generation("100","identical again",old));
        assert_eq!(store.current().text,"identical again");
        let initial=Draft{text:"response".into(),reply:Some(("100".into(),"900".into())),..Default::default()};
        store.save(initial.clone()).unwrap();
        let older=store.generation("100").unwrap();
        store.save(text("transient")).unwrap();
        store.save(initial).unwrap();
        assert!(!store.confirm_if_generation("100",&MessageAction::Reply{message:"900".into(),content:"response".into()},older));
        assert!(store.current().reply.is_some());
    }
    #[test]
    fn plain_send_ack_cannot_clear_a_subsequent_reply_even_with_equal_text() {
        let mut store=Drafts::new("a".into(),"100".into());
        store.save(text("hello")).unwrap();
        store.save(Draft{text:"hello".into(),reply:Some(("100".into(),"5".into())),edit:None}).unwrap();
        assert!(!store.acknowledge_plain("100","hello"));
        assert_eq!(store.current().reply.unwrap().1,"5");
        store.save(text("hello again")).unwrap();
        assert!(!store.acknowledge_plain("100","hello"));
        assert!(store.acknowledge_plain("100","hello again"));
        assert!(store.current().empty());
    }
    #[test]
    fn count_limit_preserves_existing_work_and_emptying_a_draft_frees_capacity() {
        let mut store = Drafts::new("a".into(), "0".into());
        for n in 0..CHANNEL_LIMIT {
            store.select(&n.to_string());
            store.save(text("Synthetic draft")).unwrap();
        }
        store.select("overflow");
        assert!(store.save(text("New edit rejected")).is_err());
        assert!(store.current().empty());
        assert_eq!(store.select("0").text, "Synthetic draft");
        store.save(Draft::default()).unwrap();
        store.select("overflow");
        store.save(text("Accepted after freeing capacity")).unwrap();
    }
    #[test]
    fn byte_limit_counts_unicode_and_edit_context_without_evicting_previous_text() {
        let mut store = Drafts::new("a".into(), "100".into());
        store.save(text("Last accepted edit")).unwrap();
        assert!(store.save(text(&"🦀".repeat(BYTE_LIMIT / 4))).is_err());
        assert_eq!(store.current().text, "Last accepted edit");
    }
    #[test]
    fn delayed_reply_ack_does_not_erase_new_text_or_a_new_reply_target() {
        use discord_native_egui::message_actions::MessageAction;
        let mut store = Drafts::new("a".into(), "100".into());
        let initial = Draft {
            text: "first response".into(),
            reply: Some(("100".into(), "900".into())),
            ..Default::default()
        };
        store.save(initial).unwrap();
        store.save(Draft {
            text: "updated response".into(),
            reply: Some(("100".into(), "900".into())),
            ..Default::default()
        }).unwrap();
        store.confirm("100", &MessageAction::Reply { message: "900".into(), content: "first response".into() });
        assert_eq!(store.current().text, "updated response");
        assert_eq!(store.current().reply.as_ref().unwrap().1, "900");
        store.save(Draft {
            text: "first response".into(),
            reply: Some(("100".into(), "901".into())),
            ..Default::default()
        }).unwrap();
        store.confirm("100", &MessageAction::Reply { message: "900".into(), content: "first response".into() });
        assert_eq!(store.current().reply.as_ref().unwrap().1, "901");
        assert_eq!(store.current().text, "first response");
        store.confirm("100", &MessageAction::Reply { message: "901".into(), content: "first response".into() });
        assert!(store.current().empty());
    }
    #[test]
    fn delayed_edit_ack_preserves_revised_content_and_rejects_cross_channel_drafts() {
        use discord_native_egui::message_actions::MessageAction;
        let mut store = Drafts::new("a".into(), "100".into());
        let original = EditDraft { channel: "100".into(), message: "900".into(), content: "revised 🦀".into() };
        store.save(Draft { edit: Some(original.clone()), ..Default::default() }).unwrap();
        store.confirm("100", &MessageAction::Edit { message: "900".into(), content: "old".into() });
        assert!(store.current().edit.as_ref() == Some(&original));
        store.confirm("100", &MessageAction::Edit { message: "900".into(), content: original.content.clone() });
        assert!(store.current().empty());
        let crossed = Draft { reply: Some(("101".into(), "900".into())), ..Default::default() };
        assert!(store.save(crossed).is_err());
        let crossed = Draft { edit: Some(EditDraft { channel: "101".into(), ..original }), ..Default::default() };
        assert!(store.save(crossed).is_err());
        assert!(store.current().empty());
    }
}
