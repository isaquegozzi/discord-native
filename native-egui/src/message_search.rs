//! Bounded, local-only search over the current received timeline.
//! Results are message IDs; source bodies remain owned by AppState.
use discord_native_egui::{model::Message, state::{AppState,MESSAGE_LIMIT}};

pub const TEXT_LIMIT: usize = 128;
pub const AUTHOR_LIMIT: usize = 80;
/// Prevent a very short query containing dozens of whitespace-separated words
/// from causing repeated scans across all retained message bodies.
const TERM_LIMIT: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Key {
    account: String,
    channel: String,
    epoch: u64,
    revision: u64,
    text: String,
    author: String,
    attachment: bool,
}

#[derive(Default)]
pub struct Search {
    key: Option<Key>,
    ids: Vec<String>,
    selected: Option<String>,
    jump: Option<String>,
    pub removed: bool,
}

pub fn limited(input: &str, count: usize) -> String {
    input.chars().filter(|c| !c.is_control()).take(count).collect()
}

pub fn active(text: &str, author: &str, attachment: bool) -> bool {
    !text.trim().is_empty() || !author.trim().is_empty() || attachment
}

fn matches(message: &Message, text: &str, author: &str, attachment: bool) -> bool {
    let forwarded=message.interaction.message_reference.as_ref().is_some_and(|reference|reference.kind==1);
    if attachment && message.attachments.is_empty()
        && !(forwarded && message.interaction.message_snapshots.iter().any(|s| !s.message.attachments.is_empty())) {
        return false;
    }
    if !author.is_empty() {
        let user = &message.author;
        if !user.username.to_lowercase().contains(author)
            && !user.global_name.as_deref().unwrap_or("").to_lowercase().contains(author)
            && user.id.to_lowercase() != author {
            return false;
        }
    }
    if text.is_empty() { return true; }
    let terms: Vec<&str> = text.split_whitespace().collect();
    if terms.is_empty() || terms.len() > TERM_LIMIT { return false; }
    // Explicit, exact lookup of a message already retained in this channel.
    // Never turn an ID into a remote request or bypass account/permission gates.
    for id in terms.iter().filter_map(|term|term.strip_prefix("id:")) {
        if id.is_empty() || id.len()>32 || !id.bytes().all(|b|b.is_ascii_digit())
            || message.id != id { return false; }
    }
    let content_terms:Vec<_>=terms.iter().filter(|term|!term.starts_with("id:")).collect();
    if content_terms.is_empty() { return true; }
    // A multi-term query can match received body text and attachment filenames,
    // including the single bounded server-supplied forwarding snapshot. Only
    // retained metadata is searched; never probe an attachment URL or API.
    let mut fields = vec![discord_native_egui::rich_content::mask_spoilers(&message.content).to_lowercase()];
    fields.extend(message.attachments.iter().filter(|a|!a.filename.starts_with("SPOILER_"))
        .map(|a|discord_native_egui::rich_content::mask_spoilers(&a.filename).to_lowercase()));
    if forwarded {for snapshot in &message.interaction.message_snapshots {
        fields.push(discord_native_egui::rich_content::mask_spoilers(&snapshot.message.content).to_lowercase());
        fields.extend(snapshot.message.attachments.iter().filter(|a|!a.filename.starts_with("SPOILER_"))
            .map(|a|discord_native_egui::rich_content::mask_spoilers(&a.filename).to_lowercase()));
    }}
    content_terms.iter().all(|term| fields.iter().any(|field| field.contains(**term)))
}

/// `to_lowercase()` can expand one original scalar into several. Find a
/// case-insensitive match in folded text, then convert its byte position back
/// to an original character offset before slicing the received string.
fn match_char_offset(content: &str, query: &str) -> Option<usize> {
    let folded = content.to_lowercase();
    let target = folded.find(query)?;
    let mut folded_bytes = 0;
    for (index, ch) in content.chars().enumerate() {
        let next = folded_bytes + ch.to_lowercase().map(char::len_utf8).sum::<usize>();
        // A Unicode lowercase mapping may expand into multiple scalars, so
        // the folded match can begin *inside* this original character.
        if target < next { return Some(index); }
        folded_bytes = next;
    }
    Some(content.chars().count())
}

impl Search {
    /// `scope` is supplied only for the active, correlated app session (or an
    /// explicit offline fixture). Unknown/denied view or history must pass false.
    pub fn refresh(&mut self, state: &AppState, scope: Option<(&str, u64)>,
        allowed: bool, text: &str, author: &str, attachment: bool) {
        let Some((account, epoch)) = scope.filter(|(_, epoch)| *epoch != 0) else {
            self.clear(); return;
        };
        if !allowed || account != state.user.id || state.selected_channel.is_empty() {
            self.clear(); return;
        }
        let text = limited(text, TEXT_LIMIT).trim().to_lowercase();
        let author = limited(author, AUTHOR_LIMIT).trim().to_lowercase();
        let key = Key {account: account.into(), channel: state.selected_channel.clone(), epoch,
            revision: state.timeline_revision, text, author, attachment};
        if self.key.as_ref() == Some(&key) {return;}
        let same_scope = self.key.as_ref().is_some_and(|old|
            old.account == key.account && old.channel == key.channel && old.epoch == key.epoch);
        let same_filters = self.key.as_ref().is_some_and(|old|
            old.text == key.text && old.author == key.author && old.attachment == key.attachment);
        let previously_selected = if same_scope && same_filters {self.selected.take()} else {None};
        self.ids.clear(); self.jump = None;
        self.removed = false;
        if active(&key.text, &key.author, attachment) {
            self.ids.extend(state.messages.iter().take(MESSAGE_LIMIT).filter(|m|m.channel_id==key.channel
                && matches(m, &key.text, &key.author, attachment)).map(|m|m.id.clone()));
        }
        self.selected = match previously_selected {
            Some(id) if self.ids.contains(&id) => Some(id),
            Some(_) => {self.removed = true; None},
            None => self.ids.first().cloned(),
        };
        self.key = Some(key);
    }

    pub fn clear(&mut self) {
        self.key=None;self.ids.clear();self.selected=None;self.jump=None;self.removed=false;
    }
    pub fn len(&self) -> usize {self.ids.len()}
    pub fn position(&self) -> Option<usize> {
        self.ids.iter().position(|id| Some(id)==self.selected.as_ref())
    }
    pub fn selected(&self) -> Option<&str> {self.selected.as_deref()}
    pub fn step(&mut self, delta: i32) {
        if self.ids.is_empty(){return;}
        let i=self.position().unwrap_or(if delta>0 {self.ids.len()-1}else{0});
        let n=self.ids.len();
        self.selected=Some(self.ids[if delta>0 {(i+1)%n}else{(i+n-1)%n}].clone());
        self.removed=false;
    }
    pub fn activate(&mut self) {
        if let Some(id)=self.selected.as_ref().filter(|id|self.ids.contains(id)) {
            self.jump=Some(id.clone());
        }
    }
    /// Revalidated again against received data immediately before timeline scroll.
    pub fn take_jump(&mut self, state: &AppState, scope: Option<(&str,u64)>, allowed: bool) -> Option<String> {
        let id=self.jump.take()?;
        let key=self.key.as_ref()?;
        if !allowed || !scope.is_some_and(|(account,epoch)|account==key.account && epoch==key.epoch)
            || key.account!=state.user.id || key.channel!=state.selected_channel
            || key.revision!=state.timeline_revision || !self.ids.contains(&id)
            || !state.messages.iter().any(|m|m.id==id && m.channel_id==key.channel) {
            self.removed=true;return None;
        }
        Some(id)
    }
}

pub fn summary_text(message: &Message, text: &str) -> String {
    let query=text.trim().to_lowercase();
    let terms:Vec<&str>=query.split_whitespace().filter(|term|!term.starts_with("id:")).take(TERM_LIMIT).collect();
    let content_contains=|content:&str|{
        let visible=discord_native_egui::rich_content::mask_spoilers(content).to_lowercase();
        terms.iter().any(|term|visible.contains(term))
    };
    let snapshots=if message.interaction.message_reference.as_ref().is_some_and(|reference|reference.kind==1){
        message.interaction.message_snapshots.as_slice()
    }else{&[]};
    let from_snapshot=message.content.trim().is_empty()
        || (!terms.is_empty() && !content_contains(&message.content));
    let content=if from_snapshot {
        snapshots.iter()
            .find(|snapshot|terms.is_empty() || content_contains(&snapshot.message.content))
            .map(|s|s.message.content.as_str()).unwrap_or(&message.content)
    } else {&message.content};
    if content.trim().is_empty() || (!terms.is_empty() && !content_contains(content)) {
        let filenames=message.attachments.iter().map(|a|a.filename.as_str()).chain(
            snapshots.iter().flat_map(|s|s.message.attachments.iter().map(|a|a.filename.as_str())));
        if let Some(filename)=filenames.filter(|name|!name.trim().is_empty())
            .find(|name|terms.is_empty() || content_contains(name)) {
            if filename.starts_with("SPOILER_") {
                return "(anexo com spoiler oculto)".into();
            }
            return format!("Anexo: {}",discord_native_egui::rich_content::mask_spoilers(&limited(filename,96)));
        }
        if content.trim().is_empty(){return if message.attachments.is_empty()
            && !snapshots.iter().any(|s|!s.message.attachments.is_empty())
            {"(sem texto recebido)".into()} else {"(anexo recebido)".into()};}
    }
    // Mask on the complete received body, *before* choosing an excerpt. If
    // we sliced first, a viewport beginning inside a spoiler would lose the
    // opening delimiter and expose private text in the search preview.
    let masked=discord_native_egui::rich_content::mask_spoilers(content);
    // Prefer the surrounding phrase even for long received bodies. Use only
    // original character offsets: lowercase Unicode may expand in bytes.
    let matched=terms.iter().find_map(|term|match_char_offset(&masked,term));
    let first=matched.map(|index|index.saturating_sub(28)).unwrap_or(0);
    let excerpt:String=masked.chars().skip(first).take(96)
        .map(|c|if c.is_control(){' '}else{c}).collect();
    let start=if first>0 {"…"}else{""};
    let end=if masked.chars().count()>first+96 {"…"}else{""};
    format!("{start}{excerpt}{end}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use discord_native_egui::{model::{User,Attachment},message_actions::{MessageSnapshot,ForwardSnapshot,MessageReference}};
    fn row(id:&str, author:&str, text:&str)->Message {
        Message{id:id.into(),channel_id:"100".into(),author:User{id:author.into(),username:author.into(),..Default::default()},
            content:text.into(),timestamp:"2026-10-18T00:00:00Z".into(),..Default::default()}
    }
    fn state()->AppState {
        let mut s=AppState::demo();s.user.id="9".into();s.selected_channel="100".into();
        s.messages.clear();s.messages.push_back(row("1","Ana","Café rápido"));
        let mut forwarded=row("2","Bia"," ");forwarded.interaction.forward_kind=Some(0);
        forwarded.interaction.message_reference=Some(MessageReference{kind:1,..Default::default()});
        forwarded.interaction.message_snapshots.push(MessageSnapshot{message:ForwardSnapshot{kind:0,content:"Projeto recebido".into(),timestamp:"2026".into(),edited_timestamp:None,attachments:vec![Attachment{id:"a".into(),filename:"doc".into(),..Default::default()}],embeds:vec![],flags:0}});
        s.messages.push_back(forwarded);s.timeline_revision=1;s
    }
    #[test] fn compound_filters_and_forwarded_authorship() {
        let s=state();let mut search=Search::default();
        search.refresh(&s,Some(("9",1)),true,"PROJETO","bia",true);
        assert_eq!(search.selected(),Some("2"));assert_eq!(search.len(),1);
        search.refresh(&s,Some(("9",1)),true,"Projeto","Ana",true);
        assert_eq!(search.len(),0);
        search.refresh(&s,Some(("9",1)),true,"café","ANA",false);
        assert_eq!(search.selected(),Some("1"));
        search.refresh(&s,Some(("9",1)),true,"cafe","ana",false);
        assert_eq!(search.len(),0,"accent folding is not claimed");
    }
    #[test] fn bounded_unicode_empty_and_content_absent() {
        assert_eq!(limited(&"é".repeat(200),TEXT_LIMIT).chars().count(),TEXT_LIMIT);
        assert_eq!(limited("a\nb\tç",10),"abç");
        let s=state();let mut search=Search::default();
        search.refresh(&s,Some(("9",1)),true,"","",false);assert_eq!(search.len(),0);
        search.refresh(&s,Some(("9",1)),true,"","",true);assert_eq!(search.len(),1);
        assert!(summary_text(&s.messages[1],"Projeto").contains("Projeto"));
        assert!(summary_text(&s.messages[1],"").contains("Projeto"),"author-only search should still preview forwarded content");
    }
    #[test] fn scope_revocation_deletion_and_no_wrong_jump() {
        let mut s=state();let mut search=Search::default();
        search.refresh(&s,Some(("9",4)),true,"","",true);
        search.activate();assert_eq!(search.take_jump(&s,Some(("9",4)),true).as_deref(),Some("2"));
        search.activate();assert!(search.take_jump(&s,Some(("9",5)),true).is_none(),"epoch must be rechecked at activation");
        search.activate();assert!(search.take_jump(&s,Some(("9",4)),false).is_none(),"revocation must be rechecked at activation");
        search.activate();s.messages.pop_back();s.timeline_revision+=1;
        assert!(search.take_jump(&s,Some(("9",4)),true).is_none());
        search.refresh(&s,Some(("9",4)),true,"","",true);
        assert!(search.removed);assert_eq!(search.selected(),None);
        search.refresh(&s,Some(("9",4)),false,"","",true);assert_eq!(search.len(),0);
        search.refresh(&s,Some(("9",0)),true,"","",true);assert_eq!(search.len(),0);
        search.refresh(&s,Some(("9",5)),true,"café","",false);assert_eq!(search.len(),1);
        s.selected_channel="101".into();search.refresh(&s,Some(("9",5)),true,"","",true);
        assert_eq!(search.len(),0);
    }
    #[test] fn selection_uses_ids_and_retention_cap() {
        let mut s=state();s.messages.clear();for id in 0..700 {s.messages.push_back(row(&id.to_string(),"Ana","texto"));}
        let mut search=Search::default();search.refresh(&s,Some(("9",4)),true,"texto","",false);
        assert_eq!(search.len(),512);search.step(-1);assert_eq!(search.selected(),Some("511"));
        search.activate();assert_eq!(search.take_jump(&s,Some(("9",4)),true).as_deref(),Some("511"));
        search.step(1);assert_eq!(search.selected(),Some("0"));
        search.refresh(&s,Some(("9",5)),true,"texto","",false);
        assert_eq!(search.selected(),Some("0"),"a changed epoch starts a new selection");
    }
    #[test] fn pagination_revision_updates_results_without_losing_retained_selection() {
        let mut s=state();let mut search=Search::default();
        search.refresh(&s,Some(("9",4)),true,"projeto","",false);
        assert_eq!(search.selected(),Some("2"));
        s.messages.push_back(row("3","Ana","Outro PROJETO"));s.timeline_revision+=1;
        search.refresh(&s,Some(("9",4)),true,"projeto","",false);
        assert_eq!(search.len(),2);
        assert_eq!(search.selected(),Some("2"));
        search.step(1);assert_eq!(search.selected(),Some("3"));
        s.messages.pop_back();s.timeline_revision+=1;
        search.refresh(&s,Some(("9",4)),true,"projeto","",false);
        assert!(search.removed);assert!(search.selected().is_none());
        search.step(1);assert_eq!(search.selected(),Some("2"));
    }
    #[test] fn filename_terms_combine_with_forwarded_body_and_received_sender() {
        let s=state();let mut search=Search::default();
        search.refresh(&s,Some(("9",3)),true,"projeto doc","bia",true);
        assert_eq!(search.selected(),Some("2"));
        search.refresh(&s,Some(("9",3)),true,"doc","bia",false);
        assert_eq!(search.len(),1);
        assert_eq!(summary_text(&s.messages[1],"doc"),"Anexo: doc");
        search.refresh(&s,Some(("9",3)),true,"projeto inexistente","bia",true);
        assert_eq!(search.len(),0);
    }
    #[test] fn exact_id_jump_keeps_author_and_content_filters_inside_retained_window() {
        let s=state();let mut search=Search::default();
        search.refresh(&s,Some(("9",3)),true,"id:2","bia",false);
        assert_eq!(search.selected(),Some("2"));
        search.activate();
        assert_eq!(search.take_jump(&s,Some(("9",3)),true),Some("2".into()));
        search.refresh(&s,Some(("9",3)),true,"id:2 projeto","bia",false);
        assert_eq!(search.selected(),Some("2"));
        search.refresh(&s,Some(("9",3)),true,"id:2","ana",false);
        assert_eq!(search.len(),0,"author is still a mandatory combined filter");
        search.refresh(&s,Some(("9",3)),true,"id:999999","",false);
        assert_eq!(search.len(),0,"unretained IDs do not trigger server search");
        search.refresh(&s,Some(("9",3)),true,"id:2xxx","",false);
        assert_eq!(search.len(),0,"malformed IDs are not text fallbacks");
    }
    #[test] fn lowercase_expansion_does_not_shift_excerpt_into_wrong_unicode_character() {
        assert_eq!(match_char_offset("İx", "\u{307}"),Some(0),"folded combining mark still belongs to original İ");
        let mut message=row("1","Ana",&format!("{}İ ALVO na sequência", "x".repeat(40)));
        assert!(summary_text(&message,"ALVO").contains("ALVO"));
        let snippet=summary_text(&message,"ALVO");
        assert!(snippet.starts_with('…'));
        assert!(snippet.contains("İ ALVO"),"{snippet}");
        message.content="prefixo Σ e İ sem acidente".into();
        assert!(summary_text(&message,"acidente").contains("acidente"));
    }
    #[test] fn search_snippets_never_expose_hidden_spoiler_even_at_excerpt_boundary() {
        let message=row("3","Ana",&format!("{} ||segredo muito confidencial|| final público", "x".repeat(70)));
        let snippet=summary_text(&message,"segredo");
        assert!(!snippet.contains("segredo"),"{snippet}");
        assert!(snippet.contains("[spoiler oculto]"),"{snippet}");
        let malformed=row("4","Ana","parte pública ||não pode aparecer");
        assert!(!summary_text(&malformed,"não").contains("não pode aparecer"));
    }
    #[test] fn spoiler_attachment_filename_is_hidden_from_search_preview() {
        let mut message=row("4","Ana","");
        message.attachments.push(Attachment{id:"5".into(),filename:"SPOILER_nome_secreto.png".into(),size:1,..Default::default()});
        assert_eq!(summary_text(&message,"nome_secreto"),"(anexo com spoiler oculto)");
        assert!(!matches(&message,"nome_secreto","",false));
        assert!(matches(&message,"id:4","",true),"attachment presence remains a valid filter");
    }
    #[test] fn hidden_spoiler_text_is_not_a_search_oracle() {
        let message=row("5","Ana","normal ||segredo123|| visível");
        assert!(!matches(&message,"segredo123","",false));
        assert!(matches(&message,"visível","",false));
        assert!(summary_text(&message,"id:5").contains("[spoiler oculto]"));
    }
    #[test] fn orphan_snapshot_neither_matches_nor_exposes_forwarded_content() {
        let mut message=row("5","Ana","");
        message.interaction.message_snapshots.push(MessageSnapshot{message:ForwardSnapshot{
            kind:0,content:"conteúdo órfão".into(),timestamp:"2026".into(),edited_timestamp:None,
            attachments:vec![Attachment{id:"a".into(),filename:"segredo.txt".into(),..Default::default()}],embeds:vec![],flags:0
        }});
        assert!(!matches(&message,"órfão","",false));
        assert!(!matches(&message,"segredo.txt","",false));
        assert!(!matches(&message,"","",true));
        assert_eq!(summary_text(&message,"id:5"),"(sem texto recebido)");
    }
}
