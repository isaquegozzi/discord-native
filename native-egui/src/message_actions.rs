//! Bounded message interaction metadata and explicit, user-triggered commands.
use serde::{Deserialize, Serialize};

pub const REACTION_LIMIT: usize = 20;

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Emoji {
    #[serde(default, deserialize_with = "crate::model::optional_id")]
    pub id: Option<String>,
    #[serde(default, deserialize_with = "emoji_name")]
    pub name: Option<String>,
    #[serde(default)]
    pub animated: bool,
}
fn emoji_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(d)?;
    if value.as_ref().is_some_and(|s| s.len() > 128 || s.chars().any(char::is_control)) {
        return Err(serde::de::Error::custom("invalid emoji name"));
    }
    Ok(value)
}
impl Emoji {
    pub fn unicode(name: &str) -> Self { Self { name: Some(name.into()), ..Self::default() } }
    pub fn same(&self, other: &Self) -> bool {
        match (&self.id, &other.id) { (Some(a), Some(b)) => a == b, (None, None) => self.name == other.name, _ => false }
    }
    /// This is a single path segment, to be URL-encoded by the REST caller.
    pub fn route_token(&self) -> Option<String> {
        let name = self.name.as_deref()?;
        if name.is_empty() || name.len() > 128 || name.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/'|'\\'|'?'|'#'|'%')) { return None; }
        if let Some(id) = &self.id {
            if id.is_empty() || id.len() > 32 || !id.bytes().all(|b| b.is_ascii_digit()) || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { return None; }
            Some(format!("{name}:{id}"))
        } else {
            // ASCII words are emoji names, not Unicode emoji. Keep punctuation
            // and URLs out of manual reaction requests; existing emoji IDs work.
            if name.is_ascii() { return None; }
            Some(name.into())
        }
    }
    pub fn label(&self) -> &str { self.name.as_deref().unwrap_or("emoji") }
}
impl std::fmt::Debug for Emoji {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Emoji { .. }") }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Reaction {
    pub emoji: Emoji,
    #[serde(default)] pub count: u32,
    #[serde(default)] pub me: bool,
}
pub fn reactions<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Reaction>, D::Error> {
    crate::model::bounded_vec::<D, Reaction, REACTION_LIMIT>(d)
}
pub fn optional_reactions<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<Reaction>>, D::Error> {
    #[derive(Deserialize)] struct List(#[serde(deserialize_with="reactions")] Vec<Reaction>);
    Ok(Option::<List>::deserialize(d)?.map(|x| x.0))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct MessageReference {
    #[serde(default, rename="type")] pub kind: u8,
    #[serde(default, deserialize_with="crate::model::optional_id")] pub message_id: Option<String>,
    #[serde(default, deserialize_with="crate::model::optional_id")] pub channel_id: Option<String>,
    #[serde(default, deserialize_with="crate::model::optional_id")] pub guild_id: Option<String>,
}
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ReplyPreview {
    #[serde(deserialize_with="crate::model::bounded_id")] pub id: String,
    pub author: crate::model::User,
    #[serde(default, deserialize_with="preview_content")] pub content: String,
}
fn preview_content<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let full = crate::model::bounded_content(d)?;
    Ok(full.chars().take(300).collect())
}
impl std::fmt::Debug for ReplyPreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("ReplyPreview { .. }") }
}
fn referenced<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<ReplyPreview>>, D::Error> {
    Ok(Some(Option::<ReplyPreview>::deserialize(d)?))
}
fn entity_presence<'de,D:serde::Deserializer<'de>>(d:D)->Result<bool,D::Error>{
    Ok(Option::<serde::de::IgnoredAny>::deserialize(d)?.is_some())
}
fn is_false(value:&bool)->bool{!*value}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq)]
pub struct MessageSnapshot { pub message:ForwardSnapshot }
fn snapshots<'de,D:serde::Deserializer<'de>>(d:D)->Result<Vec<MessageSnapshot>,D::Error>{
    crate::model::bounded_vec::<D,MessageSnapshot,1>(d)
}
fn mention_users<'de,D:serde::Deserializer<'de>>(d:D)->Result<Vec<crate::model::User>,D::Error>{
    crate::model::bounded_vec::<D,crate::model::User,32>(d)
}
fn mention_roles<'de,D:serde::Deserializer<'de>>(d:D)->Result<Vec<String>,D::Error>{
    #[derive(Deserialize)]
    struct Id(#[serde(deserialize_with="crate::model::bounded_id")] String);
    Ok(crate::model::bounded_vec::<D,Id,32>(d)?.into_iter().map(|id|id.0).collect())
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MessageMeta {
    #[serde(default,rename="type",skip_serializing_if="Option::is_none")] pub forward_kind:Option<u8>,
    #[serde(default,skip_serializing_if="is_false",deserialize_with="entity_presence")] pub poll:bool,
    #[serde(default,skip_serializing_if="is_false",deserialize_with="entity_presence")] pub call:bool,
    #[serde(default,skip_serializing_if="is_false",deserialize_with="entity_presence")] pub activity:bool,
    #[serde(default,skip_serializing_if="Vec::is_empty",deserialize_with="snapshots")] pub message_snapshots:Vec<MessageSnapshot>,
    /// Display identities explicitly supplied alongside this message. A token
    /// containing an ID alone cannot invent a participant's name or role.
    #[serde(default,rename="mentions",skip_serializing_if="Vec::is_empty",deserialize_with="mention_users")]
    pub mention_users:Vec<crate::model::User>,
    #[serde(default,skip_serializing_if="Vec::is_empty",deserialize_with="mention_roles")]
    pub mention_roles:Vec<String>,
    #[serde(default)] pub mention_everyone:bool,
    #[serde(skip)] pub revision: u64,
    #[serde(skip)] pub reaction_revision: u64,
    #[serde(default, skip_serializing_if="Option::is_none", deserialize_with="crate::model::optional_timestamp")]
    pub edited_timestamp: Option<String>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub message_reference: Option<MessageReference>,
    #[serde(default, skip_serializing_if="Option::is_none", deserialize_with="referenced")]
    pub referenced_message: Option<Option<ReplyPreview>>,
    #[serde(default, skip_serializing_if="Vec::is_empty", deserialize_with="reactions")]
    pub reactions: Vec<Reaction>,
}
#[cfg(test)]
mod message_mention_tests {
    #[test]
    fn message_metadata_only_uses_received_bounded_mention_identities() {
        let message:crate::model::Message=serde_json::from_value(serde_json::json!({
            "id":"12","channel_id":"22","author":{"id":"1","username":"author"},
            "content":"oi <@42> <@&77> @everyone",
            "mentions":[{"id":"42","username":"Recebida"}],
            "mention_roles":["77"],"mention_everyone":true
        })).unwrap();
        assert_eq!(message.interaction.mention_users[0].username,"Recebida");
        assert_eq!(message.interaction.mention_roles,vec!["77"]);
        assert!(message.interaction.mention_everyone);
        let absent:crate::model::Message=serde_json::from_value(serde_json::json!({
            "id":"13","channel_id":"22","author":{"id":"1","username":"author"},
            "content":"<@42> @everyone"
        })).unwrap();
        assert!(absent.interaction.mention_users.is_empty());
        assert!(!absent.interaction.mention_everyone);
    }
    #[test]
    fn huge_mention_lists_are_rejected_not_retained() {
        let payload=serde_json::json!({"id":"12","channel_id":"22",
            "author":{"id":"1","username":"author"},"content":"test",
            "mentions":(0..33).map(|id|serde_json::json!({"id":id.to_string(),"username":"x"})).collect::<Vec<_>>()});
        assert!(serde_json::from_value::<crate::model::Message>(payload).is_err());
    }
}
// Local event clocks never change wire-value equality or serialized fixtures.
impl PartialEq for MessageMeta {
    fn eq(&self,other:&Self)->bool {
        self.forward_kind==other.forward_kind&&self.poll==other.poll&&self.call==other.call&&self.activity==other.activity&&self.message_snapshots==other.message_snapshots&&self.mention_users==other.mention_users&&self.mention_roles==other.mention_roles&&self.mention_everyone==other.mention_everyone&&self.edited_timestamp==other.edited_timestamp&&self.message_reference==other.message_reference&&self.referenced_message==other.referenced_message&&self.reactions==other.reactions
    }
}
impl MessageMeta {
    pub fn forwardable(&self)->bool {
        self.forward_kind.is_some_and(forwardable_kind)&&!self.poll&&!self.call&&!self.activity
    }
    pub fn retained_bytes(&self)->usize {
        self.message_snapshots.iter().map(|s|s.message.retained_bytes()).sum::<usize>()+self.edited_timestamp.as_ref().map_or(0,String::len)
            +self.mention_users.iter().map(|u|u.id.len()+u.username.len()+u.global_name.as_ref().map_or(0,String::len)+u.avatar.as_ref().map_or(0,String::len)).sum::<usize>()
            +self.mention_roles.iter().map(String::len).sum::<usize>()
            +self.message_reference.as_ref().map_or(0,|r|[&r.message_id,&r.channel_id,&r.guild_id].into_iter().map(|s|s.as_ref().map_or(0,String::len)).sum::<usize>())
            +self.referenced_message.as_ref().and_then(Option::as_ref).map_or(0,|r|r.id.len()+r.content.len()+r.author.username.len()+r.author.global_name.as_ref().map_or(0,String::len)+r.author.avatar.as_ref().map_or(0,String::len))
            +self.reactions.iter().map(|r|r.emoji.name.as_ref().map_or(0,String::len)+r.emoji.id.as_ref().map_or(0,String::len)).sum::<usize>()
    }
}

#[derive(Clone, PartialEq)]
pub enum MessageAction {
    Reply { message: String, content: String },
    Edit { message: String, content: String },
    Delete { message: String },
    React { message: String, emoji: Emoji, add: bool },
}
impl MessageAction {
    pub fn message_id(&self) -> &str { match self { Self::Reply{message,..}|Self::Edit{message,..}|Self::Delete{message}|Self::React{message,..} => message } }
}
impl std::fmt::Debug for MessageAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(match self { Self::Reply{..}=>"Reply { .. }",Self::Edit{..}=>"Edit { .. }",Self::Delete{..}=>"Delete { .. }",Self::React{..}=>"React { .. }" }) }
}
pub enum MessageActionResult {
    Message(crate::model::Message),
    Deleted,
    Reacted,
}

/// A reply attachment is confined to its current conversation. This is an
/// identifier, not proof that the caller still has read/send/attach permission.
#[derive(Clone, PartialEq, Eq)]
pub struct ReplyAttachmentTarget { pub channel:String, pub message:String }
impl std::fmt::Debug for ReplyAttachmentTarget {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("ReplyAttachmentTarget { .. }")}
}
impl ReplyAttachmentTarget {
    pub fn valid_for(&self,destination:&str)->bool {
        self.channel==destination&&self.channel.parse::<crate::permissions::Id>().is_ok()
            &&self.message.parse::<crate::permissions::Id>().is_ok()
    }
    pub fn accepts(&self,response:&crate::model::Message)->bool {
        self.valid_for(&response.channel_id)&&response.id!=self.message
            &&response.interaction.message_reference.as_ref().is_some_and(|reference|
                reference.kind==0&&reference.message_id.as_deref()==Some(self.message.as_str())
                &&reference.channel_id.as_deref().is_none_or(|id|id==self.channel))
            &&!response.interaction.referenced_message.as_ref().and_then(Option::as_ref)
                .is_some_and(|preview|preview.id!=self.message)
    }
}

/// Server reference for an explicit forward; never a local copy of source text.
#[derive(Clone, PartialEq, Eq)]
pub struct ForwardTarget { pub channel:String, pub message:String }
impl std::fmt::Debug for ForwardTarget {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("ForwardTarget { .. }")}
}
impl ForwardTarget {
    pub fn valid_for(&self,destination:&str)->bool{
        [destination,self.channel.as_str(),self.message.as_str()].iter()
            .all(|id|id.parse::<crate::permissions::Id>().is_ok())
    }
    pub fn accepts(&self,message:&crate::model::Message)->bool{
        message.id!=self.message&&message.interaction.message_reference.as_ref().is_some_and(|reference|
            reference.kind==1&&reference.channel_id.as_deref()==Some(self.channel.as_str())
                &&reference.message_id.as_deref()==Some(self.message.as_str()))
    }
}
/// Explicit wire type is required. Missing type must never imply DEFAULT.
pub fn forwardable_kind(kind:u8)->bool{matches!(kind,0|19|20|23)}

/// A bounded, authorless representation of server-supplied forwarded content.
/// Other optional rich fields remain unavailable until their renderer is added.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct ForwardSnapshot {
    #[serde(rename="type")] pub kind:u8,
    #[serde(deserialize_with="crate::model::bounded_content")] pub content:String,
    #[serde(deserialize_with="crate::model::bounded_timestamp")] pub timestamp:String,
    #[serde(default,deserialize_with="crate::model::optional_timestamp")]
    pub edited_timestamp:Option<String>,
    #[serde(default,deserialize_with="forward_attachments")]
    pub attachments:Vec<crate::model::Attachment>,
    #[serde(default,deserialize_with="crate::message_visual::deserialize_embeds")]
    pub embeds:Vec<crate::message_visual::Embed>,
    #[serde(default)] pub flags:u64,
}
fn forward_attachments<'de,D:serde::Deserializer<'de>>(d:D)->Result<Vec<crate::model::Attachment>,D::Error>{
    crate::model::bounded_vec::<D,crate::model::Attachment,10>(d)
}
impl std::fmt::Debug for ForwardSnapshot {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("ForwardSnapshot { .. }")}
}
/// Keep the immutable snapshot with its receipt; a Message alone loses it.
pub struct ForwardReceipt { pub message:crate::model::Message, pub snapshot:ForwardSnapshot }
impl std::fmt::Debug for ForwardReceipt {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("ForwardReceipt { .. }")}
}

impl ForwardSnapshot {
    pub fn retained_bytes(&self)->usize{
        self.content.len()+self.timestamp.len()+self.edited_timestamp.as_ref().map_or(0,String::len)
            +self.attachments.iter().map(|a|a.id.len()+a.filename.len()+a.url.len()).sum::<usize>()
            +self.embeds.iter().map(crate::message_visual::Embed::retained_bytes).sum::<usize>()
    }
}
