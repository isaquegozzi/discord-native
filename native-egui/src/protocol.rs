//! Independent, bounded subset of the documented Gateway v10 wire format.
//! Sources: https://github.com/discord/discord-api-docs/blob/main/developers/events/gateway-events.mdx
//! Login is a LOCAL mock contract, not a documented Discord account API.
use crate::model::{Attachment, Channel, Guild, Message, User, VoiceState};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use url::Url;

pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_GATEWAY_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_GUILDS: usize = 250;
pub const MAX_CHANNELS: usize = 10_000;
pub const MAX_MESSAGES: usize = 512;
/// Retained message content is bounded in UTF-8 bytes, not Unicode scalars.
pub const MAX_CONTENT_BYTES: usize = 16_384;
pub const EVENT_CAPACITY: usize = 64;

#[derive(Serialize, Deserialize)]
pub struct GatewayEnvelope<T = Value> {
    pub op: u8,
    pub d: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t: Option<String>,
}

impl<T> GatewayEnvelope<T> {
    pub fn command(op: u8, d: T) -> Self {
        Self {
            op,
            d,
            s: None,
            t: None,
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub struct Hello {
    /// Milliseconds, not seconds.
    pub heartbeat_interval: u64,
}

#[derive(Serialize)]
pub struct Identify<'a> {
    pub token: &'a str,
    pub properties: IdentifyProperties,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intents: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<u64>,
    pub compress: bool,
}

#[derive(Serialize)]
pub struct IdentifyProperties {
    pub os: &'static str,
    pub browser: &'static str,
    pub device: &'static str,
}

impl<'a> Identify<'a> {
    pub fn new(token: &'a str, intents: u64) -> Self {
        Self {
            token,
            intents: Some(intents),
            capabilities: None,
            compress: false,
            properties: IdentifyProperties {
                os: std::env::consts::OS,
                browser: "discord_native_egui",
                device: "discord_native_egui",
            },
        }
    }
    /// Minimal manual user-session shape requested by the UI flow. It does
    /// not claim support for unimplemented client capabilities or bot intents.
    pub fn user(token: &'a str) -> Self {
        Self {
            token,
            intents: None,
            capabilities: Some(0),
            compress: false,
            properties: IdentifyProperties {
                os: "Linux",
                browser: "Discord Client",
                device: "",
            },
        }
    }
}

#[derive(Serialize)]
pub struct Resume<'a> {
    pub token: &'a str,
    pub session_id: &'a str,
    pub seq: u64,
}

/// Documented unavailable guilds and observed full guild metadata share one model.
/// Unknown fields are ignored, never persisted as arbitrary account metadata.
pub type ReadyGuild = Guild;

#[derive(Clone, Default, Serialize)]
pub struct Ready {
    pub v: u8,
    pub user: User,
    #[serde(skip)]
    pub read_state: crate::read_state::Snapshot,
    pub guilds: Vec<ReadyGuild>,
    pub private_channels: Vec<Channel>,
    #[serde(flatten)]
    pub social: crate::social::Snapshot,
    pub session_id: String,
    pub resume_gateway_url: String,
    /// Computed locally while parsing; never accepted from the wire.
    #[serde(default)]
    pub omitted_guilds: usize,
    #[serde(default)]
    pub omitted_channels: usize,
}

// A single budget spans guilds and DMs, regardless of JSON field order.
impl<'de> Deserialize<'de> for Ready {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::DeserializeSeed;
        ReadySeed(false).deserialize(d)
    }
}
struct ReadySeed(bool);
impl<'de> serde::de::DeserializeSeed<'de> for ReadySeed {
    type Value = Ready;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Ready, D::Error> {
        use crate::model::{ChannelBudget, ChannelsSeed, GuildSeed};
        use serde::de::{DeserializeSeed, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
        struct GuildBatch {
            guilds: Vec<Guild>,
            omitted_guilds: usize,
            omitted_channels: usize,
        }
        struct Guilds(ChannelBudget);
        impl<'de> Visitor<'de> for Guilds {
            type Value = GuildBatch;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("guild array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = GuildBatch {
                    guilds: Vec::new(),
                    omitted_guilds: 0,
                    omitted_channels: 0,
                };
                loop {
                    let retain = out.guilds.len() < MAX_GUILDS;
                    let Some(guild) = seq.next_element_seed(GuildSeed {
                        budget: self.0.clone(),
                        retain,
                        members_allowed: true,
                    })?
                    else {
                        break;
                    };
                    out.omitted_channels =
                        out.omitted_channels.saturating_add(guild.omitted_channels);
                    if retain && (!self.0.1 || !guild.id.is_empty()) {
                        out.guilds.push(guild);
                    } else {
                        if self.0.1 && guild.id.is_empty() {
                            self.0
                                .0
                                .set(self.0.0.get().saturating_sub(guild.channels.len()));
                            out.omitted_channels =
                                out.omitted_channels.saturating_add(guild.channels.len());
                        }
                        out.omitted_guilds = out.omitted_guilds.saturating_add(1);
                    }
                }
                Ok(out)
            }
        }
        impl<'de> DeserializeSeed<'de> for Guilds {
            type Value = GuildBatch;
            fn deserialize<D: serde::Deserializer<'de>>(
                self,
                d: D,
            ) -> Result<Self::Value, D::Error> {
                d.deserialize_seq(self)
            }
        }
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            V,
            User,
            SessionId,
            ResumeGatewayUrl,
            Guilds,
            PrivateChannels,
            Users, Relationships, Presences, MergedPresences, ReadState, MergedMembers, Sessions,
            #[serde(other)]
            Ignore,
        }
        struct ReadyVisitor(bool);
        impl<'de> Visitor<'de> for ReadyVisitor {
            type Value = Ready;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("READY metadata")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Ready, A::Error> {
                let mut budget = ChannelBudget::default();
                budget.1 = self.0;
                let (mut v, mut user, mut session_id, mut resume_gateway_url) =
                    (None, None, None, None);
                let mut out = Ready::default();
                let mut seen = [false; 13];
                let mut merged=crate::social::MergedPresences::default();
                let mut merged_members=crate::roster::Startup::<crate::model::VoiceMember,{crate::member_directory::MAX_MEMBERS}>::default();
                let mut sessions=crate::social::List::<crate::social::SessionPresence,16>::default();
                while let Some(field) = map.next_key::<Field>()? {
                    let index = match field {
                        Field::V => 0,
                        Field::User => 1,
                        Field::SessionId => 2,
                        Field::ResumeGatewayUrl => 3,
                        Field::Guilds => 4,
                        Field::PrivateChannels => 5,
                        Field::Users=>6, Field::Relationships=>7, Field::Presences=>8, Field::MergedPresences=>9, Field::ReadState=>10, Field::MergedMembers=>11, Field::Sessions=>12,
                        Field::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                            continue;
                        }
                    };
                    if std::mem::replace(&mut seen[index], true) {
                        return Err(A::Error::custom("duplicate READY field"));
                    }
                    match field {
                        Field::V => v = Some(map.next_value()?),
                        Field::User => user = Some(map.next_value()?),
                        Field::SessionId => {
                            #[derive(Deserialize)]
                            struct Session(
                                #[serde(deserialize_with = "crate::model::bounded_session")] String,
                            );
                            session_id = Some(map.next_value::<Session>()?.0);
                        }
                        Field::ResumeGatewayUrl => {
                            #[derive(Deserialize)]
                            struct Url(
                                #[serde(deserialize_with = "crate::model::bounded_url")] String,
                            );
                            resume_gateway_url = Some(map.next_value::<Url>()?.0);
                        }
                        Field::Guilds => {
                            let batch = map.next_value_seed(Guilds(budget.clone()))?;
                            out.guilds = batch.guilds;
                            out.omitted_guilds = batch.omitted_guilds;
                            out.omitted_channels =
                                out.omitted_channels.saturating_add(batch.omitted_channels);
                        }
                        Field::PrivateChannels => {
                            let batch = map.next_value_seed(ChannelsSeed {
                                budget: budget.clone(),
                                retain: true,
                            })?;
                            out.private_channels = batch.channels;
                            out.omitted_channels =
                                out.omitted_channels.saturating_add(batch.omitted);
                        }
                        Field::ReadState => {
                            #[derive(Deserialize)] struct Reading(#[serde(deserialize_with="crate::read_state::snapshot_field")] crate::read_state::Snapshot);
                            out.read_state=map.next_value::<Reading>()?.0;
                        }
                        Field::Users => {
                            let users=map.next_value::<crate::social::List<User,{crate::social::USER_LIMIT}>>()?;
                            out.social.users=users.items;out.social.omitted=out.social.omitted.saturating_add(users.omitted);
                        }
                        Field::Relationships => {
                            if let Some(items)=map.next_value::<Option<crate::social::List<crate::social::Relationship,{crate::social::SOCIAL_LIMIT}>>>()? {
                                if items.valid{out.social.relationships=Some(items.items);}
                                out.social.omitted=out.social.omitted.saturating_add(items.omitted);
                            }
                        }
                        Field::Presences => {
                            let items=map.next_value::<crate::social::List<crate::social::Presence,{crate::social::SOCIAL_LIMIT}>>()?;
                            out.social.complete_friends=items.valid&&items.omitted==0;
                            out.social.presences.extend(items.items);out.social.omitted=out.social.omitted.saturating_add(items.omitted);
                        }
                        Field::MergedPresences => {
                            merged=map.next_value::<crate::social::MergedPresences>()?;
                        }
                        Field::MergedMembers => merged_members=map.next_value()?,
                        Field::Sessions => sessions=map.next_value()?,
                        Field::Ignore => unreachable!(),
                    }
                }
                out.v = v.ok_or_else(|| A::Error::missing_field("v"))?;
                out.user = user.ok_or_else(|| A::Error::missing_field("user"))?;
                out.session_id = session_id.ok_or_else(|| A::Error::missing_field("session_id"))?;
                out.resume_gateway_url = resume_gateway_url
                    .ok_or_else(|| A::Error::missing_field("resume_gateway_url"))?;
                if seen[12] {out.social.own_status=Some(crate::social::session_status(&sessions,Some(&out.session_id)));}
                if seen[9] {
                    out.social.complete_friends=merged.friends.valid&&merged.friends.omitted==0;
                    out.social.omitted=out.social.omitted.saturating_add(merged.friends.omitted).saturating_add(merged.guilds.omitted);
                    out.social.presences.extend(merged.friends.items);
                }
                // Pair only against an intact guild index. A discarded guild
                // makes the remaining positional mapping ambiguous.
                if out.omitted_guilds==0 {
                    if merged.guilds.batches.len()==out.guilds.len() {
                        for (g,batch) in out.guilds.iter_mut().zip(merged.guilds.batches) {
                            if let Some(batch)=batch {for mut p in batch.items {
                                if p.guild_id.as_deref().is_none_or(|id|id==g.id) {p.guild_id=Some(g.id.clone());g.presences.push(p);}
                            }}
                        }
                    }
                    if merged_members.batches.len()==out.guilds.len() {
                        for (g,batch) in out.guilds.iter_mut().zip(merged_members.batches) {
                            if let Some(batch)=batch {g.omitted_members=g.omitted_members.saturating_add(batch.omitted);g.members.extend(batch.items);}
                        }
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_map(ReadyVisitor(self.0))
    }
}

/// Live READY keeps session/user/envelope essentials strict while tolerating
/// individual navigation resources; unknown fields stay streamed/discarded.
pub fn parse_live_ready(data: &str) -> Result<Ready, serde_json::Error> {
    use serde::de::DeserializeSeed;
    let mut deserializer = serde_json::Deserializer::from_str(data);
    let ready = ReadySeed(true).deserialize(&mut deserializer)?;
    deserializer.end()?;
    if ready.user.id.is_empty() || ready.session_id.is_empty() {
        return Err(<serde_json::Error as serde::de::Error>::custom(
            "missing session essentials",
        ));
    }
    Ok(ready)
}

/// Updates are patches; absent content/author must not overwrite cached values.
#[derive(Clone, Deserialize, Serialize)]
pub struct MessageUpdate {
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub id: String,
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub channel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<User>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::model::optional_content"
    )]
    pub content: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::model::optional_timestamp"
    )]
    pub timestamp: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_attachments"
    )]
    pub attachments: Option<Vec<Attachment>>,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="crate::message_visual::optional_embeds")]
    pub embeds:Option<Vec<crate::message_visual::Embed>>,
    #[serde(default,skip_serializing_if="Option::is_none")] pub pinned:Option<bool>,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="crate::model::optional_timestamp")]
    pub edited_timestamp:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="crate::message_actions::optional_reactions")]
    pub reactions:Option<Vec<crate::message_actions::Reaction>>,
}

fn optional_attachments<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<Attachment>>, D::Error> {
    #[derive(Deserialize)]
    struct Attachments(#[serde(deserialize_with = "attachments")] Vec<Attachment>);
    fn attachments<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Attachment>, D::Error> {
        crate::model::bounded_vec::<D, Attachment, 10>(d)
    }
    Ok(Option::<Attachments>::deserialize(d)?.map(|a| a.0))
}

#[derive(Clone, Deserialize)]
pub struct VoiceServerUpdate {
    pub token: String,
    pub guild_id: String,
    pub endpoint: Option<String>,
}

impl fmt::Debug for VoiceServerUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VoiceServerUpdate { token: [REDACTED], .. }")
    }
}

#[derive(Clone, Deserialize)]
pub struct ResourceId {
    #[serde(deserialize_with="crate::model::bounded_id")]pub id:String,
}
#[derive(Clone, Deserialize)]
pub struct ChannelResource {
    #[serde(deserialize_with="crate::model::bounded_id")]pub channel_id:String,
}
#[derive(Clone, Deserialize)]
pub struct MessageDeleted {
    #[serde(deserialize_with="crate::model::bounded_id")]pub id:String,
    #[serde(deserialize_with="crate::model::bounded_id")]pub channel_id:String,
}
#[derive(Clone, Deserialize)]
pub struct MessageReaction {
    #[serde(deserialize_with="crate::model::bounded_id")] pub channel_id:String,
    #[serde(deserialize_with="crate::model::bounded_id")] pub message_id:String,
    #[serde(deserialize_with="crate::model::bounded_id")] pub user_id:String,
    pub emoji:crate::message_actions::Emoji,
    #[serde(default,rename="type")] pub kind:u8,
    #[serde(default)] pub burst:bool,
}
#[derive(Clone, Deserialize)]
pub struct ReactionsCleared {
    #[serde(deserialize_with="crate::model::bounded_id")] pub channel_id:String,
    #[serde(deserialize_with="crate::model::bounded_id")] pub message_id:String,
    #[serde(default)] pub emoji:Option<crate::message_actions::Emoji>,
}
#[derive(Clone)]
pub enum GatewayEvent {
    RosterSupplement(crate::roster::Supplement),
    GuildMembers(crate::roster::GuildMembers),
    MemberList(crate::member_list::Update),
    OwnStatus(crate::social::Status),
    SocialSnapshot(crate::social::Snapshot),
    SocialPartial,
    Relationship(crate::social::Relationship),
    RelationshipRemove(ResourceId),
    Presence(crate::social::Presence),
    ChannelUpsert(Channel),
    ChannelDelete(ResourceId),
    PinsUpdate(ChannelResource),
    MessageDelete(MessageDeleted),
    Ready(Ready),
    ReadAck(crate::read_state::Ack),
    ReadInvalidated,
    MessageNotice(crate::read_state::Notice),
    MessageCreate(Message),
    MessageUpdate(MessageUpdate),
    ReactionAdd(MessageReaction),
    ReactionRemove(MessageReaction),
    ReactionsCleared(ReactionsCleared),
    GuildCreate(Guild),
    AccessInvalidated(Option<String>),
    RoleUpdate(crate::access::RoleUpdate),
    RoleDelete(crate::access::RoleDelete),
    GuildAccessUpdate(crate::access::GuildUpdate),
    GuildMemberRemoved{guild:String,user:String},
    VoiceStateUpdate(VoiceState),
    VoiceServerUpdate(VoiceServerUpdate),
    Resumed,
    HeartbeatAck,
    Reconnecting,
}

// UI diagnostics can name an event without exposing content or session secrets.
impl fmt::Debug for GatewayEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RosterSupplement(_)=>"RosterSupplement { .. }",
            Self::MemberList(_)=>"MemberList { .. }",
            Self::MessageNotice(_)=>"MessageNotice { .. }",
            Self::OwnStatus(_)=>"OwnStatus { .. }",
            Self::GuildMembers(_)=>"GuildMembers { .. }",
            Self::SocialSnapshot(_)=>"SocialSnapshot { .. }",
            Self::SocialPartial=>"SocialPartial",
            Self::Relationship(_)=>"Relationship { .. }",
            Self::RelationshipRemove(_)=>"RelationshipRemove { .. }",
            Self::Presence(_)=>"Presence { .. }",
            Self::ChannelUpsert(_)=>"ChannelUpsert { .. }",
            Self::ChannelDelete(_)=>"ChannelDelete { .. }",
            Self::PinsUpdate(_)=>"PinsUpdate { .. }",
            Self::MessageDelete(_)=>"MessageDelete { .. }",
            Self::ReadAck(_)=>"ReadAck { .. }",
            Self::ReadInvalidated=>"ReadInvalidated",
            Self::Ready(_) => "Ready { .. }",
            Self::MessageCreate(_) => "MessageCreate { .. }",
            Self::MessageUpdate(_) => "MessageUpdate { .. }",
            Self::ReactionAdd(_) => "ReactionAdd { .. }",
            Self::ReactionRemove(_) => "ReactionRemove { .. }",
            Self::ReactionsCleared(_) => "ReactionsCleared { .. }",
            Self::GuildCreate(_) => "GuildCreate { .. }",
            Self::AccessInvalidated(_)=>"AccessInvalidated { .. }",
            Self::RoleUpdate(_)=>"RoleUpdate { .. }",
            Self::RoleDelete(_)=>"RoleDelete { .. }",
            Self::GuildAccessUpdate(_)=>"GuildAccessUpdate { .. }",
            Self::GuildMemberRemoved{..}=>"GuildMemberRemoved { .. }",
            Self::VoiceStateUpdate(_) => "VoiceStateUpdate { .. }",
            Self::VoiceServerUpdate(_) => "VoiceServerUpdate { .. }",
            Self::Resumed => "Resumed",
            Self::HeartbeatAck => "HeartbeatAck",
            Self::Reconnecting => "Reconnecting",
        })
    }
}

pub(crate) fn content_is_bounded(content: &str) -> bool {
    content.len() <= MAX_CONTENT_BYTES
}

/// No DNS names, URL credentials, fragments, alternative numeric IP spellings,
/// redirects or proxy use. This research stage permits only these two literals.
pub(crate) fn loopback_url(raw: &str, scheme: &str) -> Result<Url, ()> {
    if raw.len() > 2048 || raw.trim() != raw || raw.contains('\\') {
        return Err(());
    }
    let tail = raw.strip_prefix(&format!("{scheme}://")).ok_or(())?;
    let authority = tail.split(['/', '?', '#']).next().ok_or(())?;
    let suffix = if let Some(s) = authority.strip_prefix("127.0.0.1") {
        s
    } else if let Some(s) = authority.strip_prefix("[::1]") {
        s
    } else {
        return Err(());
    };
    if !suffix.is_empty() {
        let port = suffix.strip_prefix(':').ok_or(())?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        if port.parse::<u16>().map_err(|_| ())? == 0 {
            return Err(());
        }
    }
    let url = Url::parse(raw).map_err(|_| ())?;
    if url.scheme() != scheme
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(());
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_loopback_only() {
        for good in ["http://127.0.0.1:8080/api/v10", "http://[::1]:8080/"] {
            assert!(loopback_url(good, "http").is_ok());
        }
        for bad in [
            "https://discord.com/api/v10",
            "http://localhost/",
            "http://127.1/",
            "http://2130706433/",
            "http://127.0.0.1.evil/",
            "http://user@127.0.0.1/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1/#secret",
        ] {
            assert!(loopback_url(bad, "http").is_err());
        }
    }

    #[test]
    fn partial_message_update_and_unicode_bound() {
        let patch: MessageUpdate = serde_json::from_str(r#"{"id":"1","channel_id":"2"}"#).unwrap();
        assert!(patch.content.is_none());
        assert!(content_is_bounded(&"é".repeat(MAX_CONTENT_BYTES / 2)));
        assert!(!content_is_bounded(&"é".repeat(MAX_CONTENT_BYTES / 2 + 1)));
    }
}
