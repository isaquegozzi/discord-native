use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct User {
    #[serde(default)]
    pub bot: bool,
    #[serde(deserialize_with = "bounded_id")]
    pub id: String,
    #[serde(deserialize_with = "bounded_username")]
    pub username: String,
    #[serde(default, deserialize_with = "optional_name")]
    pub global_name: Option<String>,
    #[serde(default, deserialize_with = "optional_avatar")]
    pub avatar: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Channel {
    #[serde(deserialize_with = "bounded_id")]
    pub id: String,
    #[serde(default, deserialize_with = "optional_id")]
    pub guild_id: Option<String>,
    #[serde(default)]
    #[serde(deserialize_with = "nullable_name")]
    pub name: String,
    #[serde(default, deserialize_with = "bounded_recipients")]
    pub recipients: Vec<User>,
    #[serde(default,deserialize_with="bounded_recipient_ids")]
    pub recipient_ids:Vec<String>,
    #[serde(default,deserialize_with="optional_id",skip_serializing_if="Option::is_none")]
    pub last_message_id:Option<String>,
    #[serde(rename = "type", default="unknown_channel_kind")]
    pub kind: u8,
    #[serde(default)]
    pub position: i32,
    #[serde(default, deserialize_with = "optional_id")]
    pub parent_id: Option<String>,
    #[serde(default,skip_serializing)]
    pub permission_overwrites: crate::access::Rules,
    #[serde(default,skip_serializing)]
    pub flags: crate::access::Flags,
    #[serde(default, deserialize_with = "optional_topic",skip_serializing_if="Option::is_none")]
    pub topic: Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub rate_limit_per_user: Option<u32>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub bitrate: Option<u32>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub user_limit: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Guild {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub icon: Option<String>,
    /// Optional received guild banner hash. Missing metadata is never inferred.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub banner: Option<String>,
    pub unavailable: bool,
    pub channels: Vec<Channel>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub voice_states: Option<Vec<VoiceState>>,
    #[serde(default, skip_serializing_if="Vec::is_empty")]
    pub members: Vec<VoiceMember>,
    #[serde(skip)] pub presences:Vec<crate::social::Presence>,
    #[serde(skip)] pub omitted_members:usize,
    /// Locally computed display metadata omissions; not supplied by the wire.
    #[serde(default)] pub omitted_voice_metadata:usize,
    /// Locally computed; incoming metadata cannot supply or override this count.
    #[serde(default)]
    pub omitted_channels: usize,
    #[serde(skip)] pub access: crate::access::GuildAccess,
}

fn unknown_channel_kind()->u8 {u8::MAX}

impl<'de> Deserialize<'de> for Guild {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::DeserializeSeed;
        GuildSeed {
            budget: ChannelBudget::default(),
            retain: true,
            members_allowed: true,
        }
        .deserialize(d)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Attachment {
    #[serde(deserialize_with = "bounded_id")]
    pub id: String,
    #[serde(deserialize_with = "bounded_filename")]
    pub filename: String,
    pub size: u64,
    #[serde(default, deserialize_with = "bounded_url")]
    pub url: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Message {
    #[serde(flatten)]
    pub interaction: crate::message_actions::MessageMeta,
    #[serde(deserialize_with = "bounded_id")]
    pub id: String,
    #[serde(deserialize_with = "bounded_id")]
    pub channel_id: String,
    pub author: User,
    #[serde(deserialize_with = "bounded_content")]
    pub content: String,
    #[serde(default, deserialize_with = "bounded_timestamp")]
    pub timestamp: String,
    #[serde(default)] pub pinned:bool,
    #[serde(default, deserialize_with = "bounded_attachments")]
    pub attachments: Vec<Attachment>,
    #[serde(default,skip_serializing_if="Vec::is_empty",deserialize_with="crate::message_visual::deserialize_embeds")]
    pub embeds:Vec<crate::message_visual::Embed>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct VoiceState {
    #[serde(default, deserialize_with="optional_voice_member", skip_serializing_if="Option::is_none")]
    pub member: Option<VoiceMember>,
    #[serde(default, deserialize_with = "optional_id")]
    pub guild_id: Option<String>,
    #[serde(deserialize_with = "bounded_id")]
    pub user_id: String,
    #[serde(deserialize_with = "optional_id")]
    pub channel_id: Option<String>,
    #[serde(default, deserialize_with = "bounded_session")]
    pub session_id: String,
    #[serde(default)]
    pub deaf: bool,
    #[serde(default)]
    pub mute: bool,
    /// Missing optional display metadata stays unknown, rather than claiming
    /// that a participant's microphone/headphones are enabled.
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub self_mute: Option<bool>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub self_deaf: Option<bool>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub suppress: Option<bool>,
}

/// Only bounded display metadata is retained from the optional member object.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct VoiceMember {
    #[serde(skip)] pub nick_received:bool,
    #[serde(default)] pub user: Option<User>,
    #[serde(default,deserialize_with="optional_id",skip_serializing_if="Option::is_none")] pub user_id:Option<String>,
    #[serde(default, deserialize_with="optional_name")] pub nick: Option<String>,
    #[serde(default,skip_serializing)] pub roles:crate::access::MemberRoles,
    #[serde(default,skip_serializing)] pub communication_disabled_until:crate::access::Deadline,
}
impl<'de> Deserialize<'de> for VoiceMember {
    fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error> {
        fn nick<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<Option<String>>,D::Error>{Ok(Some(optional_name(d)?))}
        #[derive(Deserialize)]
        struct Wire {
            #[serde(default)] user:Option<User>,
            #[serde(default,deserialize_with="optional_id")] user_id:Option<String>,
            #[serde(default,deserialize_with="nick")] nick:Option<Option<String>>,
            #[serde(default)] roles:crate::access::MemberRoles,
            #[serde(default)] communication_disabled_until:crate::access::Deadline,
        }
        let w=Wire::deserialize(d)?;
        Ok(Self{nick_received:w.nick.is_some(),nick:w.nick.flatten(),user:w.user,user_id:w.user_id,roles:w.roles,communication_disabled_until:w.communication_disabled_until})
    }
}
impl VoiceMember {
    pub fn identity(&self)->Option<&str>{
        match (self.user.as_ref(),self.user_id.as_deref()) {
            (Some(user),Some(id)) if user.id!=id=>None,
            (Some(user),_)=>Some(&user.id),
            (None,id)=>id,
        }
    }
}
fn optional_voice_member<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<VoiceMember>,D::Error>{
    let mut v=serde_json::Value::deserialize(d)?;
    // Drop authorization before converting Value: the streaming role-list
    // adapter intentionally cannot deserialize through Value/flatten buffers.
    // A voice member still carries useful nick/user when it includes roles.
    if let Some(map)=v.as_object_mut(){map.remove("roles");map.remove("communication_disabled_until");}
    let mut member:Option<VoiceMember>=serde_json::from_value(v).ok();
    if let Some(member)=&mut member {
        // Voice display snapshots must not retain or authorize guild-role data.
        member.roles=Default::default();member.communication_disabled_until=Default::default();
    }
    Ok(member)
}
// Guild snapshots are optional metadata. Bound retained entries and discard
// session IDs; only the paired worker needs a session ID from a fresh dispatch.
struct VoiceSnapshot(Vec<VoiceState>, bool, usize);
impl<'de> Deserialize<'de> for VoiceSnapshot {
    fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error>{
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value=VoiceSnapshot;
            fn expecting(&self,f:&mut std::fmt::Formatter)->std::fmt::Result {f.write_str("bounded voice-state snapshot")}
            fn visit_unit<E:serde::de::Error>(self)->Result<Self::Value,E>{Ok(VoiceSnapshot(Vec::new(),false,1))}
            fn visit_bool<E:serde::de::Error>(self,_:bool)->Result<Self::Value,E>{self.visit_unit()}
            fn visit_i64<E:serde::de::Error>(self,_:i64)->Result<Self::Value,E>{self.visit_unit()}
            fn visit_u64<E:serde::de::Error>(self,_:u64)->Result<Self::Value,E>{self.visit_unit()}
            fn visit_f64<E:serde::de::Error>(self,_:f64)->Result<Self::Value,E>{self.visit_unit()}
            fn visit_str<E:serde::de::Error>(self,_:&str)->Result<Self::Value,E>{self.visit_unit()}
            fn visit_map<A:serde::de::MapAccess<'de>>(self,mut map:A)->Result<Self::Value,A::Error>{
                while map.next_entry::<serde::de::IgnoredAny,serde::de::IgnoredAny>()?.is_some(){}
                Ok(VoiceSnapshot(Vec::new(),false,1))
            }
            fn visit_seq<A:serde::de::SeqAccess<'de>>(self,mut seq:A)->Result<Self::Value,A::Error>{
                let mut out=Vec::new();
                let mut omitted=0usize;
                for _ in 0..64 {
                    let Some(value)=seq.next_element::<Box<serde_json::value::RawValue>>()? else{return Ok(VoiceSnapshot(out,true,omitted));};
                    if let Ok(mut state)=serde_json::from_str::<VoiceState>(value.get()){zeroize::Zeroize::zeroize(&mut state.session_id);state.session_id=String::new();out.push(state);}else{omitted=omitted.saturating_add(1);}
                }
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some(){omitted=omitted.saturating_add(1);}
                Ok(VoiceSnapshot(out,true,omitted))
            }
        }
        d.deserialize_any(Visitor)
    }
}

// Streaming array guards do not trust JSON size hints or retain unknown fields.
pub(crate) fn bounded_vec<'de, D, T, const N: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Items<T, const N: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> serde::de::Visitor<'de> for Items<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bounded array")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while items.len() < N {
                match seq.next_element()? {
                    Some(item) => items.push(item),
                    None => return Ok(items),
                }
            }
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom("collection limit exceeded"));
            }
            Ok(items)
        }
    }
    deserializer.deserialize_seq(Items::<T, N>(std::marker::PhantomData))
}
fn bounded_attachments<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<Attachment>, D::Error> {
    bounded_vec::<D, Attachment, 10>(d)
}

// Display strings keep a UTF-8-safe prefix. Identifiers and content fail closed
// rather than aliasing distinct objects or changing a message's meaning.
pub const MAX_NAME_BYTES: usize = 512;
pub const MAX_ID_BYTES: usize = 64;

pub(crate) fn truncate_utf8(value: &mut String, limit: usize) {
    if value.len() > limit {
        let mut end = limit;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
        // Release the surplus allocation for manually constructed state too.
        value.shrink_to_fit();
    }
}

struct Text<const N: usize, const TRUNCATE: bool>;
impl<'de, const N: usize, const TRUNCATE: bool> serde::de::Visitor<'de> for Text<N, TRUNCATE> {
    type Value = String;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bounded string")
    }
    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<String, E> {
        if value.len() <= N {
            return Ok(value.to_owned());
        }
        if !TRUNCATE {
            return Err(E::custom("string byte limit exceeded"));
        }
        let mut end = N;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        Ok(value[..end].to_owned())
    }
    fn visit_string<E: serde::de::Error>(self, mut value: String) -> Result<String, E> {
        if value.len() > N && !TRUNCATE {
            return Err(E::custom("string byte limit exceeded"));
        }
        truncate_utf8(&mut value, N);
        Ok(value)
    }
}
fn text<'de, D: serde::Deserializer<'de>, const N: usize, const T: bool>(
    d: D,
) -> Result<String, D::Error> {
    d.deserialize_string(Text::<N, T>)
}
macro_rules! string_guard {
    ($name:ident, $limit:expr, $truncate:expr) => {
        pub(crate) fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
            text::<D, $limit, $truncate>(d)
        }
    };
}
string_guard!(bounded_id, MAX_ID_BYTES, false);
string_guard!(bounded_username, 128, true);
string_guard!(bounded_name, MAX_NAME_BYTES, true);
string_guard!(bounded_avatar, 256, false);
string_guard!(bounded_filename, 255, true);
string_guard!(bounded_url, 2048, false);
string_guard!(bounded_timestamp, 64, false);
string_guard!(bounded_topic, 4096, true);
string_guard!(bounded_session, 1024, false);
string_guard!(
    bounded_content,
    { crate::protocol::MAX_CONTENT_BYTES },
    false
);

macro_rules! optional_guard {
    ($name:ident, $guard:literal) => {
        pub(crate) fn $name<'de, D: serde::Deserializer<'de>>(
            d: D,
        ) -> Result<Option<String>, D::Error> {
            #[derive(Deserialize)]
            struct Value(#[serde(deserialize_with = $guard)] String);
            Ok(Option::<Value>::deserialize(d)?.map(|v| v.0))
        }
    };
}
optional_guard!(optional_id, "bounded_id");
optional_guard!(optional_name, "bounded_name");
optional_guard!(optional_avatar, "bounded_avatar");
optional_guard!(optional_content, "bounded_content");
optional_guard!(optional_timestamp, "bounded_timestamp");
optional_guard!(optional_topic, "bounded_topic");
fn nullable_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(optional_name(d)?.unwrap_or_default())
}
fn bounded_recipient_ids<'de,D:serde::Deserializer<'de>>(d:D)->Result<Vec<String>,D::Error>{
    #[derive(Deserialize)]struct Id(#[serde(deserialize_with="bounded_id")]String);
    #[derive(Deserialize)]struct Items(#[serde(deserialize_with="ids")]Vec<Id>);
    fn ids<'de,D:serde::Deserializer<'de>>(d:D)->Result<Vec<Id>,D::Error>{bounded_vec::<D,Id,64>(d)}
    Ok(Option::<Items>::deserialize(d)?.map(|v|v.0.into_iter().map(|id|id.0).collect()).unwrap_or_default())
}
fn bounded_recipients<'de,D:serde::Deserializer<'de>>(d:D)->Result<Vec<User>,D::Error>{
    #[derive(Deserialize)]struct Items(#[serde(deserialize_with="users")]Vec<User>);
    fn users<'de,D:serde::Deserializer<'de>>(d:D)->Result<Vec<User>,D::Error>{bounded_vec::<D,User,64>(d)}
    Ok(Option::<Items>::deserialize(d)?.map(|v|v.0).unwrap_or_default())
}

/// Shared channel budget across a READY's guilds and private channels.
#[derive(Clone, Default)]
pub(crate) struct ChannelBudget(pub std::rc::Rc<std::cell::Cell<usize>>, pub bool, pub crate::access::Budget, pub crate::roster::DisplayBudget);
pub(crate) struct ChannelBatch {
    pub channels: Vec<Channel>,
    pub omitted: usize,
}
pub(crate) struct ChannelsSeed {
    pub budget: ChannelBudget,
    pub retain: bool,
}
impl<'de> serde::de::DeserializeSeed<'de> for ChannelsSeed {
    type Value = ChannelBatch;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        if self.budget.1 {
            d.deserialize_any(self)
        } else {
            d.deserialize_seq(self)
        }
    }
}
impl<'de> serde::de::Visitor<'de> for ChannelsSeed {
    type Value = ChannelBatch;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("channel array")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(ChannelBatch {
            channels: Vec::new(),
            omitted: 0,
        })
    }
    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
        self.visit_unit()
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
        self.visit_unit()
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
        self.visit_unit()
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
        self.visit_unit()
    }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
        self.visit_unit()
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map
            .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
            .is_some()
        {}
        self.visit_unit()
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = ChannelBatch {
            channels: Vec::new(),
            omitted: 0,
        };
        // Validate every essential field even after the retention cap. At
        // most one bounded surplus channel is alive before it is dropped.
        while let Some(channel) = seq.next_element_seed(ChannelItemSeed(self.budget.clone()))? {
            if self.budget.1 && channel.id.is_empty() {
                out.omitted = out.omitted.saturating_add(1);
                continue;
            }
            if self.retain && self.budget.0.get() < crate::protocol::MAX_CHANNELS {
                self.budget.0.set(self.budget.0.get() + 1);
                out.channels.push(channel);
            } else {
                out.omitted = out.omitted.saturating_add(1);
            }
        }
        Ok(out)
    }
}

pub(crate) struct GuildSeed {
    pub budget: ChannelBudget,
    pub retain: bool,
    pub members_allowed: bool,
}
impl<'de> serde::de::DeserializeSeed<'de> for GuildSeed {
    type Value = Guild;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Guild, D::Error> {
        if self.budget.1 {
            d.deserialize_any(self)
        } else {
            d.deserialize_map(self)
        }
    }
}
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum GuildField {
    Id,
    Name,
    Icon,
    Banner,
    Unavailable,
    Channels,
    VoiceStates,
    Members,
    Presences,
    Properties,
    OwnerId,
    Roles,
    #[serde(other)]
    Ignore,
}
impl<'de> serde::de::Visitor<'de> for GuildSeed {
    type Value = Guild;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("guild metadata")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Guild, E> {
        Ok(Guild::default())
    }
    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Guild, E> {
        self.visit_unit()
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Guild, E> {
        self.visit_unit()
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Guild, E> {
        self.visit_unit()
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Guild, E> {
        self.visit_unit()
    }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Guild, E> {
        self.visit_unit()
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Guild, A::Error> {
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        self.visit_unit()
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Guild, A::Error> {
        use serde::de::{Error, IgnoredAny};
        let mut guild = Guild::default();
        let mut seen = [false; 12];
        let mut owner_id=None;
        let mut roles=crate::access::Roles::default();
        while let Some(field) = map.next_key::<GuildField>()? {
            let index = match field {
                GuildField::Id => 0,
                GuildField::Name => 1,
                GuildField::Unavailable => 2,
                GuildField::Channels => 3,
                GuildField::Properties => 4,
                GuildField::Icon => 5,
                GuildField::VoiceStates => 6,
                GuildField::Members => 7,
                GuildField::OwnerId => 8,
                GuildField::Roles => 9,
                GuildField::Presences => 10,
                GuildField::Banner => 11,
                GuildField::Ignore => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            if std::mem::replace(&mut seen[index], true) {
                return Err(A::Error::custom("duplicate guild field"));
            }
            match field {
                GuildField::Id => {
                    #[derive(Deserialize)]
                    struct Id(#[serde(deserialize_with = "bounded_id")] String);
                    guild.id = if self.budget.1 {
                        loose_id(&map.next_value::<serde_json::Value>()?)
                    } else {
                        map.next_value::<Id>()?.0
                    };
                }
                GuildField::Name => {
                    #[derive(Deserialize)]
                    struct Name(#[serde(deserialize_with = "nullable_name")] String);
                    let name = if self.budget.1 {
                        loose_name(&map.next_value::<serde_json::Value>()?, MAX_NAME_BYTES)
                    } else {
                        map.next_value::<Name>()?.0
                    };
                    if !self.budget.1 || !name.is_empty() || guild.name.is_empty() {
                        guild.name = name;
                    }
                }
                GuildField::Icon => {
                    #[derive(Deserialize)]
                    struct Icon(#[serde(deserialize_with = "optional_avatar")] Option<String>);
                    guild.icon = map.next_value::<Icon>()?.0;
                }
                GuildField::Banner => {
                    #[derive(Deserialize)]
                    struct Banner(#[serde(deserialize_with = "optional_avatar")] Option<String>);
                    guild.banner = map.next_value::<Banner>()?.0;
                }
                GuildField::Unavailable => {
                    guild.unavailable = if self.budget.1 {
                        map.next_value::<serde_json::Value>()?
                            .as_bool()
                            .unwrap_or(false)
                    } else {
                        map.next_value()?
                    }
                }
                GuildField::Channels => {
                    let batch = map.next_value_seed(ChannelsSeed {
                        budget: self.budget.clone(),
                        retain: self.retain,
                    })?;
                    if !self.budget.1 || guild.channels.is_empty() {
                        guild.channels = batch.channels;
                        guild.omitted_channels = batch.omitted;
                    } else {
                        self.budget
                            .0
                            .set(self.budget.0.get().saturating_sub(batch.channels.len()));
                    }
                }
                GuildField::VoiceStates => {
                    if self.retain {
                        if let Some(snapshot)=map.next_value::<Option<VoiceSnapshot>>()? {
                            guild.omitted_voice_metadata=guild.omitted_voice_metadata.saturating_add(snapshot.2);
                            guild.voice_states=snapshot.1.then_some(snapshot.0);
                        }
                    }
                    else { map.next_value::<IgnoredAny>()?; }
                }
                GuildField::Members => {
                    if self.retain && self.members_allowed && guild.members.is_empty() {
                        let batch=map.next_value::<crate::social::List<VoiceMember,{crate::roster::MEMBER_BATCH_LIMIT}>>()?;
                        guild.omitted_members=batch.omitted;
                        guild.members=batch.items;
                        for member in &mut guild.members {
                            let mut access=crate::access::Member{roles:std::mem::take(&mut member.roles.0),timeout:member.communication_disabled_until.clone(),confirmed:false};
                            self.budget.2.member(&mut access);member.roles.0=access.roles;
                        }
                        guild.omitted_voice_metadata=guild.omitted_voice_metadata.saturating_add(batch.omitted);
                    }else{map.next_value::<IgnoredAny>()?;}
                }
                GuildField::Presences => {
                    if self.retain {
                        let mut batch=map.next_value::<crate::social::List<crate::social::Presence,{crate::social::SOCIAL_LIMIT}>>()?;
                        self.budget.3.presences(&mut batch);
                        guild.presences=batch.items;
                    } else {map.next_value::<IgnoredAny>()?;}
                }
                GuildField::OwnerId => {
                    let value=map.next_value::<crate::access_wire::BitsWire>()?;
                    owner_id=value.0.and_then(|n|crate::permissions::Id::new(n.bits()).ok());
                }
                GuildField::Roles => {
                    if self.retain {roles=map.next_value()?;self.budget.2.roles(&mut roles);}
                    else{map.next_value::<IgnoredAny>()?;}
                }
                GuildField::Properties => {
                    if self.budget.1 {
                        let properties = map.next_value_seed(GuildSeed {
                            budget: self.budget.clone(),
                            retain: self.retain,
                            members_allowed: self.members_allowed && guild.members.is_empty(),
                        })?;
                        if owner_id.is_none(){owner_id=properties.access.owner_id;}
                        if roles.catalog.is_empty(){roles=properties.access.roles;}
                        if guild.name.is_empty() {
                            guild.name = properties.name;
                        }
                        if guild.icon.is_none() {
                            guild.icon = properties.icon;
                        }
                        if guild.banner.is_none() {
                            guild.banner = properties.banner;
                        }
                        if guild.voice_states.is_none() {guild.voice_states=properties.voice_states;}
                        if guild.members.is_empty(){guild.members=properties.members;guild.omitted_members=properties.omitted_members;}
                        if guild.presences.is_empty(){guild.presences=properties.presences;}
                        guild.omitted_voice_metadata=guild.omitted_voice_metadata.saturating_add(properties.omitted_voice_metadata);
                        if !properties.channels.is_empty() {
                            // Prefer the first present list rather than alias duplicate channels.
                            if guild.channels.is_empty() {
                                guild.channels = properties.channels;
                                guild.omitted_channels = properties.omitted_channels;
                            } else {
                                self.budget.0.set(
                                    self.budget
                                        .0
                                        .get()
                                        .saturating_sub(properties.channels.len()),
                                );
                            }
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                GuildField::Ignore => unreachable!(),
            }
        }
        if !seen[0] && !self.budget.1 {
            return Err(A::Error::missing_field("id"));
        }
        for channel in &mut guild.channels {
            if channel.guild_id.is_none() && !guild.id.is_empty() {
                channel.guild_id = Some(guild.id.clone());
            }
        }
        guild.access.owner_id=owner_id;
        guild.access.roles=roles;
        Ok(guild)
    }
}

fn loose_id(value: &serde_json::Value) -> String {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= MAX_ID_BYTES)
        .unwrap_or("")
        .to_owned()
}
fn loose_name(value: &serde_json::Value, limit: usize) -> String {
    let text = value.as_str().unwrap_or("");
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}
struct ChannelItemSeed(ChannelBudget);
impl<'de> serde::de::DeserializeSeed<'de> for ChannelItemSeed {
    type Value = Channel;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Channel, D::Error> {
        if !self.0.1 {
            let mut channel=Channel::deserialize(d)?;
            self.0.2.overwrites(&mut channel.permission_overwrites);
            return Ok(channel);
        }
        struct V(ChannelBudget);
        impl<'de> serde::de::Visitor<'de> for V {
            type Value=Channel;
            fn expecting(&self,f:&mut std::fmt::Formatter)->std::fmt::Result{f.write_str("channel metadata")}
            fn visit_unit<E:serde::de::Error>(self)->Result<Channel,E>{Ok(Channel{kind:u8::MAX,..Default::default()})}
            fn visit_bool<E:serde::de::Error>(self,_:bool)->Result<Channel,E>{self.visit_unit()}
            fn visit_i64<E:serde::de::Error>(self,_:i64)->Result<Channel,E>{self.visit_unit()}
            fn visit_u64<E:serde::de::Error>(self,_:u64)->Result<Channel,E>{self.visit_unit()}
            fn visit_f64<E:serde::de::Error>(self,_:f64)->Result<Channel,E>{self.visit_unit()}
            fn visit_str<E:serde::de::Error>(self,_:&str)->Result<Channel,E>{self.visit_unit()}
            fn visit_seq<A:serde::de::SeqAccess<'de>>(self,mut seq:A)->Result<Channel,A::Error>{while seq.next_element::<serde::de::IgnoredAny>()?.is_some(){} self.visit_unit()}
            fn visit_map<A:serde::de::MapAccess<'de>>(self,mut map:A)->Result<Channel,A::Error>{
                let mut channel=Channel{kind:u8::MAX,..Default::default()};
                let mut seen=std::collections::BTreeSet::new();
                while let Some(key)=map.next_key::<String>()? {
                    if matches!(key.as_str(),"id"|"guild_id"|"name"|"type"|"position"|"parent_id"|"last_message_id"|"permission_overwrites"|"flags"|"recipients"|"recipient_ids"|"topic"|"rate_limit_per_user"|"bitrate"|"user_limit") {
                        if !seen.insert(key.clone()){return Err(serde::de::Error::custom("duplicate channel field"));}
                    }
                    match key.as_str(){
                        "permission_overwrites"=>{channel.permission_overwrites=map.next_value()?;self.0.2.overwrites(&mut channel.permission_overwrites);},
                        "flags"=>channel.flags=map.next_value()?,
                        "recipients"=>channel.recipients=map.next_value::<crate::social::List<User,64>>()?.items,
                        "recipient_ids"=>channel.recipient_ids=map.next_value::<crate::social::List<crate::access_wire::IdWire,64>>()?.items.into_iter().map(|v|v.0.to_string()).collect(),
                        "id"=>channel.id=loose_id(&map.next_value::<serde_json::Value>()?),
                        "guild_id"|"parent_id"|"last_message_id"=>{
                            let id=loose_id(&map.next_value::<serde_json::Value>()?);
                            let id=if id.is_empty(){None}else{Some(id)};
                            match key.as_str(){"guild_id"=>channel.guild_id=id,"parent_id"=>channel.parent_id=id,_=>channel.last_message_id=id}
                        },
                        "name"=>channel.name=loose_name(&map.next_value::<serde_json::Value>()?,MAX_NAME_BYTES),
                        "type"=>channel.kind=map.next_value::<serde_json::Value>()?.as_u64().and_then(|n|n.try_into().ok()).unwrap_or(u8::MAX),
                        "topic"=>channel.topic=map.next_value::<serde_json::Value>()?.as_str()
                            .map(|s|s.chars().take(1024).collect()),
                        "rate_limit_per_user"=>channel.rate_limit_per_user=map.next_value::<serde_json::Value>()?.as_u64().and_then(|v|u32::try_from(v).ok()).filter(|v|*v<=21600),
                        "bitrate"=>channel.bitrate=map.next_value::<serde_json::Value>()?.as_u64().and_then(|v|u32::try_from(v).ok()),
                        "user_limit"=>channel.user_limit=map.next_value::<serde_json::Value>()?.as_u64().and_then(|v|u32::try_from(v).ok()),
                        "position"=>channel.position=map.next_value::<serde_json::Value>()?.as_i64().and_then(|n|n.try_into().ok()).unwrap_or(0),
                        _=>{map.next_value::<serde::de::IgnoredAny>()?;},
                    }
                }
                Ok(channel)
            }
        }
        let mut channel=d.deserialize_any(V(self.0))?;
        if channel.name.is_empty() && !channel.recipients.is_empty() {
            channel.name = channel
                .recipients
                .iter()
                .map(|u| u.global_name.as_deref().unwrap_or(&u.username))
                .collect::<Vec<_>>()
                .join(", ");
            truncate_utf8(&mut channel.name, MAX_NAME_BYTES);
        }
        Ok(channel)
    }
}

/// Tolerant navigation and independently bounded permission metadata.
pub(crate) fn parse_live_channel(data:&str)->Result<Channel,serde_json::Error>{
    use serde::de::DeserializeSeed;
    let mut d=serde_json::Deserializer::from_str(data);
    let mut budget=ChannelBudget::default();budget.1=true;
    let channel=ChannelItemSeed(budget).deserialize(&mut d)?;d.end()?;
    Ok(channel)
}
