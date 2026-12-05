//! Independent bounded display state. Receiving metadata never authorizes voice
//! membership or sends a relationship/DM/presence command.
use crate::model::{Message, User};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SOCIAL_LIMIT: usize = 2048;
pub const USER_LIMIT: usize = 4096;
pub const PIN_LIMIT: usize = 50;

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Relationship {
    #[serde(default, deserialize_with = "crate::model::bounded_id")]
    pub id: String,
    #[serde(rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub user: Option<User>,
    #[serde(default, deserialize_with = "crate::model::optional_name")]
    pub nickname: Option<String>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Online,
    Idle,
    Dnd,
    Offline,
    Invisible,
    #[default]
    #[serde(other)]
    Unknown,
}
impl Status {
    pub fn available(self) -> bool {
        matches!(self, Self::Online | Self::Idle | Self::Dnd)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Online => "Disponível",
            Self::Idle => "Ausente",
            Self::Dnd => "Não perturbar",
            Self::Offline | Self::Invisible => "Offline",
            Self::Unknown => "Presença não recebida",
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct Activity {
    #[serde(default, deserialize_with = "crate::model::bounded_name")]
    pub name: String,
    #[serde(default, deserialize_with = "crate::model::optional_name")]
    pub state: Option<String>,
    #[serde(rename = "type", default)]
    pub kind: u8,
}
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct PresenceUser {
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub id: String,
}
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct Presence {
    #[serde(default,deserialize_with="presence_scope",skip_serializing_if="Option::is_none")]
    pub guild_id:Option<String>,
    #[serde(default)]
    pub user: Option<PresenceUser>,
    #[serde(default, deserialize_with = "crate::model::optional_id")]
    pub user_id: Option<String>,
    #[serde(default)]
    pub status: Status,
    #[serde(default, deserialize_with = "activities")]
    pub activities: Vec<Activity>,
}
fn presence_scope<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<String>,D::Error> {crate::model::bounded_id(d).map(Some)}
impl Presence {
    pub fn id(&self) -> Option<&str> {
        match (
            self.user.as_ref().map(|u| u.id.as_str()),
            self.user_id.as_deref(),
        ) {
            (Some(a), Some(b)) if a != b => None,
            (Some(a), _) | (_, Some(a)) if !a.is_empty() => Some(a),
            _ => None,
        }
    }
    pub fn activity(&self) -> Option<&str> {
        self.activities
            .first()
            .map(|a| {
                if a.kind == 4 {
                    a.state.as_deref().unwrap_or(&a.name)
                } else {
                    &a.name
                }
            })
            .filter(|s| !s.is_empty())
    }
}
fn activities<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Activity>, D::Error> {
    Ok(List::<Activity, 4>::deserialize(d)?.items)
}

/// Arrays are streamed and surplus metadata is discarded rather than retained.
/// The omission count is local, never accepted from the wire.
#[derive(Clone, Debug, PartialEq)]
pub struct List<T, const N: usize> {
    pub items: Vec<T>,
    pub omitted: usize,
    pub valid: bool,
}
impl<T, const N: usize> Default for List<T, N> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            omitted: 0,
            valid: false,
        }
    }
}
impl<'de, T: serde::de::DeserializeOwned, const N: usize> Deserialize<'de> for List<T, N> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const N: usize>(std::marker::PhantomData<T>);
        impl<'de, T: serde::de::DeserializeOwned, const N: usize> serde::de::Visitor<'de> for V<T, N> {
            type Value = List<T, N>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("bounded metadata array")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(List {
                    omitted: 1,
                    ..List::default()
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
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                self.visit_unit()
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = List {
                    valid: true,
                    ..List::default()
                };
                while out.items.len() < N {
                    let Some(raw) = seq.next_element::<Box<serde_json::value::RawValue>>()? else {
                        return Ok(out);
                    };
                    match serde_json::from_str::<T>(raw.get()) {
                        Ok(item) => out.items.push(item),
                        Err(_) => out.omitted = out.omitted.saturating_add(1),
                    }
                }
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    out.omitted = out.omitted.saturating_add(1);
                }
                Ok(out)
            }
        }
        d.deserialize_any(V::<T, N>(std::marker::PhantomData))
    }
}
#[derive(Clone, Default, Serialize)]
pub struct Snapshot {
    #[serde(skip)] pub own_status: Option<Status>,
    #[serde(skip)] pub complete_friends: bool,
    #[serde(skip)] pub presence_reset:bool,
    pub users: Vec<User>,
    pub relationships: Option<Vec<Relationship>>,
    pub presences: Vec<Presence>,
    #[serde(skip)]
    pub omitted: usize,
}
#[derive(Clone, Deserialize, Default)]
pub struct MergedPresences {
    #[serde(default)]
    pub friends: List<Presence, SOCIAL_LIMIT>,
    #[serde(default)]
    pub guilds: crate::roster::Startup<Presence, SOCIAL_LIMIT>,
}

/// Session identifiers are consumed only to choose the received status. They
/// are never stored in application state, logged, or persisted.
#[derive(Deserialize)]
pub struct SessionPresence {
    #[serde(deserialize_with="crate::model::bounded_session")]
    session_id: String,
    #[serde(default)] status: Status,
}
pub fn session_status(sessions: &List<SessionPresence,16>, current: Option<&str>) -> Status {
    if !sessions.valid || sessions.omitted>0 {return Status::Unknown;}
    let overall=sessions.items.iter().filter(|s|s.session_id=="all").collect::<Vec<_>>();
    if overall.len()==1 {return overall[0].status;}
    if !overall.is_empty() {return Status::Unknown;}
    if let Some(current)=current {
        let local=sessions.items.iter().filter(|s|s.session_id==current).collect::<Vec<_>>();
        if local.len()==1 {return local[0].status;}
    }
    if sessions.items.len()==1 {sessions.items[0].status} else {Status::Unknown}
}
#[derive(Deserialize, Default)]
pub struct Supplement {
    #[serde(default)]
    pub merged_presences: MergedPresences,
}

#[derive(Clone, Default)]
pub struct SocialState {
    pub own_status: Status,
    pub users: BTreeMap<String, User>,
    pub relationships: BTreeMap<String, Relationship>,
    pub presences: BTreeMap<String, Presence>,
    pub guild_presences:BTreeMap<(String,String),Presence>,
    presence_updates:std::collections::BTreeSet<(Option<String>,String)>,
    presence_snapshots_blocked:bool,
    pub relationships_received: bool,
    pub omitted: usize,
}
impl SocialState {
    pub fn user(&self, id: &str) -> Option<&User> {
        self.users.get(id)
    }
    pub fn presence(&self, id: &str) -> Status {
        self.presences.get(id).map_or(Status::Unknown, |p| p.status)
    }
    pub fn apply_snapshot(&mut self, snapshot: Snapshot, reset: bool) {
        let mut friend_ids=std::collections::BTreeSet::new();
        let complete_friends=snapshot.complete_friends&&snapshot.presences.iter().all(|p|
            p.guild_id.is_none()&&p.status!=Status::Unknown
            &&p.id().is_some_and(|id|friend_ids.insert(id)));
        drop(friend_ids);
        if reset {
            *self = Self::default();
        }
        if snapshot.presence_reset{self.clear_presences();}
        if let Some(status)=snapshot.own_status {self.own_status=status;}
        self.omitted = self.omitted.saturating_add(snapshot.omitted);
        for user in snapshot.users {
            self.upsert_user(user);
        }
        if let Some(relationships) = snapshot.relationships {
            self.relationships.clear();
            self.relationships_received = true;
            for relationship in relationships {
                self.upsert_relationship(relationship);
            }
        }
        for presence in snapshot.presences {
            self.upsert_presence(presence);
        }
        // READY includes non-offline friends only. Absence has offline meaning
        // only in an explicitly present, valid and untruncated friend snapshot.
        if complete_friends {
            let offline=self.relationships.values().filter(|r|r.kind==1)
                .filter(|r|!self.presences.contains_key(&r.id))
                .map(|r|r.id.clone()).collect::<Vec<_>>();
            for user in offline {self.snapshot_presence(Presence {
                user_id:Some(user),status:Status::Offline,..Default::default()
            });}
        }
    }
    pub fn upsert_user(&mut self, mut user: User) {
        if user.id.is_empty() || user.id.len() > crate::model::MAX_ID_BYTES {
            return;
        }
        if self.users.len() >= USER_LIMIT && !self.users.contains_key(&user.id) {
            self.omitted = self.omitted.saturating_add(1);
            return;
        }
        // ID-only navigation references must not erase a full READY user.
        // A full user (nonempty username) remains authoritative, including nulls.
        if user.username.is_empty() {
            if let Some(previous) = self.users.get(&user.id) {
                user.username = previous.username.clone();
                if user.global_name.is_none() {
                    user.global_name = previous.global_name.clone();
                }
                if user.avatar.is_none() {
                    user.avatar = previous.avatar.clone();
                }
            }
        }
        crate::model::truncate_utf8(&mut user.username, 128);
        if let Some(name) = &mut user.global_name {
            crate::model::truncate_utf8(name, crate::model::MAX_NAME_BYTES);
        }
        user.avatar = user
            .avatar
            .filter(|a| a.len() <= 256 && !a.chars().any(char::is_control));
        self.users.insert(user.id.clone(), user);
    }
    pub fn upsert_relationship(&mut self, mut relationship: Relationship) {
        if relationship.id.is_empty() {
            relationship.id = relationship
                .user
                .as_ref()
                .map(|u| u.id.clone())
                .unwrap_or_default();
        }
        if relationship.id.is_empty()
            || relationship.id.len() > crate::model::MAX_ID_BYTES
            || relationship
                .user
                .as_ref()
                .is_some_and(|u| u.id != relationship.id)
        {
            return;
        }
        if relationship.kind == 0 {
            self.remove_relationship(&relationship.id);
            return;
        }
        if !(1..=4).contains(&relationship.kind) {
            return;
        }
        if self.relationships.len() >= SOCIAL_LIMIT
            && !self.relationships.contains_key(&relationship.id)
        {
            self.omitted = self.omitted.saturating_add(1);
            return;
        }
        if let Some(user) = relationship.user.take() {
            self.upsert_user(user);
        }
        if let Some(nick) = &mut relationship.nickname {
            crate::model::truncate_utf8(nick, crate::model::MAX_NAME_BYTES);
        }
        self.relationships
            .insert(relationship.id.clone(), relationship);
    }
    pub fn remove_relationship(&mut self, id: &str) {
        self.relationships.remove(id);
        self.presences.remove(id);
    }
    pub fn clear_presences(&mut self) {
        self.presences.clear(); self.guild_presences.clear();
        self.presence_updates.clear(); self.presence_snapshots_blocked=true;
    }
    pub fn guild_presence(&self,guild:&str,user:&str)->Status {
        self.guild_presences.get(&(guild.to_owned(),user.to_owned())).map_or(Status::Unknown,|p|p.status)
    }
    pub fn snapshot_presence(&mut self,presence:Presence) {
        let Some(id)=presence.id().filter(|id|!id.is_empty()&&id.len()<=crate::model::MAX_ID_BYTES) else{return;};
        if presence.guild_id.as_ref().is_some_and(|g|g.is_empty()||g.len()>crate::model::MAX_ID_BYTES){return;}
        if self.presence_snapshots_blocked || self.presence_updates.contains(&(presence.guild_id.clone(),id.to_owned())) {return;}
        self.store_presence(presence);
    }
    pub fn upsert_presence(&mut self,presence:Presence) {
        let Some(id)=presence.id().filter(|id|!id.is_empty()&&id.len()<=crate::model::MAX_ID_BYTES) else{return;};
        if presence.guild_id.as_ref().is_some_and(|g|g.is_empty()||g.len()>crate::model::MAX_ID_BYTES){return;}
        if self.presence_updates.len()<SOCIAL_LIMIT {self.presence_updates.insert((presence.guild_id.clone(),id.to_owned()));}
        else {self.presence_snapshots_blocked=true;}
        self.store_presence(presence);
    }
    fn store_presence(&mut self,mut presence:Presence) {
        let Some(id)=presence.id().filter(|id|id.len()<=crate::model::MAX_ID_BYTES).map(str::to_owned) else{return;};
        let guild=presence.guild_id.clone();
        if guild.as_ref().is_some_and(|g|g.is_empty()||g.len()>crate::model::MAX_ID_BYTES){return;}
        let existing=match &guild {Some(g)=>self.guild_presences.contains_key(&(g.clone(),id.clone())),None=>self.presences.contains_key(&id)};
        if !existing && self.presences.len()+self.guild_presences.len()>=SOCIAL_LIMIT && guild.is_none() && self.relationships.contains_key(&id) {
            if let Some(stale)=self.presences.keys().find(|u|!self.relationships.contains_key(*u)).cloned(){self.presences.remove(&stale);}
            else if let Some(stale)=self.guild_presences.keys().next().cloned(){self.guild_presences.remove(&stale);}
        }
        if !existing && self.presences.len()+self.guild_presences.len()>=SOCIAL_LIMIT {
            self.omitted=self.omitted.saturating_add(1);return;
        }
        presence.activities.truncate(4);presence.activities.shrink_to_fit();
        for activity in &mut presence.activities {
            crate::model::truncate_utf8(&mut activity.name,crate::model::MAX_NAME_BYTES);
            if let Some(s)=&mut activity.state{crate::model::truncate_utf8(s,crate::model::MAX_NAME_BYTES);}
        }
        if let Some(g)=guild{self.guild_presences.insert((g,id),presence);}else{self.presences.insert(id,presence);}
    }

}

#[derive(Clone, Deserialize)]
pub struct PinItem {
    #[serde(deserialize_with = "crate::model::bounded_timestamp")]
    pub pinned_at: String,
    pub message: Message,
}
#[derive(Clone, Default, Deserialize)]
pub struct PinPage {
    #[serde(deserialize_with = "pin_items")]
    pub items: Vec<PinItem>,
    pub has_more: bool,
}
fn pin_items<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<PinItem>, D::Error> {
    crate::model::bounded_vec::<D, PinItem, PIN_LIMIT>(d)
}
#[derive(Clone, Default)]
pub struct Pins {
    pub channel: String,
    pub generation: u64,
    pub page: PinPage,
    pub loading: bool,
    pub error: Option<&'static str>,
    pub stale: bool,
    pub change_serial: u64,
    pub requested_serial: u64,
}
impl Pins {
    pub fn clear(&mut self) {
        let generation = self.generation.wrapping_add(1);
        *self = Self {
            generation,
            ..Self::default()
        };
    }
    pub fn mark_stale(&mut self) {
        self.change_serial = self.change_serial.wrapping_add(1);
        self.stale = true;
    }
    pub fn start(&mut self, channel: String) -> u64 {
        self.requested_serial = self.change_serial;
        self.generation = self.generation.wrapping_add(1);
        self.channel = channel;
        self.loading = true;
        self.error = None;
        self.generation
    }
    pub fn finish(
        &mut self,
        channel: &str,
        generation: u64,
        result: Result<PinPage, &'static str>,
    ) {
        if self.channel != channel || self.generation != generation || !self.loading {
            return;
        }
        self.loading = false;
        match result {
            Ok(page) => {
                self.page = page;
                self.error = None;
                self.stale = self.change_serial != self.requested_serial;
            }
            Err(error) => self.error = Some(error),
        }
    }
}

/// Explicit offline workload only. Uses the same bounded state paths as received
/// metadata, and refuses an authenticated state. No sockets or devices.
pub fn load_offline_fixture(state: &mut crate::state::AppState) -> Result<(), &'static str> {
    if state.locally_authenticated {
        return Err("authenticated state is not an offline workload");
    }
    state.social = SocialState::default();
    state.social.relationships_received = true;
    for i in 0..SOCIAL_LIMIT {
        let id = (50_000 + i).to_string();
        state.social.upsert_relationship(Relationship {
            id: id.clone(),
            kind: 1,
            user: Some(User {
                id: id.clone(),
                username: format!("Pessoa sintética {i:04}"),
                ..Default::default()
            }),
            nickname: None,
        });
        state.social.upsert_presence(Presence {
            user_id: Some(id),
            status: match i % 4 {
                0 => Status::Online,
                1 => Status::Idle,
                2 => Status::Dnd,
                _ => Status::Offline,
            },
            activities: vec![Activity {
                name: "Atividade sintética offline".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    let channel = state.selected_channel.clone();
    let generation = state.pins.start(channel.clone());
    let items = state
        .messages
        .iter()
        .filter(|m| m.channel_id == channel)
        .take(PIN_LIMIT)
        .map(|m| {
            let mut message = m.clone();
            message.pinned = true;
            PinItem {
                pinned_at: message.timestamp.clone(),
                message,
            }
        })
        .collect();
    state.pins.finish(
        &channel,
        generation,
        Ok(PinPage {
            items,
            has_more: true,
        }),
    );
    Ok(())
}
