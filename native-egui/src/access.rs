//! Received permission metadata with aggregate admission budgets. No network I/O.
use crate::{
    access_wire::{IdWire, OverwriteWire, RoleWire},
    permissions as p,
    social::List,
};
use serde::{Deserialize, Deserializer};
use std::{cell::Cell, rc::Rc};

pub const ROLE_BUDGET: usize = 8192;
pub const OVERWRITE_BUDGET: usize = 32768;
pub const MEMBER_ROLE_BUDGET: usize = 8192;
#[derive(Clone, Default)]
pub(crate) struct Budget(Rc<Cell<[usize; 3]>>);
impl Budget {
    fn admit(&self, index: usize, n: usize, cap: usize) -> usize {
        let mut used = self.0.get();
        let keep = n.min(cap.saturating_sub(used[index]));
        used[index] += keep;
        self.0.set(used);
        keep
    }
    pub(crate) fn roles(&self, roles: &mut Roles) {
        roles.trim(self.admit(0, roles.catalog.len(), ROLE_BUDGET));
    }
    pub(crate) fn overwrites(&self, rules: &mut Rules) {
        rules.trim(self.admit(1, rules.0.entries().len(), OVERWRITE_BUDGET));
    }
    pub(crate) fn member(&self, member: &mut Member) {
        member.trim(self.admit(2, member.roles.ids().len(), MEMBER_ROLE_BUDGET));
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleDisplay {
    pub id: p::Id, pub name: String, pub color: u32, pub position: i32,
}
impl From<&RoleWire> for RoleDisplay {
    fn from(r:&RoleWire)->Self { Self{id:r.id.0,name:r.name.clone(),color:r.display_color(),position:r.position} }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Roles {
    pub catalog: p::RoleCatalog,
    pub display: std::sync::Arc<[RoleDisplay]>,
}
impl Roles {
    pub fn trim(&mut self, n: usize) {
        if n < self.catalog.len() {
            self.catalog = p::RoleCatalog::new(self.catalog_entries().take(n)).unwrap_or_default();
            self.display=self.display.iter().filter(|r|self.catalog.entries().iter().any(|a|a.id==r.id)).cloned().collect();
        }
    }
    fn catalog_entries(&self) -> impl Iterator<Item = p::Role> + '_ {
        self.catalog.entries().iter().copied()
    }
}
impl<'de> Deserialize<'de> for Roles {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let list = List::<RoleWire, { p::MAX_ROLES }>::deserialize(d)?;
        // Duplicate IDs erase the catalogue; never choose a winner by order.
        if !list.valid || list.omitted > 0 {
            return Ok(Self::default());
        }
        let display=list.items.iter().map(RoleDisplay::from).collect();
        let catalog = p::RoleCatalog::new(list.items.iter().map(|r| p::Role {
            id: r.id.0,
            permissions: r.permissions.0,
        }))
        .unwrap_or_default();
        Ok(Self { display:if catalog.len()==list.items.len(){display}else{Default::default()},catalog })
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules(pub p::Overwrites);
impl Rules {
    pub fn trim(&mut self, n: usize) {
        if n < self.0.entries().len() {
            self.0 = p::Overwrites::new(
                p::Coverage::Partial,
                self.0.entries().iter().take(n).copied(),
            )
            .unwrap_or_default();
        }
    }
}
impl<'de> Deserialize<'de> for Rules {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let list = List::<OverwriteWire, { p::MAX_OVERWRITES }>::deserialize(d)?;
        if !list.valid || list.omitted > 0 {
            return Ok(Self::default());
        }
        let mut complete = true;
        let mut entries = Vec::new();
        for r in list.items {
            if let Ok(target) = p::Target::from_wire(r.kind, r.id.0) {
                entries.push(p::Overwrite {
                    target,
                    allow: r.allow.0,
                    deny: r.deny.0,
                });
            } else {
                complete = false;
            }
        }
        Ok(Self(
            p::Overwrites::new(
                if complete {
                    p::Coverage::Complete
                } else {
                    p::Coverage::Partial
                },
                entries,
            )
            .unwrap_or_default(),
        ))
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberRoles(pub p::MemberRoles);
impl<'de> Deserialize<'de> for MemberRoles {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let list = List::<IdWire, { p::MAX_MEMBER_ROLES }>::deserialize(d)?;
        let complete = list.valid && list.omitted == 0;
        Ok(Self(
            p::MemberRoles::new(
                if complete {
                    p::Coverage::Complete
                } else {
                    p::Coverage::Partial
                },
                list.items.into_iter().map(|r| r.0),
            )
            .unwrap_or_default(),
        ))
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Deadline {
    #[default]
    Unknown,
    Inactive,
    Until(i64),
}
impl Deadline {
    pub fn at(&self, now_ms: i64) -> p::Timeout {
        match *self {
            Self::Unknown => p::Timeout::Unknown,
            Self::Inactive => p::Timeout::Inactive,
            Self::Until(end) if end > now_ms => p::Timeout::Active,
            Self::Until(_) => p::Timeout::Inactive,
        }
    }
}
impl<'de> Deserialize<'de> for Deadline {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Deadline;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("optional timeout timestamp")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Deadline, E> {
                Ok(Deadline::Inactive)
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Deadline, E> {
                Ok(crate::access_time::timestamp_millis(s)
                    .map(Deadline::Until)
                    .unwrap_or_default())
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Deadline, E> {
                Ok(Deadline::Unknown)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Deadline, E> {
                Ok(Deadline::Unknown)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Deadline, E> {
                Ok(Deadline::Unknown)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Deadline, E> {
                Ok(Deadline::Unknown)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Deadline, A::Error> {
                while a.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(Deadline::Unknown)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Deadline, A::Error> {
                while a
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(Deadline::Unknown)
            }
        }
        d.deserialize_any(V)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags(pub Option<u64>);
impl Default for Flags {
    fn default() -> Self {
        Self(Some(0))
    }
}
impl Flags {
    pub fn data(self) -> p::ChannelData {
        match self.0 {
            Some(n) if n & (1 << 17) != 0 => p::ChannelData::Obfuscated,
            Some(_) => p::ChannelData::Full,
            None => p::ChannelData::Unknown,
        }
    }
}
impl<'de> Deserialize<'de> for Flags {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Flags;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("channel flags")
            }
            fn visit_u64<E: serde::de::Error>(self, n: u64) -> Result<Flags, E> {
                Ok(Flags(Some(n)))
            }
            fn visit_i64<E: serde::de::Error>(self, n: i64) -> Result<Flags, E> {
                Ok(Flags(n.try_into().ok()))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Flags, E> {
                Ok(Flags(None))
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Flags, E> {
                Ok(Flags(None))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Flags, E> {
                Ok(Flags(None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Flags, E> {
                Ok(Flags(None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Flags, A::Error> {
                while a.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(Flags(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Flags, A::Error> {
                while a
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(Flags(None))
            }
        }
        d.deserialize_any(V)
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Member {
    pub roles: p::MemberRoles,
    pub timeout: Deadline,
    pub confirmed: bool,
}
impl Member {
    pub fn trim(&mut self, n: usize) {
        if n < self.roles.ids().len() {
            self.roles = p::MemberRoles::new(
                p::Coverage::Partial,
                self.roles.ids().iter().take(n).copied(),
            )
            .unwrap_or_default();
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuildAccess {
    pub owner_id: Option<p::Id>,
    pub roles: Roles,
    pub member: Option<Member>,
}
pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|n| n.as_millis().try_into().ok())
        .unwrap_or(i64::MIN)
}

#[derive(Clone, Deserialize)]
pub struct RoleUpdate {
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub guild_id: String,
    pub role: RoleWire,
}
#[derive(Clone, Deserialize)]
pub struct RoleDelete {
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub guild_id: String,
    pub role_id: IdWire,
}
#[derive(Clone, Deserialize)]
pub struct GuildUpdate {
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub id: String,
    #[serde(default,deserialize_with="present_nullable")]
    pub owner_id: Option<Option<IdWire>>,
    #[serde(default,deserialize_with="crate::model::optional_name")]
    pub name: Option<String>,
    #[serde(default,deserialize_with="present_avatar")]
    pub icon: Option<Option<String>>,
    #[serde(default,deserialize_with="present_avatar")]
    pub banner: Option<Option<String>>,
}

fn present_nullable<'de,D:serde::Deserializer<'de>,T:Deserialize<'de>>(d:D)->Result<Option<Option<T>>,D::Error>{
    Option::<T>::deserialize(d).map(Some)
}
fn present_avatar<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<Option<String>>,D::Error>{
    crate::model::optional_avatar(d).map(Some)
}

/// Application command boundary: a disabled widget is not the authorization gate.
pub fn command_decision(
    state: &crate::state::AppState,
    command: &crate::worker::Command,
) -> p::Decision {
    use crate::worker::Command as C;
    match command {
        C::ForwardTracked{ticket,target,revision} | C::ForwardTrackedReviewed{ticket,target,revision,..}=>{
            if ticket.account!=state.user.id||!state.locally_authenticated||state.permissions_suspended
                ||!target.valid_for(&ticket.channel){return p::Decision::Unknown;}
            let source=state.messages.iter().chain(state.pins.page.items.iter().map(|pin|&pin.message))
                .find(|m|m.channel_id==target.channel&&m.id==target.message);
            if source.is_none_or(|m|m.interaction.revision!=*revision||!m.interaction.forwardable()){
                return p::Decision::Unknown;
            }
            if let C::ForwardTrackedReviewed{expected,..}=command {
                if source.and_then(crate::rest::ForwardExpectation::from_received).as_ref()!=Some(expected){
                    return p::Decision::Unknown;
                }
            }
            let origin=state.channel_permissions(&target.channel).actions;
            let destination=state.channel_permissions(&ticket.channel).actions;
            let gates=[origin.view,origin.read_pins,destination.view,destination.send,destination.attach];
            if gates.contains(&p::Decision::Denied){p::Decision::Denied}
            else if gates.iter().all(|gate|gate.is_allowed()){p::Decision::Allowed}
            else{p::Decision::Unknown}
        },
        C::OpenDmTracked{ticket}=>if ticket.account==state.user.id&&ticket.request!=0&&ticket.epoch!=0
            &&state.locally_authenticated&&!state.permissions_suspended
            &&!state.social.relationships.get(&ticket.recipient).is_some_and(|r|r.kind==2){p::Decision::Allowed}else{p::Decision::Unknown},
        C::FetchTracked{ticket}|C::FetchPinsTracked{ticket,..}=>if ticket.account==state.user.id{
            state.channel_permissions(&ticket.channel).actions.read_pins
        }else{p::Decision::Unknown},
        C::SetPinTracked{ticket,..}=>if ticket.account==state.user.id{
            state.channel_permissions(&ticket.channel).actions.pin_messages
        }else{p::Decision::Unknown},
        C::SendTracked{ticket,..}=>if ticket.account==state.user.id{
            state.channel_permissions(&ticket.channel).actions.send
        }else{p::Decision::Unknown},
        C::UploadTracked{ticket,..}=>{
            if ticket.account!=state.user.id{return p::Decision::Unknown;}
            let a=state.channel_permissions(&ticket.channel).actions;
            if [a.view,a.send,a.attach].contains(&p::Decision::Denied){p::Decision::Denied}
            else if [a.view,a.send,a.attach].iter().all(|p|p.is_allowed()){p::Decision::Allowed}
            else{p::Decision::Unknown}
        },
        C::MessageActionTracked{ticket,action,..}=>{
            if ticket.account!=state.user.id{return p::Decision::Unknown;}
            let a=state.channel_permissions(&ticket.channel).actions;
            if matches!(action,crate::message_actions::MessageAction::Reply{..}){a.send}else{a.view}
        },
        C::ChannelAdmin { account,operation, .. } => if account==&state.user.id {operation.decision(state)}else{p::Decision::Unknown},
        C::ChannelSetting { account,edit, .. } => if account==&state.user.id {edit.decision(state)}else{p::Decision::Unknown},
        C::HistoryPage {account,channel,..} => if account==&state.user.id {state.channel_permissions(channel).actions.read_pins}else{p::Decision::Unknown},
        C::UploadManyCaption{account,channel,reply:Some(target),..} | C::UploadReplyCaption{account,channel,target,..}=>{
            if account!=&state.user.id||!target.valid_for(channel){return p::Decision::Unknown;}
            let a=state.channel_permissions(channel).actions;
            let gates=[a.view,a.read_pins,a.send,a.attach];
            if gates.contains(&p::Decision::Denied){p::Decision::Denied}
            else if gates.iter().all(|gate|gate.is_allowed()){p::Decision::Allowed}
            else{p::Decision::Unknown}
        },
        C::UploadCaption {account,channel,..} | C::UploadManyCaption{account,channel,reply:None,..} => {
            if account!=&state.user.id{return p::Decision::Unknown;}
            let a=state.channel_permissions(channel).actions;
            if [a.view,a.send,a.attach].contains(&p::Decision::Denied){p::Decision::Denied}
            else if [a.view,a.send,a.attach].iter().all(|p|p.is_allowed()){p::Decision::Allowed}
            else{p::Decision::Unknown}
        },
        C::Send { channel, .. } => state.channel_permissions(channel).actions.send,
        C::Upload { channel, .. } => state.channel_permissions(channel).actions.attach,
        C::Fetch(channel) | C::FetchPins { channel, .. } => {
            state.channel_permissions(channel).actions.read_pins
        }
        C::SetPin { channel, .. } => state.channel_permissions(channel).actions.pin_messages,
        C::VoiceJoin { guild, channel, .. } => {
            if !state.guilds.iter().any(|g| {
                &g.id == guild
                    && g.channels
                        .iter()
                        .any(|c| &c.id == channel && c.guild_id.as_ref() == Some(guild))
            }) {
                return p::Decision::Unknown;
            }
            state.channel_permissions(channel).actions.connect
        }
        C::WatchRequest { account, channel, epoch, request }
        | C::ShareRequest { account, channel, epoch, request } => {
            if !state.locally_authenticated || state.permissions_suspended
                || &state.user.id != account || *epoch == 0 || *request == 0
                || !state.voice.as_ref().is_some_and(|voice|
                    voice.channel_id.as_deref() == Some(channel.as_str()))
            {
                p::Decision::Unknown
            } else {
                state.channel_permissions(channel).actions.connect
            }
        }
        C::MessageAction {
            channel, action, ..
        } => {
            let access = state.channel_permissions(channel);
            if matches!(action, crate::message_actions::MessageAction::Reply { .. }) {
                access.actions.send
            } else {
                access.actions.view
            }
        }
        _ => p::Decision::Allowed,
    }
}

pub fn self_member(items: &[crate::model::VoiceMember], user: &str) -> Option<Member> {
    let mut candidates = items.iter().filter(|m| {
        m.user.as_ref().is_some_and(|u| u.id == user) || m.user_id.as_deref() == Some(user)
    });
    let first = candidates.next()?;
    if candidates.next().is_some() || first.identity() != Some(user) {
        return Some(Member::default());
    }
    Some(Member {
        roles: first.roles.0.clone(),
        timeout: first.communication_disabled_until.clone(),
        confirmed: true,
    })
}
