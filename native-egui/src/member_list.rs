//! One bounded list for the channel the user opened. Display metadata only:
//! these rows never grant channel permissions or voice membership.
use crate::{
    model::VoiceMember,
    social::{List, Presence, Status},
};
use serde::Deserialize;
use std::collections::BTreeMap;

pub const ROW_LIMIT: usize = 512;
pub const FIRST_PAGE: u16 = 100;
pub const MAX_PAGE: u16 = 500;

#[derive(Clone, PartialEq, Eq)]
pub struct Subscription {
    pub guild: String,
    pub channel: String,
    pub limit: u16,
}
impl Subscription {
    pub fn valid(&self) -> bool {
        crate::read_state::id(&self.guild).is_some()
            && crate::read_state::id(&self.channel).is_some()
            && (1..=MAX_PAGE).contains(&self.limit)
    }
}
pub fn subscription_payload(
    previous: Option<&Subscription>,
    next: Option<&Subscription>,
) -> serde_json::Value {
    let mut subscriptions = serde_json::Map::new();
    if let Some(previous) = previous {
        subscriptions.insert(previous.guild.clone(), serde_json::json!({"channels":{}}));
    }
    if let Some(next) = next {
        let end = (u32::from(next.limit).div_ceil(100) * 100 - 1).min(u32::from(MAX_PAGE) - 1);
        subscriptions.insert(
            next.guild.clone(),
            serde_json::json!({"activities":true,
            "channels":{next.channel.clone():[[0,end]]}}),
        );
    }
    serde_json::json!({"subscriptions":subscriptions})
}

#[derive(Clone, Deserialize)]
pub struct Group {
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub id: String,
    pub count: u32,
}
#[derive(Clone)]
pub enum Row {
    Group {
        id: String,
    },
    Member {
        member: VoiceMember,
        presence: Option<Presence>,
    },
}
impl<'de> Deserialize<'de> for Row {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            #[serde(default)]
            member: Option<Box<serde_json::value::RawValue>>,
            #[serde(default)]
            group: Option<Group>,
        }
        let wire = Wire::deserialize(d)?;
        match (wire.member, wire.group) {
            (Some(raw), None) => {
                let member: VoiceMember =
                    serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                if member.identity().is_none() {
                    return Err(serde::de::Error::custom("member identity missing"));
                }
                #[derive(Deserialize)]
                struct Metadata {
                    #[serde(default)]
                    presence: Option<Presence>,
                }
                let metadata = serde_json::from_str::<Metadata>(raw.get())
                    .map_err(serde::de::Error::custom)?;
                Ok(Self::Member {
                    member,
                    presence: metadata.presence,
                })
            }
            (None, Some(group)) => Ok(Self::Group { id: group.id }),
            _ => Err(serde::de::Error::custom("ambiguous member list row")),
        }
    }
}
/// A bad row keeps its position instead of shifting subsequent identities.
#[derive(Clone)]
pub struct Slot(pub Option<Row>);
impl<'de> Deserialize<'de> for Slot {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
        Ok(Self(serde_json::from_str(raw.get()).ok()))
    }
}
#[derive(Clone)]
pub enum Operation {
    SYNC {
        range: [u32; 2],
        items: List<Slot, ROW_LIMIT>,
    },
    UPDATE {
        index: u32,
        item: Slot,
    },
    INSERT {
        index: u32,
        item: Slot,
    },
    DELETE {
        index: u32,
    },
    INVALIDATE {
        range: [u32; 2],
    },
    Unknown,
}
impl<'de> Deserialize<'de> for Operation {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Internally tagged serde enums buffer JSON in ContentDeserializer;
        // that loses RawValue support used by the bounded streaming arrays.
        let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
        #[derive(Deserialize)]
        struct Tag {
            #[serde(deserialize_with = "crate::model::bounded_id")]
            op: String,
        }
        #[derive(Deserialize)]
        struct Sync {
            range: [u32; 2],
            items: List<Slot, ROW_LIMIT>,
        }
        #[derive(Deserialize)]
        struct Item {
            index: u32,
            item: Slot,
        }
        #[derive(Deserialize)]
        struct Index {
            index: u32,
        }
        #[derive(Deserialize)]
        struct Range {
            range: [u32; 2],
        }
        let tag: Tag = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
        Ok(match tag.op.as_str() {
            "SYNC" => {
                let s: Sync = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                Self::SYNC {
                    range: s.range,
                    items: s.items,
                }
            }
            "INSERT" | "UPDATE" => {
                let i: Item = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                if tag.op == "INSERT" {
                    Self::INSERT {
                        index: i.index,
                        item: i.item,
                    }
                } else {
                    Self::UPDATE {
                        index: i.index,
                        item: i.item,
                    }
                }
            }
            "DELETE" => {
                let i: Index = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                Self::DELETE { index: i.index }
            }
            "INVALIDATE" => {
                let r: Range = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                Self::INVALIDATE { range: r.range }
            }
            _ => Self::Unknown,
        })
    }
}
#[derive(Clone, Deserialize)]
pub struct Update {
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub guild_id: String,
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub id: String,
    pub member_count: u32,
    pub online_count: u32,
    pub groups: List<Group, ROW_LIMIT>,
    pub ops: List<Operation, 32>,
}
#[derive(Clone, Default)]
pub struct MemberList {
    pub guild: String,
    list_id: String,
    rows: BTreeMap<u32, Row>,
    index: BTreeMap<String, u32>,
    groups: Vec<Group>,
    pub total: u32,
    pub received: bool,
    valid_groups: bool,
}
impl MemberList {
    pub fn clear(&mut self) {
        *self = Self::default();
    }
    pub fn clear_presence(&mut self) {
        self.valid_groups = false;
        for row in self.rows.values_mut() {
            if let Row::Member { presence, .. } = row {
                *presence = None;
            }
        }
    }
    pub fn update_presence(&mut self, presence: &Presence) {
        if presence.guild_id.as_deref() != Some(self.guild.as_str()) {
            return;
        }
        let Some(id) = presence.id() else {
            return;
        };
        if let Some(index) = self.index.get(id) {
            if let Some(Row::Member {
                presence: stored, ..
            }) = self.rows.get_mut(index)
            {
                *stored = Some(presence.clone());
            }
        }
    }
    pub fn status(&self, user: &str) -> Option<Status> {
        let index = *self.index.get(user)?;
        let Row::Member { presence, .. } = self.rows.get(&index)? else {
            return None;
        };
        presence
            .as_ref()
            .filter(|p| {
                p.id() == Some(user) && p.guild_id.as_deref().is_none_or(|g| g == self.guild)
            })
            .map(|p| p.status)
            .or_else(|| self.offline_index(index).then_some(Status::Offline))
    }
    pub fn user(&self, user: &str) -> Option<&crate::model::User> {
        match self.rows.get(self.index.get(user)?)? {
            Row::Member { member, .. } => member.user.as_ref(),
            _ => None,
        }
    }
    pub fn remove_user(&mut self, guild: &str, user: &str) {
        if self.guild == guild {
            self.rows
                .retain(|_, r| !matches!(r,Row::Member{member,..}if member.identity()==Some(user)));
            self.index.remove(user);
        }
    }
    pub fn apply(&mut self, update: Update) {
        if self.guild != update.guild_id || self.list_id != update.id {
            self.clear();
        }
        self.guild = update.guild_id;
        self.list_id = update.id;
        self.total = update.member_count;
        self.received = true;
        self.valid_groups = update.groups.valid
            && update.groups.omitted == 0
            && update.online_count <= update.member_count
            && update
                .groups
                .items
                .iter()
                .map(|g| g.count as u64)
                .sum::<u64>()
                == update.member_count as u64;
        self.groups = update.groups.items;
        if !update.ops.valid || update.ops.omitted > 0 {
            self.rows.clear();
            self.index.clear();
            return;
        }
        for op in update.ops.items {
            match op {
                Operation::SYNC {
                    range: [start, end],
                    items,
                } => {
                    if start > end
                        || !items.valid
                        || items.omitted > 0
                        || items.items.len() as u64 > (end as u64 - start as u64 + 1)
                    {
                        self.rows.clear();
                        continue;
                    }
                    self.rows.retain(|i, _| *i < start || *i > end);
                    for (offset, Slot(row)) in items.items.into_iter().enumerate() {
                        let index = start as u64 + offset as u64;
                        if index < ROW_LIMIT as u64 {
                            if let Some(row) = row {
                                self.rows.insert(index as u32, row);
                            }
                        }
                    }
                }
                Operation::UPDATE {
                    index,
                    item: Slot(row),
                } => {
                    self.rows.remove(&index);
                    if index < ROW_LIMIT as u32 {
                        if let Some(row) = row {
                            self.rows.insert(index, row);
                        }
                    }
                }
                Operation::INSERT {
                    index,
                    item: Slot(row),
                } => {
                    self.rows = std::mem::take(&mut self.rows)
                        .into_iter()
                        .filter_map(|(i, r)| {
                            let next = if i >= index { i.saturating_add(1) } else { i };
                            (next < ROW_LIMIT as u32).then_some((next, r))
                        })
                        .collect();
                    if index < ROW_LIMIT as u32 {
                        if let Some(row) = row {
                            self.rows.insert(index, row);
                        }
                    }
                }
                Operation::DELETE { index } => {
                    self.rows = std::mem::take(&mut self.rows)
                        .into_iter()
                        .filter_map(|(i, r)| {
                            (i != index).then(|| (if i > index { i - 1 } else { i }, r))
                        })
                        .collect();
                }
                Operation::INVALIDATE {
                    range: [start, end],
                } => {
                    if start > end {
                        self.rows.clear();
                    } else {
                        self.rows.retain(|i, _| *i < start || *i > end);
                    }
                }
                Operation::Unknown => self.rows.clear(),
            }
        }
        self.index.clear();
        let mut duplicates = std::collections::BTreeSet::new();
        for (index, row) in &self.rows {
            if let Row::Member { member, .. } = row {
                if let Some(id) = member.identity() {
                    if self.index.insert(id.to_owned(), *index).is_some() {
                        duplicates.insert(id.to_owned());
                    }
                }
            }
        }
        for duplicate in duplicates {
            self.index.remove(&duplicate);
        }
    }
    pub fn members(&self) -> impl Iterator<Item = (&VoiceMember, Option<Presence>)> {
        self.rows.iter().filter_map(|(index, row)| {
            let Row::Member { member, presence } = row else {
                return None;
            };
            let id = member.identity()?;
            let mut presence = presence.clone().filter(|p| {
                p.id() == Some(id) && p.guild_id.as_deref().is_none_or(|g| g == self.guild)
            });
            // Missing presence is offline only inside an explicit offline
            // group with an intact, server-supplied group index.
            if presence.is_none() && self.offline_index(*index) {
                presence = Some(Presence {
                    user_id: Some(id.to_owned()),
                    status: Status::Offline,
                    ..Default::default()
                });
            }
            if let Some(p) = &mut presence {
                p.guild_id = Some(self.guild.clone());
            }
            Some((member, presence))
        })
    }
    fn offline_index(&self, index: u32) -> bool {
        if !self.valid_groups {
            return false;
        }
        let mut start = 0u64;
        for g in &self.groups {
            if let Some(row) = self.rows.get(&(start as u32)) {
                if !matches!(row,Row::Group{id} if id==&g.id) {
                    return false;
                }
            }
            let end = start + 1 + g.count as u64;
            if index as u64 > start && (index as u64) < end {
                return g.id == "offline";
            }
            start = end;
        }
        false
    }
    pub fn ids(&self) -> Vec<&str> {
        self.rows
            .iter()
            .filter_map(|(index, row)| match row {
                Row::Member { member, .. } => member
                    .identity()
                    .filter(|id| self.index.get(*id) == Some(index)),
                _ => None,
            })
            .collect()
    }
    pub fn complete(&self) -> bool {
        let end = self.total as u64 + self.groups.len() as u64;
        self.received
            && self.valid_groups
            && end <= ROW_LIMIT as u64
            && (0..end as u32).all(|i| self.rows.contains_key(&i))
            && self
                .ids()
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.total as usize
    }
}
