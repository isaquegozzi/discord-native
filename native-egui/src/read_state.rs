//! Independent, receive-only reading metadata. No ACK sender or notification
//! policy. The historical wire evidence is recorded in READ_STATE_REPORT.md.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const ENTRY_LIMIT: usize = 2048;

fn optional_value<'de, D: serde::Deserializer<'de>, T: serde::de::DeserializeOwned>(d: D) -> Result<Option<T>, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    Ok(serde_json::from_str(raw.get()).ok())
}
fn optional_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    Ok(serde_json::from_str::<String>(raw.get()).ok().as_deref().and_then(id))
}
pub fn id(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|c| c.is_ascii_digit()) { return None; }
    raw.parse::<u64>().ok().filter(|n| *n != 0)
}
fn channel_type() -> Option<u8> { Some(0) }

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Entry {
    #[serde(default, deserialize_with = "optional_id")]
    pub id: Option<u64>,
    #[serde(default = "channel_type", deserialize_with = "optional_value")]
    pub read_state_type: Option<u8>,
    #[serde(default, deserialize_with = "optional_id")]
    pub last_message_id: Option<u64>,
    #[serde(default, deserialize_with = "optional_value")]
    pub mention_count: Option<u32>,
}

#[derive(Clone, Default, Serialize)]
pub struct Snapshot {
    pub entries: Vec<Entry>,
    pub partial: Option<bool>,
    #[serde(skip)] pub omitted: usize,
    #[serde(skip)] pub valid: bool,
}
impl<'de> Deserialize<'de> for Snapshot {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            #[serde(default)] entries: crate::social::List<Entry, ENTRY_LIMIT>,
            #[serde(default, deserialize_with = "optional_value")] partial: Option<bool>,
        }
        let w = Wire::deserialize(d)?;
        Ok(Self { entries: w.entries.items, omitted: w.entries.omitted, valid: w.entries.valid, partial: w.partial })
    }
}
/// Optional display metadata cannot make an otherwise valid READY fail.
pub fn snapshot_field<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Snapshot, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    // VERSIONED_READ_STATES is optional. With capabilities=0 the same entries
    // arrive as an array, rather than {entries, partial, version}.
    if raw.get().trim_start().starts_with('[') {
        let list = serde_json::from_str::<crate::social::List<Entry, ENTRY_LIMIT>>(raw.get());
        return Ok(list.map(|entries| Snapshot {
            entries: entries.items, omitted: entries.omitted,
            valid: entries.valid, partial: Some(false),
        }).unwrap_or_default());
    }
    Ok(serde_json::from_str(raw.get()).unwrap_or_default())
}

#[derive(Clone, Default, Deserialize)]
pub struct Ack {
    #[serde(default, deserialize_with = "optional_id")] pub channel_id: Option<u64>,
    #[serde(default, deserialize_with = "optional_id")] pub message_id: Option<u64>,
    #[serde(default, deserialize_with = "optional_value")] pub mention_count: Option<u32>,
    #[serde(default, deserialize_with = "optional_value")] pub manual: Option<bool>,
}

#[derive(Clone,Deserialize)]
pub struct MentionRole(#[serde(deserialize_with="crate::model::bounded_id")] pub String);
#[derive(Clone,Deserialize)]
pub struct Notice {
    #[serde(deserialize_with="crate::model::bounded_id")] pub id:String,
    #[serde(deserialize_with="crate::model::bounded_id")] pub channel_id:String,
    pub author:crate::social::PresenceUser,
    #[serde(default)] pub mentions:crate::social::List<crate::social::PresenceUser,128>,
    #[serde(default)] pub mention_roles:crate::social::List<MentionRole,128>,
    #[serde(default)] pub mention_everyone:bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Received {
    pub cursor: Option<u64>,
    pub mentions: Option<u32>,
}
impl Received {
    pub fn activity_after(self, latest: Option<&str>) -> bool {
        self.cursor.zip(latest.and_then(id)).is_some_and(|(read, latest)| latest > read)
    }
}

/// Scope is the current ordered Gateway stream. READY always replaces even for
/// the same account. Reconnect discards observations; RESUMED cannot restore them.
#[derive(Clone, Default)]
pub struct ReadState {
    entries: BTreeMap<u64, Received>,
    observed:BTreeMap<u64,u64>,
    // A deleted or access-revoked channel cannot be reintroduced by a queued
    // ACK on the same stream. Fresh READY is the only way to lift this fence.
    blocked: BTreeSet<u64>,
    account: Option<u64>,
    receiving: bool,
    pub partial: bool,
}
impl ReadState {
    pub fn reset(&mut self, account: &str, snapshot: Snapshot) {
        *self = Self { account: id(account), receiving: id(account).is_some(), partial: true, ..Default::default() };
        if !snapshot.valid || self.account.is_none() { return; }
        // A complete snapshot still has no authority over absent channels.
        self.partial = snapshot.partial != Some(false) || snapshot.omitted > 0;
        let mut duplicates = BTreeSet::new();
        for e in snapshot.entries.into_iter().take(ENTRY_LIMIT) {
            let Some(channel) = e.id else { self.partial = true; continue; };
            // Other state types have different fields and are never channels.
            if e.read_state_type != Some(0) { continue; }
            if self.entries.contains_key(&channel) || duplicates.contains(&channel) {
                self.entries.remove(&channel); duplicates.insert(channel); self.partial = true; continue;
            }
            self.entries.insert(channel, Received { cursor: e.last_message_id, mentions: e.mention_count });
        }
        // With discarded rows, a conflicting duplicate may be outside retention.
        if snapshot.omitted > 0 { self.entries.clear(); }
    }
    pub fn get(&self, account: &str, channel: &str) -> Received {
        if !self.receiving || id(account) != self.account { return Received::default(); }
        id(channel).and_then(|id| self.entries.get(&id).copied()).unwrap_or_default()
    }
    pub fn ack(&mut self, account: &str, update: Ack) {
        if !self.receiving || self.account.is_none() || id(account) != self.account { return; }
        let Some(channel) = update.channel_id else { self.invalidate(); return; };
        if self.blocked.contains(&channel) { return; }
        if !self.entries.contains_key(&channel) && self.entries.len() == ENTRY_LIMIT { self.partial = true; return; }
        // Gateway sequence provides replay deduplication. No undocumented
        // version ordering is invented. Manual ACK may move a cursor backwards.
        self.entries.insert(channel, Received { cursor: update.message_id, mentions: update.mention_count });
    }
    /// Advance a known received count with a newly delivered message. Unknown
    /// historical totals stay unknown; content text is never searched for pings.
    pub fn notice(&mut self,account:&str,channel:&str,message:&str,badge:bool,baseline:Option<&str>){
        if !self.receiving||id(account)!=self.account{return;}
        let (Some(channel),Some(message))=(id(channel),id(message))else{return;};
        if self.blocked.contains(&channel){return;}
        let received=self.entries.get(&channel).copied().unwrap_or_default();
        let previous=self.observed.get(&channel).copied().or_else(||baseline.and_then(id)).unwrap_or(0);
        if message<=previous||received.cursor.is_some_and(|cursor|message<=cursor){return;}
        if self.observed.len()<ENTRY_LIMIT||self.observed.contains_key(&channel){self.observed.insert(channel,message);}
        else{return;}
        if badge {if let Some(entry)=self.entries.get_mut(&channel){entry.mentions=entry.mentions.map(|n|n.saturating_add(1));}}
    }
    pub fn invalidate(&mut self) { self.entries.clear(); self.observed.clear(); self.partial = true; }
    pub fn reconnect(&mut self) { self.invalidate(); self.receiving = false; }
    pub fn resumed(&mut self) { self.receiving = self.account.is_some(); }
    pub fn remove(&mut self, channel: &str) {
        if let Some(channel) = id(channel) {
            self.entries.remove(&channel);
            if self.blocked.len() >= ENTRY_LIMIT && !self.blocked.contains(&channel) {
                // More revocations than our retention budget: discard all
                // reads and wait for another READY rather than forget fences.
                self.invalidate();
                self.receiving = false;
                return;
            }
            self.blocked.insert(channel);
        }
    }
    pub fn retain(&mut self, mut keep: impl FnMut(u64) -> bool) { self.entries.retain(|id, _| keep(*id)); }
    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
}
