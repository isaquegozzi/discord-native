//! Pure, bounded, display-only member metadata cache.
//!
//! This module stores only the nickname and role IDs needed to render guild
//! member rows. It performs no I/O, owns no sockets/devices, and never clones a
//! full [`crate::model::User`]: user profiles live in the separate global
//! social cache. A missing entry never means "not a member"; this cache is a
//! partial display hint and must not be used to infer guild completeness.
//!
//! Two classes of updates are accepted:
//!
//! * **Incremental** (`snapshot == false`) updates come from a single-member
//!   event and are authoritative. Every touched key is recorded in a bounded
//!   fence so a later snapshot cannot resurrect or overwrite it.
//! * **Snapshot** (`snapshot == true`) updates are partial views. They merge
//!   into the cache and never delete unmentioned entries, but they can never
//!   undo a fenced incremental change or removal.
//!
//! Once the fence holds [`MAX_MEMBERS`] distinct keys, every later snapshot is
//! refused until the directory is reset to [`Default`], because new
//! incremental changes could no longer be protected. Incremental updates keep
//! working under the entry bound.
//!
//! Integration assumptions (owned by the wire model, not this module):
//! `VoiceMember` carries `nick_received: bool`, and `VoiceMember::roles` is
//! `crate::access::MemberRoles`. This file is source only and is not compiled
//! in isolation from those definitions.

use crate::{model::VoiceMember, permissions as p};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum aggregate number of member entries across all guilds.
pub const MAX_MEMBERS: usize = 8192;
/// Per-guild maximum. More members can be admitted through later received chunks.
pub const MAX_MEMBERS_PER_GUILD: usize = 512;
/// Fair initial READY admission: 250 guilds can each receive this many members
/// without allowing the earliest guilds to monopolize the aggregate budget.
pub const READY_MEMBERS_PER_GUILD: usize = 32;
/// Maximum aggregate role IDs retained across every stored member.
pub const MAX_ROLE_IDS: usize = 8192;
/// Maximum accepted guild identifier length in bytes.
pub const MAX_GUILD_BYTES: usize = 64;
/// Maximum accepted user identifier length in bytes.
pub const MAX_USER_BYTES: usize = crate::model::MAX_ID_BYTES;

/// A single display entry. No user profile is retained here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Guild nickname, or `None` when unknown or explicitly cleared.
    pub nick: Option<String>,
    /// Bounded role membership. Coverage becomes `Partial` after truncation.
    pub roles: p::MemberRoles,
}

/// Partial, locally observed coverage. No count implies a complete guild roster.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuildCoverage {
    pub retained: usize,
    /// Parsed input discarded before reaching the cache (including READY quotas).
    pub omitted_source: usize,
    pub omitted_per_guild: usize,
    pub omitted_global: usize,
    /// Snapshot-only entries surrendered to give a focused guild capacity.
    pub evicted_for_focus: usize,
    /// Current cache can accept another entry, possibly by replacing an
    /// unfenced snapshot entry of a different guild when explicitly focused.
    pub can_accept_more: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Omissions {
    source: usize,
    local: usize,
    global: usize,
    evicted: usize,
}

/// Bounded, display-only member cache keyed by `(guild_id, user_id)`.
///
/// `entries` and `omitted` are public for read access; mutate the cache only
/// through this type's API so the fence and role budget stay consistent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Directory {
    /// Stored display entries.
    pub entries: BTreeMap<(String, String), Member>,
    /// Aggregate local omissions, including malformed/overlong batches.
    pub omitted: usize,
    /// Keys touched by incremental updates or removals. A snapshot must never
    /// change these. Bounded to [`MAX_MEMBERS`] distinct keys.
    fence: BTreeSet<(String, String)>,
    counts: BTreeMap<String, usize>,
    omissions: BTreeMap<String, Omissions>,
    role_ids: usize,
    focused_guild: Option<String>,
}

impl Directory {
    /// Borrow a stored member, if present.
    pub fn get(&self, guild: &str, user: &str) -> Option<&Member> {
        self.entries.get(&(guild.to_owned(), user.to_owned()))
    }

    pub fn snapshot_allowed(&self, guild: &str, user: &str) -> bool {
        self.fence.len() < MAX_MEMBERS && !self.fence.contains(&(guild.to_owned(), user.to_owned()))
    }
    /// Opt-in cache priority only; this never sends a network request. Received
    /// chunks and incremental events may then replace older snapshot-only rows
    /// in other guilds if the aggregate budget is exhausted.
    pub fn focus_guild(&mut self, guild: Option<&str>) {
        self.focused_guild = guild.filter(|guild| valid_guild(guild)).map(str::to_owned);
    }

    pub fn coverage(&self, guild: &str) -> GuildCoverage {
        let retained = self.counts.get(guild).copied().unwrap_or(0);
        let omitted = self.omissions.get(guild).copied().unwrap_or_default();
        let evictable = self.focused_guild.as_deref() == Some(guild)
            && self.entries.iter().any(|(key, _)| key.0 != guild && !self.fence.contains(key));
        GuildCoverage {
            retained,
            omitted_source: omitted.source,
            omitted_per_guild: omitted.local,
            omitted_global: omitted.global,
            evicted_for_focus: omitted.evicted,
            can_accept_more: retained < MAX_MEMBERS_PER_GUILD
                && (self.entries.len() < MAX_MEMBERS || evictable),
        }
    }

    /// A parser's local omissions are attributed to the originating guild.
    /// The number is observational; it is never loaded from a wire counter.
    pub fn note_source_omissions(&mut self, guild: &str, amount: usize) {
        if amount == 0 { return; }
        self.omitted = self.omitted.saturating_add(amount);
        if let Some(counts) = self.omissions_for(guild) {
            counts.source = counts.source.saturating_add(amount);
        }
    }

    pub fn note_conflict(&mut self, guild: &str) {
        self.omitted = self.omitted.saturating_add(1);
        if let Some(counts) = self.omissions_for(guild) {
            counts.local = counts.local.saturating_add(1);
        }
    }

    fn omissions_for(&mut self, guild: &str) -> Option<&mut Omissions> {
        if !valid_guild(guild) || (!self.omissions.contains_key(guild)
            && self.omissions.len() >= crate::protocol::MAX_GUILDS) { return None; }
        Some(self.omissions.entry(guild.to_owned()).or_default())
    }
    /// Aggregate number of role IDs currently retained across all entries.
    pub fn role_count(&self) -> usize {
        self.role_ids
    }

    /// Insert or update one member from an incremental event (`snapshot:
    /// false`) or a snapshot (`snapshot: true`).
    ///
    /// Returns `true` when the cache accepted the member, which lets the caller
    /// decide whether to hydrate the separate global user cache. Returns
    /// `false` for invalid identities, fenced/sealed snapshot entries, and
    /// entries refused at capacity.
    pub fn upsert(&mut self, guild: &str, member: &VoiceMember, snapshot: bool) -> bool {
        if !valid_guild(guild) {
            return false;
        }
        // A conflicting `user`/`user_id` pair yields `None` and is rejected.
        let Some(user) = member.identity() else {
            return false;
        };
        if !valid_user(user) {
            return false;
        }
        let key = (guild.to_owned(), user.to_owned());

        if snapshot {
            // A full fence means a later incremental change could not be
            // protected, so refuse every snapshot until reset. A fenced key
            // means an incremental change/removal already owns this entry.
            if self.fence.len() >= MAX_MEMBERS || self.fence.contains(&key) {
                return false;
            }
        }

        let replacing = self.entries.contains_key(&key);
        if !replacing {
            if self.counts.get(guild).copied().unwrap_or(0) >= MAX_MEMBERS_PER_GUILD {
                self.omitted = self.omitted.saturating_add(1);
                if let Some(counts) = self.omissions_for(guild) { counts.local = counts.local.saturating_add(1); }
                if !snapshot { self.record(&key); }
                return false;
            }
            if self.entries.len() >= MAX_MEMBERS && !(self.focused_guild.as_deref() == Some(guild)
                && self.evict_snapshot_from_another_guild(guild)) {
                self.omitted = self.omitted.saturating_add(1);
                if let Some(counts) = self.omissions_for(guild) { counts.global = counts.global.saturating_add(1); }
                if !snapshot { self.record(&key); }
                return false;
            }
        }

        if !snapshot {
            self.record(&key);
        }

        // Roles always replace, bounded by the remaining aggregate budget.
        let roles = self.bounded_roles(&key, &member.roles.0);

        // A missing nickname preserves the existing value; an explicit value
        // (including null with `nick_received`) is authoritative.
        let mut nick = if member.nick_received || member.nick.is_some() {
            member.nick.clone()
        } else {
            self.entries.get(&key).and_then(|m| m.nick.clone())
        };
        if let Some(value) = &mut nick {
            crate::model::truncate_utf8(value, crate::model::MAX_NAME_BYTES);
        }

        let previous = self.entries.insert(key, Member { nick, roles });
        self.role_ids = self.role_ids.saturating_sub(previous.as_ref().map_or(0, |m| m.roles.ids().len()));
        self.role_ids += self.entries.get(&(guild.to_owned(), user.to_owned())).map_or(0, |m| m.roles.ids().len());
        if !replacing { *self.counts.entry(guild.to_owned()).or_default() += 1; }
        true
    }

    /// Remove one member and fence the key so snapshots cannot re-add it.
    pub fn remove(&mut self, guild: &str, user: &str) {
        let key = (guild.to_owned(), user.to_owned());
        self.remove_entry(&key);
        if valid_guild(guild) && valid_user(user) {
            self.record(&key);
        }
    }

    /// Remove every entry for a guild and fence the removed keys.
    pub fn remove_guild(&mut self, guild: &str) {
        let keys: Vec<(String, String)> = self
            .entries
            .keys()
            .filter(|(stored, _)| stored == guild)
            .cloned()
            .collect();
        for key in keys {
            self.remove_entry(&key);
            self.record(&key);
        }
        self.omissions.remove(guild);
        if self.focused_guild.as_deref() == Some(guild) { self.focused_guild = None; }
    }

    /// Replace `incoming` with a value that fits the remaining aggregate role
    /// budget, switching to `Coverage::Partial` only when truncation occurs.
    fn bounded_roles(&self, key: &(String, String), incoming: &p::MemberRoles) -> p::MemberRoles {
        let ids = incoming.ids();
        let existing = self.entries.get(key).map_or(0, |m| m.roles.ids().len());
        let other = self.role_count().saturating_sub(existing);
        let budget = MAX_ROLE_IDS.saturating_sub(other);
        if ids.len() <= budget {
            incoming.clone()
        } else {
            p::MemberRoles::new(p::Coverage::Partial, ids.iter().copied().take(budget))
                .unwrap_or_default()
        }
    }

    fn remove_entry(&mut self, key: &(String, String)) -> bool {
        let Some(removed) = self.entries.remove(key) else { return false; };
        self.role_ids = self.role_ids.saturating_sub(removed.roles.ids().len());
        if let Some(count) = self.counts.get_mut(&key.0) {
            *count -= 1;
            if *count == 0 { self.counts.remove(&key.0); }
        }
        true
    }

    /// Evict one non-incremental observation from the largest other guild.
    /// Fenced rows and removals never lose their version protection.
    fn evict_snapshot_from_another_guild(&mut self, focused: &str) -> bool {
        let victim = self.entries.keys()
            .filter(|key| key.0 != focused && !self.fence.contains(*key))
            .max_by_key(|key| (self.counts.get(&key.0).copied().unwrap_or(0), std::cmp::Reverse(&key.0)))
            .cloned();
        let Some(victim) = victim else { return false; };
        self.remove_entry(&victim);
        self.omitted = self.omitted.saturating_add(1);
        if let Some(counts) = self.omissions_for(&victim.0) { counts.evicted = counts.evicted.saturating_add(1); }
        true
    }

    /// Record an incrementally touched key in the bounded fence.
    fn record(&mut self, key: &(String, String)) {
        if self.fence.contains(key) || self.fence.len() >= MAX_MEMBERS {
            return;
        }
        self.fence.insert(key.clone());
    }
}

fn valid_guild(guild: &str) -> bool {
    !guild.is_empty() && guild.len() <= MAX_GUILD_BYTES
}

fn valid_user(user: &str) -> bool {
    !user.is_empty() && user.len() <= MAX_USER_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::MemberRoles;
    use crate::model::User;

    fn member(user: &str) -> VoiceMember {
        VoiceMember {
            user_id: Some(user.to_owned()),
            ..Default::default()
        }
    }

    fn fill_global(dir: &mut Directory, snapshot: bool) {
        for guild in 1..=MAX_MEMBERS / MAX_MEMBERS_PER_GUILD {
            for user in 0..MAX_MEMBERS_PER_GUILD {
                assert!(dir.upsert(&guild.to_string(), &member(&user.to_string()), snapshot));
            }
        }
    }

    fn roles(ids: &[u64]) -> MemberRoles {
        MemberRoles(
            p::MemberRoles::new(
                p::Coverage::Complete,
                ids.iter().map(|&i| p::Id::new(i).unwrap()),
            )
            .unwrap(),
        )
    }

    fn nick(user: &str, value: Option<&str>) -> VoiceMember {
        VoiceMember {
            user_id: Some(user.to_owned()),
            nick: value.map(str::to_owned),
            nick_received: true,
            ..Default::default()
        }
    }

    #[test]
    fn fence_blocks_snapshot_undo_and_readd() {
        let mut dir = Directory::default();

        let mut inc = member("7");
        inc.nick = Some("N".into());
        inc.nick_received = true;
        inc.roles = roles(&[1, 2]);
        assert!(dir.upsert("1", &inc, false));

        // A snapshot must not overwrite a fenced incremental entry.
        let mut snap = member("7");
        snap.nick = Some("OTHER".into());
        snap.nick_received = true;
        snap.roles = roles(&[9]);
        assert!(!dir.upsert("1", &snap, true));

        let got = dir.get("1", "7").expect("entry");
        assert_eq!(got.nick.as_deref(), Some("N"));
        assert_eq!(
            got.roles.ids(),
            [p::Id::new(1).unwrap(), p::Id::new(2).unwrap()].as_slice()
        );

        // A removal is fenced too: a snapshot cannot resurrect the member.
        dir.remove("1", "7");
        assert!(dir.get("1", "7").is_none());
        assert!(!dir.upsert("1", &member("7"), true));
        assert!(dir.get("1", "7").is_none());
    }

    #[test]
    fn fence_capacity_blocks_all_snapshots() {
        let mut dir = Directory::default();
        fill_global(&mut dir, false);
        assert_eq!(dir.entries.len(), MAX_MEMBERS);

        // The fence is full, so every snapshot is refused, even for entries
        // that already exist and for brand-new keys.
        assert!(!dir.upsert("1", &member("0"), true));
        assert!(!dir.upsert("1", &member("fresh"), true));
        assert!(dir.get("1", "fresh").is_none());

        // Incremental updates still work under the entry bound.
        let mut bump = member("0");
        bump.nick = Some("still".into());
        bump.nick_received = true;
        assert!(dir.upsert("1", &bump, false));
        assert_eq!(dir.get("1", "0").unwrap().nick.as_deref(), Some("still"));
    }

    #[test]
    fn snapshot_merges_without_deleting_unmentioned() {
        let mut dir = Directory::default();
        assert!(dir.upsert("1", &member("1"), true));
        assert!(dir.upsert("1", &member("2"), true));
        // Re-applying a subset never deletes the unmentioned member.
        assert!(dir.upsert("1", &member("1"), true));
        assert!(dir.get("1", "2").is_some());
        assert_eq!(dir.entries.len(), 2);
    }

    #[test]
    fn member_cap_replaces_but_never_evicts() {
        let mut dir = Directory::default();
        // Snapshots keep the fence empty, so they are allowed here.
        for i in 0..MAX_MEMBERS_PER_GUILD {
            assert!(dir.upsert("1", &member(&i.to_string()), true));
        }
        assert_eq!(dir.entries.len(), MAX_MEMBERS_PER_GUILD);
        assert_eq!(dir.omitted, 0);

        // A new key is refused at the guild cap, despite abundant global space.
        assert!(!dir.upsert("1", &member("new"), true));
        assert_eq!(dir.entries.len(), MAX_MEMBERS_PER_GUILD);
        assert_eq!(dir.omitted, 1);
        assert_eq!(dir.coverage("1").omitted_per_guild, 1);
        assert_eq!(dir.coverage("1").omitted_global, 0);

        // Replacing an existing key is still allowed.
        let updated = nick("0", Some("X"));
        assert!(dir.upsert("1", &updated, true));
        assert_eq!(dir.get("1", "0").unwrap().nick.as_deref(), Some("X"));
    }

    #[test]
    fn nickname_preserves_missing_and_clears_on_null() {
        let mut dir = Directory::default();
        assert!(dir.upsert("1", &nick("5", Some("A")), false));
        assert_eq!(dir.get("1", "5").unwrap().nick.as_deref(), Some("A"));

        // Missing nick (nick_received == false) preserves the existing value.
        assert!(dir.upsert("1", &member("5"), false));
        assert_eq!(dir.get("1", "5").unwrap().nick.as_deref(), Some("A"));

        // Explicit null (nick_received == true, nick == None) clears it.
        assert!(dir.upsert("1", &nick("5", None), false));
        assert!(dir.get("1", "5").unwrap().nick.is_none());
    }

    #[test]
    fn roles_always_replace_including_clear() {
        let mut dir = Directory::default();
        let mut seeded = member("5");
        seeded.roles = roles(&[1, 2, 3]);
        assert!(dir.upsert("1", &seeded, false));
        assert_eq!(dir.role_count(), 3);

        // An entry with default (empty) roles replaces the stored roles.
        assert!(dir.upsert("1", &member("5"), false));
        assert_eq!(dir.role_count(), 0);
        assert!(dir.get("1", "5").unwrap().roles.ids().is_empty());
    }

    #[test]
    fn roles_aggregate_is_bounded_and_truncates_partial() {
        let mut dir = Directory::default();
        let ids: Vec<u64> = (1..=512).collect();

        // 16 members * 512 roles == MAX_ROLE_IDS exactly.
        for i in 0..16 {
            let mut m = member(&format!("u{i}"));
            m.roles = roles(&ids);
            assert!(dir.upsert("1", &m, false));
        }
        assert_eq!(dir.role_count(), MAX_ROLE_IDS);

        // The next member gets zero remaining budget and is truncated.
        let mut extra = member("overflow");
        extra.roles = roles(&ids);
        assert!(dir.upsert("1", &extra, false));
        let got = dir.get("1", "overflow").unwrap();
        assert!(got.roles.ids().is_empty());
        assert_eq!(got.roles.coverage(), p::Coverage::Partial);
        assert_eq!(dir.role_count(), MAX_ROLE_IDS);
    }

    #[test]
    fn guilds_are_isolated_and_removable() {
        let mut dir = Directory::default();
        assert!(dir.upsert("1", &nick("5", Some("A")), false));
        assert!(dir.upsert("2", &nick("5", Some("B")), false));
        assert_eq!(dir.get("1", "5").unwrap().nick.as_deref(), Some("A"));
        assert_eq!(dir.get("2", "5").unwrap().nick.as_deref(), Some("B"));

        dir.remove("1", "5");
        assert!(dir.get("1", "5").is_none());
        assert!(dir.get("2", "5").is_some());

        dir.remove_guild("2");
        assert!(dir.get("2", "5").is_none());
        assert!(dir.entries.is_empty());
    }

    #[test]
    fn rejects_invalid_identities() {
        let mut dir = Directory::default();

        assert!(!dir.upsert("", &member("1"), false));
        assert!(!dir.upsert("1", &member(""), false));

        let long_user = "u".repeat(MAX_USER_BYTES + 1);
        assert!(!dir.upsert("1", &member(&long_user), false));

        let long_guild = "g".repeat(MAX_GUILD_BYTES + 1);
        assert!(!dir.upsert(&long_guild, &member("1"), false));

        // Conflicting user/user_id is rejected.
        let mut conflict = member("2");
        conflict.user = Some(User {
            id: "3".into(),
            ..Default::default()
        });
        assert!(!dir.upsert("1", &conflict, false));

        // A bare user object with no user_id is accepted.
        let mut only_user = VoiceMember::default();
        only_user.user = Some(User {
            id: "4".into(),
            ..Default::default()
        });
        assert!(dir.upsert("1", &only_user, false));
        assert!(dir.get("1", "4").is_some());
    }

    #[test]
    fn default_reset_clears_fence_and_seal() {
        let mut dir = Directory::default();
        fill_global(&mut dir, false);
        assert!(!dir.upsert("1", &member("fresh"), true));

        dir = Directory::default();
        assert!(dir.upsert("1", &member("fresh"), true));
        assert_eq!(dir.get("1", "fresh").unwrap().nick, None);
    }

    #[test]
    fn global_budget_is_bounded_and_source_omissions_are_scoped() {
        let mut dir = Directory::default();
        fill_global(&mut dir, true);
        assert_eq!(dir.entries.len(), MAX_MEMBERS);
        assert!(!dir.upsert("17", &member("7"), true));
        let capped = dir.coverage("17");
        assert_eq!(capped.omitted_global, 1);
        assert_eq!(capped.omitted_per_guild, 0);
        assert_eq!(dir.coverage("1").omitted_global, 0);
        dir.note_source_omissions("17", 19);
        assert_eq!(dir.coverage("17").omitted_source, 19);
        assert_eq!(dir.coverage("1").omitted_source, 0);
        assert_eq!(dir.omitted, 20);
    }

    #[test]
    fn focusing_guild_reuses_only_unfenced_snapshot_entries() {
        let mut dir = Directory::default();
        fill_global(&mut dir, true);
        // Incremental identity must remain even if its guild supplies victims.
        assert!(dir.upsert("1", &nick("0", Some("protected")), false));
        dir.focus_guild(Some("17"));
        assert!(dir.coverage("17").can_accept_more);
        assert!(dir.upsert("17", &member("9"), true));
        assert_eq!(dir.entries.len(), MAX_MEMBERS);
        assert_eq!(dir.get("1", "0").unwrap().nick.as_deref(), Some("protected"));
        assert_eq!(dir.coverage("17").retained, 1);
        assert_eq!(dir.omitted, 1);
        assert_eq!((1..=16).map(|i|dir.coverage(&i.to_string()).evicted_for_focus).sum::<usize>(),1);
        dir.focus_guild(None);
        assert!(!dir.upsert("18", &member("9"), true));
        assert_eq!(dir.coverage("18").omitted_global, 1);
    }

    #[test]
    fn role_budget_tracks_removals_and_evictions() {
        let mut dir = Directory::default();
        let mut one = member("5");
        one.roles = roles(&[1,2,3]);
        assert!(dir.upsert("1", &one, true));
        assert_eq!(dir.role_count(), 3);
        dir.remove("1", "5");
        assert_eq!(dir.role_count(), 0);
        assert_eq!(dir.coverage("1").retained, 0);
        dir.note_source_omissions("1", 3);
        dir.remove_guild("1");
        assert_eq!(dir.coverage("1").omitted_source, 0);
    }
}
