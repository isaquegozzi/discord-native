//! Independent, pure permission arithmetic for bounded guild snapshots.
//!
//! No I/O, account API, clock, role colors/positions, or implicit cache lookups.
//! See PERMISSIONS_CONTRACT.md for coverage, UI gates, and integration limits.

use std::{fmt, ops::BitOr, str::FromStr};

/// Local admission budgets, not advertised Discord service limits.
pub const MAX_ROLES: usize = 512;
pub const MAX_MEMBER_ROLES: usize = 512;
pub const MAX_OVERWRITES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    InvalidDecimal,
    Overflow,
    ZeroId,
    RoleLimit,
    MemberRoleLimit,
    OverwriteLimit,
    DuplicateRole,
    DuplicateMemberRole,
    DuplicateOverwrite,
    UnsupportedOverwriteType,
    ScopeMismatch,
    UnsupportedChannelKind,
    UnavailableChannelData,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never retain or echo the rejected wire value.
        write!(f, "permission input: {self:?}")
    }
}

impl std::error::Error for InputError {}

fn decimal(value: &str) -> Result<u64, InputError> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InputError::InvalidDecimal);
    }
    value.parse().map_err(|_| InputError::Overflow)
}

/// A nonzero u64 identity. No timestamp, ordering, or authorization inference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(u64);

impl Id {
    pub fn new(value: u64) -> Result<Self, InputError> {
        if value == 0 { Err(InputError::ZeroId) } else { Ok(Self(value)) }
    }

    pub const fn get(self) -> u64 { self.0 }
}

impl FromStr for Id {
    type Err = InputError;
    fn from_str(value: &str) -> Result<Self, Self::Err> { Self::new(decimal(value)?) }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
}

/// Lossless within u64, including unnamed high bits; never parse via f64/i32.
/// Values beyond u64 must become unknown at the adapter boundary, not truncate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PermissionBits(u64);

impl PermissionBits {
    pub const NONE: Self = Self(0);
    pub const fn from_bits(bits: u64) -> Self { Self(bits) }
    pub const fn bits(self) -> u64 { self.0 }
    pub const fn contains(self, permission: Permission) -> bool {
        self.0 & permission.bit() != 0
    }
}

impl FromStr for PermissionBits {
    type Err = InputError;
    fn from_str(value: &str) -> Result<Self, Self::Err> { decimal(value).map(Self) }
}

impl fmt::Display for PermissionBits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
}

impl BitOr for PermissionBits {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Permission {
    Administrator = 3,
    ManageChannels = 4,
    ViewChannel = 10,
    SendMessages = 11,
    ManageMessages = 13,
    EmbedLinks = 14,
    AttachFiles = 15,
    ReadMessageHistory = 16,
    Connect = 20,
    ManageThreads = 34,
    SendMessagesInThreads = 38,
    PinMessages = 51,
}

impl Permission {
    pub const fn bit(self) -> u64 { 1u64 << (self as u8) }
    pub const fn mask(self) -> PermissionBits { PermissionBits(self.bit()) }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Denied,
    #[default]
    Unknown,
}

impl Decision {
    /// Only this value may enable a permission-gated UI action.
    pub const fn is_allowed(self) -> bool { matches!(self, Self::Allowed) }

    pub const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::Denied, _) | (_, Self::Denied) => Self::Denied,
            (Self::Allowed, Self::Allowed) => Self::Allowed,
            _ => Self::Unknown,
        }
    }

    pub const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::Allowed, _) | (_, Self::Allowed) => Self::Allowed,
            (Self::Denied, Self::Denied) => Self::Denied,
            _ => Self::Unknown,
        }
    }

    pub const fn inverted(self) -> Self {
        match self {
            Self::Allowed => Self::Denied,
            Self::Denied => Self::Allowed,
            Self::Unknown => Self::Unknown,
        }
    }
}

/// Disjoint per-bit proofs. Neither mask containing a bit means Unknown.
/// The private fields keep impossible (both allowed and denied) states out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Knowledge {
    allowed: u64,
    denied: u64,
}

impl Knowledge {
    pub const UNKNOWN: Self = Self { allowed: 0, denied: 0 };

    pub const fn known(value: PermissionBits) -> Self {
        Self { allowed: value.0, denied: !value.0 }
    }

    fn optional(value: Option<PermissionBits>) -> Self {
        value.map(Self::known).unwrap_or(Self::UNKNOWN)
    }

    pub const fn allowed_bits(self) -> PermissionBits { PermissionBits(self.allowed) }
    pub const fn denied_bits(self) -> PermissionBits { PermissionBits(self.denied) }

    pub const fn decision(self, permission: Permission) -> Decision {
        if self.allowed & permission.bit() != 0 {
            Decision::Allowed
        } else if self.denied & permission.bit() != 0 {
            Decision::Denied
        } else {
            Decision::Unknown
        }
    }

    fn or(self, rhs: Self) -> Self {
        Self { allowed: self.allowed | rhs.allowed, denied: self.denied & rhs.denied }
    }

    fn and(self, rhs: Self) -> Self {
        Self { allowed: self.allowed & rhs.allowed, denied: self.denied | rhs.denied }
    }

    fn inverted(self) -> Self { Self { allowed: self.denied, denied: self.allowed } }

    /// A possible unassigned role contributes either these bits or zero.
    fn maybe(self) -> Self { Self { allowed: 0, denied: self.denied } }

    fn overwrite(self, allow: Self, deny: Self) -> Self {
        self.and(deny.inverted()).or(allow)
    }

    fn with_bypass(self, bypass: Decision) -> Self {
        match bypass {
            Decision::Allowed => Self::known(PermissionBits(u64::MAX)),
            Decision::Denied => self,
            Decision::Unknown => Self { allowed: self.allowed, denied: 0 },
        }
    }

    fn with_bit(mut self, permission: Permission, decision: Decision) -> Self {
        self.allowed &= !permission.bit();
        self.denied &= !permission.bit();
        match decision {
            Decision::Allowed => self.allowed |= permission.bit(),
            Decision::Denied => self.denied |= permission.bit(),
            Decision::Unknown => {}
        }
        self
    }

    fn timed_out(self, status: Timeout) -> Self {
        let retained = Permission::ViewChannel.bit() | Permission::ReadMessageHistory.bit();
        match status {
            Timeout::Inactive => self,
            Timeout::Active => Self {
                allowed: self.allowed & retained,
                denied: self.denied | !retained,
            },
            Timeout::Unknown => Self { allowed: self.allowed & retained, denied: self.denied },
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Coverage {
    Complete,
    #[default]
    Partial,
}

fn collect_bounded<T>(
    items: impl IntoIterator<Item = T>, limit: usize, error: InputError,
) -> Result<Vec<T>, InputError> {
    let mut result = Vec::new();
    for item in items {
        if result.len() == limit { return Err(error); }
        result.push(item);
    }
    Ok(result)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Role {
    pub id: Id,
    /// None is absent/invalid/unavailable, never a zero-permission role.
    pub permissions: Option<PermissionBits>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleCatalog {
    entries: std::sync::Arc<[Role]>,
}

impl RoleCatalog {
    pub fn new(items: impl IntoIterator<Item = Role>) -> Result<Self, InputError> {
        let mut entries = collect_bounded(items, MAX_ROLES, InputError::RoleLimit)?;
        entries.sort_unstable_by_key(|role| role.id);
        if entries.windows(2).any(|pair| pair[0].id == pair[1].id) {
            return Err(InputError::DuplicateRole);
        }
        Ok(Self { entries: entries.into() })
    }

    pub fn get(&self, id: Id) -> Option<&Role> {
        self.entries.binary_search_by_key(&id, |role| role.id).ok().map(|i| &self.entries[i])
    }

    pub fn entries(&self) -> &[Role] { &self.entries }
    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }

    fn permissions(&self, id: Id) -> Knowledge {
        Knowledge::optional(self.get(id).and_then(|role| role.permissions))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberRoles {
    entries: std::sync::Arc<[Id]>,
    coverage: Coverage,
}

impl MemberRoles {
    pub fn new(coverage: Coverage, items: impl IntoIterator<Item = Id>) -> Result<Self, InputError> {
        let mut entries = collect_bounded(items, MAX_MEMBER_ROLES, InputError::MemberRoleLimit)?;
        entries.sort_unstable();
        if entries.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(InputError::DuplicateMemberRole);
        }
        Ok(Self { entries: entries.into(), coverage })
    }

    pub fn ids(&self) -> &[Id] { &self.entries }
    pub fn coverage(&self) -> Coverage { self.coverage }
    pub fn contains(&self, id: Id) -> bool { self.entries.binary_search(&id).is_ok() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    Role(Id),
    Member(Id),
}

impl Target {
    pub fn from_wire(kind: u64, id: Id) -> Result<Self, InputError> {
        match kind {
            0 => Ok(Self::Role(id)),
            1 => Ok(Self::Member(id)),
            _ => Err(InputError::UnsupportedOverwriteType),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overwrite {
    pub target: Target,
    /// Parse each half independently; one bad half need not erase the other.
    pub allow: Option<PermissionBits>,
    pub deny: Option<PermissionBits>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overwrites {
    entries: std::sync::Arc<[Overwrite]>,
    coverage: Coverage,
}

impl Overwrites {
    pub fn new(
        coverage: Coverage, items: impl IntoIterator<Item = Overwrite>,
    ) -> Result<Self, InputError> {
        let mut entries = collect_bounded(items, MAX_OVERWRITES, InputError::OverwriteLimit)?;
        entries.sort_unstable_by_key(|item| item.target);
        if entries.windows(2).any(|pair| pair[0].target == pair[1].target) {
            return Err(InputError::DuplicateOverwrite);
        }
        Ok(Self { entries: entries.into(), coverage })
    }

    pub fn entries(&self) -> &[Overwrite] { &self.entries }
    pub fn coverage(&self) -> Coverage { self.coverage }

    fn masks(&self, target: Target) -> (Knowledge, Knowledge) {
        match self.entries.binary_search_by_key(&target, |item| item.target) {
            Ok(index) => {
                let item = self.entries[index];
                (Knowledge::optional(item.allow), Knowledge::optional(item.deny))
            }
            Err(_) if self.coverage == Coverage::Complete => {
                let zero = Knowledge::known(PermissionBits::NONE);
                (zero, zero)
            }
            Err(_) => (Knowledge::UNKNOWN, Knowledge::UNKNOWN),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Timeout {
    Inactive,
    Active,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guild {
    pub id: Id,
    pub owner_id: Option<Id>,
    pub roles: RoleCatalog,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub guild_id: Id,
    pub user_id: Id,
    pub roles: MemberRoles,
    /// Resolve expiration outside this module using an explicit snapshot time.
    pub timeout: Timeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    Text,
    Announcement,
    Voice,
    Stage,
    Category,
    Forum,
    Media,
    /// Includes DMs and threads: neither uses this channel overwrite pipeline.
    Unsupported(u64),
}

impl ChannelKind {
    pub const fn from_wire(kind: u64) -> Self {
        match kind {
            0 => Self::Text,
            2 => Self::Voice,
            4 => Self::Category,
            5 => Self::Announcement,
            13 => Self::Stage,
            15 => Self::Forum,
            16 => Self::Media,
            other => Self::Unsupported(other),
        }
    }

    pub const fn is_voice(self) -> bool { matches!(self, Self::Voice | Self::Stage) }
    pub const fn has_messages(self) -> bool {
        matches!(self, Self::Text | Self::Announcement | Self::Voice | Self::Stage)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChannelData {
    Full,
    Obfuscated,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    pub guild_id: Id,
    pub id: Id,
    pub kind: ChannelKind,
    pub data: ChannelData,
    /// The target channel's own snapshot, not a stack of category + child rules.
    pub overwrites: Overwrites,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelActions {
    pub view: Decision,
    pub send: Decision,
    pub attach: Decision,
    pub embed: Decision,
    pub connect: Decision,
    pub manage_channels: Decision,
    /// Can read nonempty pin results, not permission to mutate pins.
    pub read_pins: Decision,
    /// Pin AND unpin; deliberately independent of ManageMessages.
    pub pin_messages: Decision,
}

impl ChannelActions {
    fn from_permissions(bits: Knowledge, kind: ChannelKind) -> Self {
        let view = bits.decision(Permission::ViewChannel);
        let connect = if kind.is_voice() {
            view.and(bits.decision(Permission::Connect))
        } else {
            Decision::Denied
        };
        // Conservative message/action gate: voice/stage also need CONNECT.
        let access = if kind.is_voice() { connect } else { view };
        let send = if kind.has_messages() {
            access.and(bits.decision(Permission::SendMessages))
        } else {
            Decision::Denied
        };
        let pins = if kind.has_messages() { access } else { Decision::Denied };
        Self {
            // A category can also be visible through a visible child, which
            // this isolated snapshot intentionally does not infer.
            view: if kind == ChannelKind::Category { view.or(Decision::Unknown) } else { view },
            send,
            attach: send.and(bits.decision(Permission::AttachFiles)),
            embed: send.and(bits.decision(Permission::EmbedLinks)),
            connect,
            manage_channels: access.and(bits.decision(Permission::ManageChannels)),
            read_pins: pins.and(bits.decision(Permission::ReadMessageHistory)),
            pin_messages: pins.and(bits.decision(Permission::PinMessages)),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evaluation {
    /// Guild role union with owner/admin bypass; no timeout or implicit gates.
    pub base: Knowledge,
    /// Channel overwrites + timeout + bypass, before action prerequisites.
    pub channel: Knowledge,
    /// Proven owner OR Administrator from base roles, never from overwrites.
    pub bypass: Decision,
    /// Hypothetical member holding only @everyone; no own roles/owner/timeout.
    pub everyone_view: Decision,
    pub actions: ChannelActions,
    pub issue: Option<InputError>,
}

impl Evaluation {
    pub fn unknown(issue: Option<InputError>) -> Self { Self { issue, ..Self::default() } }

    /// Allowed means the @everyone-only policy is restricted; not own access.
    /// Unknown must not draw a confirmed restricted/unrestricted lock state.
    pub const fn everyone_view_restricted(self) -> Decision { self.everyone_view.inverted() }
}

fn role_overwrites(guild: &Guild, member: &Member, channel: &Channel) -> (Knowledge, Knowledge) {
    let zero = Knowledge::known(PermissionBits::NONE);
    let (mut allow, mut deny) = (zero, zero);
    for &role in member.roles.ids() {
        if role == guild.id { continue; } // @everyone is implicit and applied once.
        let (a, d) = channel.overwrites.masks(Target::Role(role));
        allow = allow.or(a);
        deny = deny.or(d);
    }
    if member.roles.coverage() == Coverage::Partial {
        for item in channel.overwrites.entries() {
            if let Target::Role(role) = item.target {
                if role != guild.id && !member.roles.contains(role) {
                    allow = allow.or(Knowledge::optional(item.allow).maybe());
                    deny = deny.or(Knowledge::optional(item.deny).maybe());
                }
            }
        }
        if channel.overwrites.coverage() == Coverage::Partial {
            allow = allow.or(Knowledge::UNKNOWN);
            deny = deny.or(Knowledge::UNKNOWN);
        }
    }
    (allow, deny)
}

/// Pure, allocation-free evaluation. Construction owns only bounded ID/mask data.
/// Adapters must bind all inputs to the same current account/guild/revision.
pub fn evaluate(guild: &Guild, member: &Member, channel: &Channel) -> Evaluation {
    if member.guild_id != guild.id || channel.guild_id != guild.id {
        return Evaluation::unknown(Some(InputError::ScopeMismatch));
    }
    if matches!(channel.kind, ChannelKind::Unsupported(_)) {
        return Evaluation::unknown(Some(InputError::UnsupportedChannelKind));
    }
    if channel.data != ChannelData::Full {
        return Evaluation::unknown(Some(InputError::UnavailableChannelData));
    }

    let everyone = guild.roles.permissions(guild.id);
    let (base,bypass)=guild_base(guild,member);

    let (everyone_allow, everyone_deny) = channel.overwrites.masks(Target::Role(guild.id));
    let everyone_view = everyone.overwrite(everyone_allow, everyone_deny)
        .with_bypass(everyone.decision(Permission::Administrator))
        .decision(Permission::ViewChannel);

    let mut effective = base.overwrite(everyone_allow, everyone_deny);
    let (allow, deny) = role_overwrites(guild, member, channel);
    effective = effective.overwrite(allow, deny);
    let (allow, deny) = channel.overwrites.masks(Target::Member(member.user_id));
    effective = effective.overwrite(allow, deny);
    // ADMINISTRATOR is guild-only: a malformed overwrite cannot grant/revoke it.
    effective = effective.with_bit(Permission::Administrator, base.decision(Permission::Administrator));
    // Apply timeout on the non-bypass branch; owners/admins are exempt.
    effective = effective.timed_out(member.timeout).with_bypass(bypass);

    Evaluation {
        base: base.with_bypass(bypass),
        channel: effective,
        bypass,
        everyone_view,
        actions: ChannelActions::from_permissions(effective, channel.kind),
        issue: None,
    }
}

/// Guild-level proofs, independent of any channel overwrites or existence.
fn guild_base(guild:&Guild, member:&Member)->(Knowledge,Decision) {
    if guild.id!=member.guild_id{return (Knowledge::UNKNOWN,Decision::Unknown);}
    let everyone = guild.roles.permissions(guild.id);
    let mut base = everyone;
    for &role in member.roles.ids() {
        if role != guild.id { base = base.or(guild.roles.permissions(role)); }
    }
    if member.roles.coverage() == Coverage::Partial { base = base.or(Knowledge::UNKNOWN); }
    let owner = match guild.owner_id {
        Some(owner) if owner == member.user_id => Decision::Allowed,
        Some(_) => Decision::Denied,
        None => Decision::Unknown,
    };
    let bypass = owner.or(base.decision(Permission::Administrator));

    (base,bypass)
}

/// Guild action proof with the same conservative timeout policy as channel actions.
pub fn guild_permission(guild:&Guild,member:&Member,permission:Permission)->Decision {
    if guild.id!=member.guild_id{return Decision::Unknown;}
    let (base,bypass)=guild_base(guild,member);
    base.timed_out(member.timeout).with_bypass(bypass).decision(permission)
}
