//! Independent synthetic fixtures only. Intentionally imports the pure module
//! by path so the principal can review/run it before changing lib.rs.
#[allow(dead_code)]
#[path = "../src/permissions.rs"]
mod permissions;

use permissions::{
    Channel, ChannelData, ChannelKind, Coverage, Decision, Evaluation, Guild, Id,
    InputError, Knowledge, MAX_MEMBER_ROLES, MAX_OVERWRITES, MAX_ROLES, Member,
    MemberRoles, Overwrite, Overwrites, Permission as P, PermissionBits as Bits,
    Role, RoleCatalog, Target, Timeout, evaluate,
};

fn id(n: u64) -> Id { Id::new(n).unwrap() }
fn bits(items: &[P]) -> Bits { Bits::from_bits(items.iter().fold(0, |a, p| a | p.bit())) }
fn role(n: u64, permissions: Bits) -> Role { Role { id: id(n), permissions: Some(permissions) } }
fn ow(target: Target, allow: Bits, deny: Bits) -> Overwrite {
    Overwrite { target, allow: Some(allow), deny: Some(deny) }
}
fn no() -> Bits { Bits::NONE }

struct Fixture { guild: Guild, member: Member, channel: Channel }

impl Fixture {
    fn new(everyone: Bits) -> Self {
        Self {
            guild: Guild {
                id: id(100), owner_id: Some(id(1)),
                roles: RoleCatalog::new([role(100, everyone)]).unwrap(),
            },
            member: Member {
                guild_id: id(100), user_id: id(2),
                roles: MemberRoles::new(Coverage::Complete, []).unwrap(),
                timeout: Timeout::Inactive,
            },
            channel: Channel {
                guild_id: id(100), id: id(200), kind: ChannelKind::Text,
                data: ChannelData::Full,
                overwrites: Overwrites::new(Coverage::Complete, []).unwrap(),
            },
        }
    }

    fn overwrites(&mut self, entries: impl IntoIterator<Item = Overwrite>) {
        self.channel.overwrites = Overwrites::new(Coverage::Complete, entries).unwrap();
    }

    fn result(&self) -> Evaluation { evaluate(&self.guild, &self.member, &self.channel) }
}

#[test]
fn decimal_u64_is_lossless_above_javascript_precision_and_for_highest_bit() {
    for n in [0, 1, (1u64 << 53) + 1, 1u64 << 63, u64::MAX] {
        let parsed: Bits = n.to_string().parse().unwrap();
        assert_eq!(parsed.bits(), n);
        assert_eq!(parsed.to_string(), n.to_string());
    }
    assert_eq!("0008".parse::<Bits>().unwrap(), P::Administrator.mask());
    assert_eq!(P::PinMessages.bit(), 1u64 << 51);
    assert_eq!(P::SendMessagesInThreads.bit(), 1u64 << 38);
}

#[test]
fn invalid_decimal_and_identity_never_silently_become_zero() {
    for invalid in ["", "-1", "+1", " 8", "8 ", "1.0", "1e3", "0x800", "１２", "18446744073709551616"] {
        assert!(invalid.parse::<Bits>().is_err(), "{invalid:?}");
    }
    assert!("000000000000000000000".parse::<Bits>().is_err());
    assert_eq!("0".parse::<Id>(), Err(InputError::ZeroId));
    assert_eq!(Id::new(0), Err(InputError::ZeroId));
    assert_eq!("18446744073709551615".parse::<Id>().unwrap().get(), u64::MAX);
    assert_eq!(Target::from_wire(2, id(9)), Err(InputError::UnsupportedOverwriteType));
}

#[test]
fn constructors_bound_before_retention_and_reject_ambiguous_duplicates() {
    assert_eq!(RoleCatalog::new((1..=MAX_ROLES as u64 + 1).map(|n| role(n, no()))).unwrap_err(), InputError::RoleLimit);
    assert_eq!(MemberRoles::new(Coverage::Complete, (1..=MAX_MEMBER_ROLES as u64 + 1).map(id)).unwrap_err(), InputError::MemberRoleLimit);
    assert_eq!(Overwrites::new(Coverage::Complete, (1..=MAX_OVERWRITES as u64 + 1).map(|n| ow(Target::Role(id(n)), no(), no()))).unwrap_err(), InputError::OverwriteLimit);
    assert_eq!(RoleCatalog::new([role(5, no()), role(5, P::Administrator.mask())]).unwrap_err(), InputError::DuplicateRole);
    assert_eq!(MemberRoles::new(Coverage::Complete, [id(5), id(5)]).unwrap_err(), InputError::DuplicateMemberRole);
    let entry = ow(Target::Role(id(5)), no(), no());
    assert_eq!(Overwrites::new(Coverage::Complete, [entry, entry]).unwrap_err(), InputError::DuplicateOverwrite);
    // Role and member targets sharing a numeric ID are distinct.
    assert_eq!(Overwrites::new(Coverage::Complete, [entry, ow(Target::Member(id(5)), no(), no())]).unwrap().entries().len(), 2);
    assert_eq!(RoleCatalog::new((1..=MAX_ROLES as u64).map(|n| role(n, no()))).unwrap().len(), MAX_ROLES);
    assert_eq!(MemberRoles::new(Coverage::Complete, (1..=MAX_MEMBER_ROLES as u64).map(id)).unwrap().ids().len(), MAX_MEMBER_ROLES);
    assert_eq!(Overwrites::new(Coverage::Complete, (1..=MAX_OVERWRITES as u64).map(|n| ow(Target::Role(id(n)), no(), no()))).unwrap().entries().len(), MAX_OVERWRITES);
}

#[test]
fn base_is_everyone_or_all_assigned_roles_not_unassigned_catalog_entries() {
    let mut f = Fixture::new(P::ViewChannel.mask());
    f.guild.roles = RoleCatalog::new([
        role(100, P::ViewChannel.mask()), role(8, P::SendMessages.mask()),
        role(9, P::AttachFiles.mask()), role(10, P::Administrator.mask()),
    ]).unwrap();
    f.member.roles = MemberRoles::new(Coverage::Complete, [id(9), id(8), id(100)]).unwrap();
    let r = f.result();
    assert_eq!(r.actions.send, Decision::Allowed);
    assert_eq!(r.actions.attach, Decision::Allowed);
    assert_eq!(r.actions.embed, Decision::Denied);
    assert_eq!(r.bypass, Decision::Denied);
}

#[test]
fn everyone_overwrite_applies_once_before_the_role_union() {
    let mut f = Fixture::new(bits(&[P::ViewChannel, P::SendMessages]));
    f.guild.roles = RoleCatalog::new([
        role(100, bits(&[P::ViewChannel, P::SendMessages])), role(8, no()),
    ]).unwrap();
    f.member.roles = MemberRoles::new(Coverage::Complete, [id(100), id(8)]).unwrap();
    f.overwrites([
        ow(Target::Role(id(100)), no(), P::SendMessages.mask()),
        ow(Target::Role(id(8)), P::SendMessages.mask(), no()),
    ]);
    assert_eq!(f.result().actions.send, Decision::Allowed);
}

#[test]
fn role_allow_wins_role_deny_in_every_input_order_then_member_wins() {
    let mut f = Fixture::new(P::ViewChannel.mask());
    f.guild.roles = RoleCatalog::new([role(100, P::ViewChannel.mask()), role(8, no()), role(9, no())]).unwrap();
    for reverse in [false, true] {
        f.member.roles = MemberRoles::new(Coverage::Complete, if reverse { [id(9), id(8)] } else { [id(8), id(9)] }).unwrap();
        let mut entries = vec![
            ow(Target::Role(id(8)), no(), P::SendMessages.mask()),
            ow(Target::Role(id(9)), P::SendMessages.mask(), no()),
        ];
        if reverse { entries.reverse(); }
        f.overwrites(entries.clone());
        assert_eq!(f.result().actions.send, Decision::Allowed);
        entries.push(ow(Target::Member(id(2)), no(), P::SendMessages.mask()));
        f.overwrites(entries);
        assert_eq!(f.result().actions.send, Decision::Denied);
    }
    f.overwrites([
        ow(Target::Role(id(100)), no(), P::SendMessages.mask()),
        ow(Target::Role(id(8)), no(), P::SendMessages.mask()),
        ow(Target::Member(id(2)), P::SendMessages.mask(), no()),
    ]);
    assert_eq!(f.result().actions.send, Decision::Allowed);
}

#[test]
fn same_overwrite_applies_deny_then_allow_as_the_published_arithmetic_specifies() {
    let mut f = Fixture::new(P::ViewChannel.mask());
    f.overwrites([ow(Target::Member(id(2)), P::SendMessages.mask(), P::SendMessages.mask())]);
    assert_eq!(f.result().actions.send, Decision::Allowed);
}

#[test]
fn owner_and_proven_administrator_bypass_even_denials_and_timeout() {
    let mut f = Fixture::new(no());
    f.overwrites([ow(Target::Member(id(2)), no(), Bits::from_bits(u64::MAX))]);
    f.member.timeout = Timeout::Active;
    f.guild.owner_id = Some(id(2));
    f.guild.roles = RoleCatalog::default();
    f.member.roles = MemberRoles::default();
    assert_eq!(f.result().actions.pin_messages, Decision::Allowed);
    f.guild.owner_id = None;
    f.guild.roles = RoleCatalog::new([role(100, P::Administrator.mask())]).unwrap();
    let r = f.result();
    assert_eq!(r.bypass, Decision::Allowed);
    assert_eq!(r.actions.send, Decision::Allowed);
    assert_eq!(r.actions.attach, Decision::Allowed);
}

#[test]
fn administrator_cannot_be_granted_or_revoked_by_channel_overwrites() {
    let mut f = Fixture::new(no());
    f.overwrites([ow(Target::Member(id(2)), P::Administrator.mask(), no())]);
    let r = f.result();
    assert_eq!(r.bypass, Decision::Denied);
    assert_eq!(r.channel.decision(P::Administrator), Decision::Denied);
    assert_eq!(r.actions.view, Decision::Denied);
    f.guild.roles = RoleCatalog::new([role(100, P::Administrator.mask())]).unwrap();
    f.overwrites([ow(Target::Member(id(2)), no(), P::Administrator.mask() | P::ViewChannel.mask())]);
    assert_eq!(f.result().actions.view, Decision::Allowed);
}

#[test]
fn implicit_view_and_send_gates_do_not_corrupt_raw_bits() {
    let mut f = Fixture::new(bits(&[P::ViewChannel, P::SendMessages, P::AttachFiles, P::EmbedLinks, P::PinMessages, P::ManageChannels]));
    f.overwrites([ow(Target::Member(id(2)), no(), P::ViewChannel.mask())]);
    let r = f.result();
    assert_eq!(r.channel.decision(P::SendMessages), Decision::Allowed);
    assert_eq!(r.actions.send, Decision::Denied);
    assert_eq!(r.actions.attach, Decision::Denied);
    assert_eq!(r.actions.pin_messages, Decision::Denied);
    assert_eq!(r.actions.manage_channels, Decision::Denied);
    f.overwrites([ow(Target::Member(id(2)), no(), P::SendMessages.mask())]);
    let r = f.result();
    assert_eq!(r.actions.attach, Decision::Denied);
    assert_eq!(r.actions.embed, Decision::Denied);
    assert_eq!(r.actions.pin_messages, Decision::Allowed);
}

#[test]
fn pins_use_the_current_dedicated_bit_and_reading_pins_uses_history() {
    let mut f = Fixture::new(bits(&[P::ViewChannel, P::ManageMessages]));
    assert_eq!(f.result().actions.pin_messages, Decision::Denied);
    assert_eq!(f.result().actions.read_pins, Decision::Denied);
    f.guild.roles = RoleCatalog::new([role(100, bits(&[P::ViewChannel, P::PinMessages, P::ReadMessageHistory]))]).unwrap();
    let r = f.result();
    assert_eq!(r.actions.pin_messages, Decision::Allowed);
    assert_eq!(r.actions.read_pins, Decision::Allowed);
    assert_eq!(r.channel.decision(P::ManageMessages), Decision::Denied);
}

#[test]
fn everyone_restriction_is_not_the_current_members_access() {
    let mut f = Fixture::new(P::ViewChannel.mask());
    f.overwrites([
        ow(Target::Role(id(100)), no(), P::ViewChannel.mask()),
        ow(Target::Member(id(2)), P::ViewChannel.mask(), no()),
    ]);
    assert_eq!(f.result().everyone_view_restricted(), Decision::Allowed);
    assert_eq!(f.result().actions.view, Decision::Allowed);
    f.overwrites([ow(Target::Member(id(2)), no(), P::ViewChannel.mask())]);
    assert_eq!(f.result().everyone_view_restricted(), Decision::Denied);
    assert_eq!(f.result().actions.view, Decision::Denied);
}

#[test]
fn missing_owner_prevents_a_proven_denial_but_preserves_independent_grants() {
    let mut f = Fixture::new(P::ViewChannel.mask());
    f.guild.owner_id = None;
    let r = f.result();
    assert_eq!(r.bypass, Decision::Unknown);
    assert_eq!(r.actions.view, Decision::Allowed);
    assert_eq!(r.actions.send, Decision::Unknown);
    assert_eq!(r.everyone_view, Decision::Allowed);
}

#[test]
fn unresolved_role_can_be_admin_and_must_not_be_treated_as_empty() {
    let mut f = Fixture::new(P::ViewChannel.mask());
    f.member.roles = MemberRoles::new(Coverage::Complete, [id(999)]).unwrap();
    f.overwrites([ow(Target::Member(id(2)), P::SendMessages.mask(), P::ViewChannel.mask())]);
    let r = f.result();
    assert_eq!(r.bypass, Decision::Unknown);
    assert_eq!(r.channel.decision(P::SendMessages), Decision::Allowed);
    assert_eq!(r.actions.view, Decision::Unknown);
    assert_eq!(r.actions.send, Decision::Unknown);
    f.overwrites([ow(Target::Member(id(2)), P::ViewChannel.mask() | P::SendMessages.mask(), no())]);
    assert_eq!(f.result().actions.send, Decision::Allowed);
}

#[test]
fn invalid_role_mask_stays_unknown_without_erasing_a_proven_view() {
    let mut f = Fixture::new(P::ViewChannel.mask());
    f.guild.roles = RoleCatalog::new([
        role(100, P::ViewChannel.mask()),
        Role { id: id(8), permissions: "bad".parse().ok() },
    ]).unwrap();
    f.member.roles = MemberRoles::new(Coverage::Complete, [id(8)]).unwrap();
    let r = f.result();
    assert_eq!(r.actions.view, Decision::Allowed);
    assert_eq!(r.actions.send, Decision::Unknown);
}

#[test]
fn missing_everyone_role_does_not_erase_a_known_assigned_admin() {
    let mut f = Fixture::new(no());
    f.guild.roles = RoleCatalog::new([role(8, P::Administrator.mask())]).unwrap();
    f.member.roles = MemberRoles::new(Coverage::Complete, [id(8)]).unwrap();
    assert_eq!(f.result().actions.send, Decision::Allowed);
    assert_eq!(f.result().everyone_view, Decision::Unknown);
}

#[test]
fn partial_and_complete_empty_overwrites_have_different_meanings() {
    let mut f = Fixture::new(bits(&[P::ViewChannel, P::SendMessages]));
    assert_eq!(f.result().actions.send, Decision::Allowed);
    f.channel.overwrites = Overwrites::default();
    assert_eq!(f.result().actions.view, Decision::Unknown);
    assert_eq!(f.result().actions.send, Decision::Unknown);
    assert_eq!(f.result().everyone_view_restricted(), Decision::Unknown);
    f.channel.overwrites = Overwrites::new(Coverage::Partial, [ow(Target::Member(id(2)), P::ViewChannel.mask() | P::SendMessages.mask(), no())]).unwrap();
    assert_eq!(f.result().actions.send, Decision::Allowed);
}

#[test]
fn partial_overwrites_preserve_personal_denials_when_bypass_is_ruled_out() {
    let mut f = Fixture::new(bits(&[P::ViewChannel, P::SendMessages]));
    f.channel.overwrites = Overwrites::new(Coverage::Partial, [
        ow(Target::Member(id(2)), no(), P::ViewChannel.mask()),
    ]).unwrap();
    let r = f.result();
    assert_eq!(r.bypass, Decision::Denied);
    assert_eq!(r.actions.view, Decision::Denied);
    assert_eq!(r.actions.send, Decision::Denied);
    assert_eq!(r.everyone_view, Decision::Unknown);
}

#[test]
fn partial_membership_can_introduce_role_denies_but_known_role_allows_win_union() {
    let mut f = Fixture::new(bits(&[P::ViewChannel, P::SendMessages]));
    f.guild.roles = RoleCatalog::new([role(100, bits(&[P::ViewChannel, P::SendMessages])), role(8, no()), role(9, no())]).unwrap();
    f.member.roles = MemberRoles::new(Coverage::Partial, [id(8)]).unwrap();
    f.overwrites([ow(Target::Role(id(9)), no(), P::SendMessages.mask())]);
    assert_eq!(f.result().actions.send, Decision::Unknown);
    f.overwrites([
        ow(Target::Role(id(9)), no(), P::SendMessages.mask()),
        ow(Target::Role(id(8)), P::SendMessages.mask(), no()),
    ]);
    assert_eq!(f.result().actions.send, Decision::Allowed);
}

#[test]
fn missing_one_overwrite_half_keeps_independent_allow_proofs() {
    let mut f = Fixture::new(no());
    f.overwrites([Overwrite {
        target: Target::Member(id(2)),
        allow: Some(P::ViewChannel.mask() | P::SendMessages.mask()), deny: None,
    }]);
    assert_eq!(f.result().actions.send, Decision::Allowed);
    f.overwrites([Overwrite {
        target: Target::Member(id(2)), allow: None, deny: Some(P::ViewChannel.mask()),
    }]);
    // Unknown allow could restore the denied bit.
    assert_eq!(f.result().actions.view, Decision::Unknown);
}

#[test]
fn unrelated_members_and_unassigned_roles_cannot_change_complete_membership() {
    let mut f = Fixture::new(P::ViewChannel.mask());
    f.overwrites([
        ow(Target::Member(id(3)), P::SendMessages.mask(), P::ViewChannel.mask()),
        ow(Target::Role(id(8)), P::SendMessages.mask(), P::ViewChannel.mask()),
    ]);
    assert_eq!(f.result().actions.view, Decision::Allowed);
    assert_eq!(f.result().actions.send, Decision::Denied);
}

#[test]
fn timeouts_retain_view_and_history_with_unknown_expiration_not_enabling_writes() {
    let mut f = Fixture::new(bits(&[P::ViewChannel, P::SendMessages, P::ReadMessageHistory, P::PinMessages]));
    f.member.timeout = Timeout::Active;
    let r = f.result();
    assert_eq!(r.actions.view, Decision::Allowed);
    assert_eq!(r.actions.read_pins, Decision::Allowed);
    assert_eq!(r.actions.send, Decision::Denied);
    assert_eq!(r.actions.pin_messages, Decision::Denied);
    f.member.timeout = Timeout::Unknown;
    assert_eq!(f.result().actions.send, Decision::Unknown);
    assert_eq!(f.result().actions.read_pins, Decision::Allowed);
}

#[test]
fn voice_and_stage_gates_include_connect_and_text_cannot_connect() {
    let mut f = Fixture::new(bits(&[P::ViewChannel, P::SendMessages, P::ManageChannels, P::ReadMessageHistory]));
    for kind in [ChannelKind::Voice, ChannelKind::Stage] {
        f.channel.kind = kind;
        let r = f.result();
        assert_eq!(r.actions.view, Decision::Allowed);
        assert_eq!(r.actions.connect, Decision::Denied);
        assert_eq!(r.actions.send, Decision::Denied);
        assert_eq!(r.actions.manage_channels, Decision::Denied);
        assert_eq!(r.actions.read_pins, Decision::Denied);
    }
    f.guild.roles = RoleCatalog::new([role(100, bits(&[P::ViewChannel, P::Connect, P::SendMessages]))]).unwrap();
    assert_eq!(f.result().actions.connect, Decision::Allowed);
    assert_eq!(f.result().actions.send, Decision::Allowed);
    f.channel.kind = ChannelKind::Text;
    assert_eq!(f.result().actions.connect, Decision::Denied);
}

#[test]
fn forum_media_and_categories_do_not_enable_a_direct_message_composer() {
    let mut f = Fixture::new(Bits::from_bits(u64::MAX & !P::Administrator.bit()));
    for kind in [ChannelKind::Forum, ChannelKind::Media, ChannelKind::Category] {
        f.channel.kind = kind;
        assert_eq!(f.result().actions.send, Decision::Denied);
        assert_eq!(f.result().actions.attach, Decision::Denied);
        assert_eq!(f.result().actions.pin_messages, Decision::Denied);
        assert_eq!(f.result().actions.manage_channels, Decision::Allowed);
    }
    f.guild.roles = RoleCatalog::new([role(100, no())]).unwrap();
    assert_eq!(f.result().actions.view, Decision::Unknown, "a visible child can make a category visible");
}

#[test]
fn scopes_unsupported_types_and_obfuscated_metadata_fail_to_unknown() {
    let mut f = Fixture::new(P::Administrator.mask());
    f.channel.guild_id = id(101);
    assert_eq!(f.result().issue, Some(InputError::ScopeMismatch));
    assert_eq!(f.result().actions.view, Decision::Unknown);
    f.channel.guild_id = id(100);
    f.member.guild_id = id(101);
    assert_eq!(f.result().issue, Some(InputError::ScopeMismatch));
    f.member.guild_id = id(100);
    for wire in [1, 3, 10, 11, 12, 14, 999] {
        f.channel.kind = ChannelKind::from_wire(wire);
        assert_eq!(f.result().issue, Some(InputError::UnsupportedChannelKind));
        assert_eq!(f.result().actions.send, Decision::Unknown);
    }
    f.channel.kind = ChannelKind::Text;
    for data in [ChannelData::Obfuscated, ChannelData::Unknown] {
        f.channel.data = data;
        assert_eq!(f.result().issue, Some(InputError::UnavailableChannelData));
        assert_eq!(f.result().everyone_view_restricted(), Decision::Unknown);
        assert_eq!(f.result().actions.view, Decision::Unknown);
    }
}

#[test]
fn default_knowledge_is_unknown_not_denied_and_masks_stay_disjoint() {
    for p in [P::Administrator, P::ViewChannel, P::PinMessages] {
        assert_eq!(Knowledge::default().decision(p), Decision::Unknown);
    }
    for state in [Decision::Allowed, Decision::Denied, Decision::Unknown] {
        assert_eq!(state.is_allowed(), state == Decision::Allowed);
        assert_eq!(state.and(Decision::Denied), Decision::Denied);
        assert_eq!(state.or(Decision::Allowed), Decision::Allowed);
    }
    let r = Fixture::new(P::ViewChannel.mask()).result();
    assert_eq!(r.channel.allowed_bits().bits() & r.channel.denied_bits().bits(), 0);
}

#[test]
fn all_single_bit_overwrite_combinations_match_an_independent_boolean_oracle() {
    // Enumerate base false/true and neutral/deny/allow for everyone, two
    // roles, and the member: 2 * 3^4 = 162 complete permission snapshots.
    for base in [false, true] {
        for everyone in 0..3 {
            for role_a in 0..3 {
                for role_b in 0..3 {
                    for member in 0..3 {
                        let v = P::ViewChannel.mask();
                        let mut f = Fixture::new(if base { v } else { no() });
                        f.guild.roles = RoleCatalog::new([role(100, if base { v } else { no() }), role(8, no()), role(9, no())]).unwrap();
                        f.member.roles = MemberRoles::new(Coverage::Complete, [id(8), id(9)]).unwrap();
                        let entry = |target, digit| ow(target, if digit == 2 { v } else { no() }, if digit == 1 { v } else { no() });
                        f.overwrites([
                            entry(Target::Role(id(100)), everyone), entry(Target::Role(id(8)), role_a),
                            entry(Target::Role(id(9)), role_b), entry(Target::Member(id(2)), member),
                        ]);
                        // Highest applicable tier decides; role allows win
                        // collisions regardless of either role's ordering.
                        let expected = if member != 0 { member == 2 }
                            else if role_a == 2 || role_b == 2 { true }
                            else if role_a == 1 || role_b == 1 { false }
                            else if everyone != 0 { everyone == 2 }
                            else { base };
                        assert_eq!(f.result().actions.view, if expected { Decision::Allowed } else { Decision::Denied },
                            "base={base} everyone={everyone} a={role_a} b={role_b} member={member}");
                    }
                }
            }
        }
    }
}

#[test]
fn incomplete_results_never_claim_a_value_contradicted_by_complete_snapshots() {
    // Missing assigned role mask and missing overwrite entries are separate
    // uncertainties. Enumerate adversarial completions including admin bypass.
    for member_allow in [false, true] {
        let mut partial = Fixture::new(P::ViewChannel.mask());
        partial.member.roles = MemberRoles::new(Coverage::Complete, [id(8)]).unwrap();
        let member_overwrite = ow(Target::Member(id(2)), if member_allow { P::ViewChannel.mask() } else { no() }, no());
        partial.channel.overwrites = Overwrites::new(Coverage::Partial, [member_overwrite]).unwrap();
        let inferred = partial.result().actions.view;
        for admin in [false, true] {
            for everyone_deny in [false, true] {
                for role_allow in [false, true] {
                    let mut full = Fixture::new(P::ViewChannel.mask());
                    full.guild.roles = RoleCatalog::new([
                        role(100, P::ViewChannel.mask()), role(8, if admin { P::Administrator.mask() } else { no() }),
                    ]).unwrap();
                    full.member.roles = MemberRoles::new(Coverage::Complete, [id(8)]).unwrap();
                    full.overwrites([
                        member_overwrite,
                        ow(Target::Role(id(100)), no(), if everyone_deny { P::ViewChannel.mask() } else { no() }),
                        ow(Target::Role(id(8)), if role_allow { P::ViewChannel.mask() } else { no() }, no()),
                    ]);
                    if inferred != Decision::Unknown { assert_eq!(inferred, full.result().actions.view); }
                }
            }
        }
        assert_eq!(inferred, if member_allow { Decision::Allowed } else { Decision::Unknown });
    }
}
