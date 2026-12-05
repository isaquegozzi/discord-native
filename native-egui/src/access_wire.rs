//! Independent serde wire types for bounded guild access metadata.
//!
//! Pure deserialization only: no I/O, no network, no clock, no policy or flag
//! evaluation. These types translate raw JSON into the validated, bounded value
//! types owned by `crate::permissions`. Raw scalars are consumed with streaming
//! visitors instead of an unbounded `Value`/`String`, and unparseable metadata
//! is discarded or defaulted rather than retained.
//!
//! Collections are deliberately absent: callers keep using the existing
//! `crate::social::List<T, N>` adapter to bound and stream arrays of these items.

use crate::permissions as p;
use serde::Deserialize;
use serde::de::{self, Visitor};
use std::fmt;

/// Largest accepted UTF-8 byte length for a role name.
pub const MAX_NAME_BYTES: usize = 256;
/// Largest accepted RGB color value (`0xffffff`).
pub const MAX_COLOR: u32 = 0x00ff_ffff;

/// Truncate to at most [`MAX_NAME_BYTES`] bytes without splitting a code point.
fn truncate_utf8(value: &str) -> String {
    if value.len() <= MAX_NAME_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_NAME_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

/// A nonzero decimal identity received as a JSON **string**.
///
/// The string is validated by [`p::Id`]; a non-string shape, a malformed
/// decimal, an overflow, or a zero value all produce an error derived from
/// [`p::InputError`], whose `Display` never echoes the rejected wire value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdWire(pub p::Id);

impl<'de> Deserialize<'de> for IdWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct IdVisitor;

        impl<'de> Visitor<'de> for IdVisitor {
            type Value = IdWire;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a nonzero decimal id string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                value.parse::<p::Id>().map(IdWire).map_err(E::custom)
            }

            // Every non-string shape is rejected with the same sanitized error
            // so the offending token is never reflected back.
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Err(E::custom(p::InputError::InvalidDecimal))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Err(E::custom(p::InputError::InvalidDecimal))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Err(E::custom(p::InputError::InvalidDecimal))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Err(E::custom(p::InputError::InvalidDecimal))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Err(E::custom(p::InputError::InvalidDecimal))
            }
        }

        deserializer.deserialize_any(IdVisitor)
    }
}

/// Optional permission bits received as a decimal string.
///
/// Missing or `null` values collapse to `None`. Any non-string shape, including
/// every numeric JSON token, becomes `None`; numeric bits are never interpreted.
/// A malformed or over-`u64` decimal string also becomes `None` while valid high
/// bits are preserved losslessly through `p::PermissionBits`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BitsWire(pub Option<p::PermissionBits>);

impl<'de> Deserialize<'de> for BitsWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct BitsVisitor;

        impl<'de> Visitor<'de> for BitsVisitor {
            type Value = BitsWire;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a decimal permission-bits string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                // `PermissionBits::from_str` enforces digit-only, <=20 chars,
                // and no overflow, so this never truncates high bits.
                Ok(BitsWire(value.parse::<p::PermissionBits>().ok()))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(BitsWire(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(BitsWire(None))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(BitsWire(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(BitsWire(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(BitsWire(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(BitsWire(None))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<de::IgnoredAny>()?.is_some() {}
                Ok(BitsWire(None))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(BitsWire(None))
            }
        }

        deserializer.deserialize_any(BitsVisitor)
    }
}

/// Bounded UTF-8 name. Only a string is retained, truncated on a code-point
/// boundary; every other shape (including objects) is consumed and yields `""`.
fn bounded_name<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct NameVisitor;

    impl<'de> Visitor<'de> for NameVisitor {
        type Value = String;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded UTF-8 name string")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(truncate_utf8(value))
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(String::new())
        }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<de::IgnoredAny>()?.is_some() {}
            Ok(String::new())
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while map
                .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                .is_some()
            {}
            Ok(String::new())
        }
    }

    deserializer.deserialize_any(NameVisitor)
}

/// Integer RGB color. Only `0..=0xffffff` is retained; any other value or shape
/// (including a numeric string) becomes `0`.
fn bounded_color<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ColorVisitor;

    impl<'de> Visitor<'de> for ColorVisitor {
        type Value = u32;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an RGB integer")
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(if value <= u64::from(MAX_COLOR) {
                value as u32
            } else {
                0
            })
        }
        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            Ok(if (0..=i64::from(MAX_COLOR)).contains(&value) {
                value as u32
            } else {
                0
            })
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<de::IgnoredAny>()?.is_some() {}
            Ok(0)
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while map
                .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                .is_some()
            {}
            Ok(0)
        }
    }

    deserializer.deserialize_any(ColorVisitor)
}

/// Role position. Only an integer that fits `i32` is retained; every other
/// value or shape becomes `0`.
fn bounded_position<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct PositionVisitor;

    impl<'de> Visitor<'de> for PositionVisitor {
        type Value = i32;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an integer position")
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(if value <= i32::MAX as u64 {
                value as i32
            } else {
                0
            })
        }
        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            Ok(if value >= i32::MIN as i64 && value <= i32::MAX as i64 {
                value as i32
            } else {
                0
            })
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(0)
        }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<de::IgnoredAny>()?.is_some() {}
            Ok(0)
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while map
                .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                .is_some()
            {}
            Ok(0)
        }
    }

    deserializer.deserialize_any(PositionVisitor)
}

/// Wire shape of a role. `id` is mandatory; every other field is defaulted, so
/// an absent or malformed optional value never rejects the whole role.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct RoleWire {
    #[serde(default,deserialize_with="role_colors")]
    pub colors:Option<RoleColors>,
    pub id: IdWire,
    #[serde(default)]
    pub permissions: BitsWire,
    #[serde(default, deserialize_with = "bounded_name")]
    pub name: String,
    #[serde(default, deserialize_with = "bounded_color")]
    pub color: u32,
    #[serde(default, deserialize_with = "bounded_position")]
    pub position: i32,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct RoleColors {
    #[serde(default,deserialize_with="bounded_color")] pub primary_color:u32,
}
fn role_colors<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<RoleColors>,D::Error> {
    let raw=Box::<serde_json::value::RawValue>::deserialize(d)?;
    Ok(serde_json::from_str(raw.get()).ok())
}
impl RoleWire {
    pub fn display_color(&self)->u32 {self.colors.as_ref().map_or(self.color,|c|c.primary_color)}
}

/// Wire shape of a channel overwrite. `type` maps to `kind`; `allow`/`deny`
/// default to `None`. Unknown fields are ignored by serde.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct OverwriteWire {
    pub id: IdWire,
    #[serde(rename = "type")]
    pub kind: u64,
    #[serde(default)]
    pub allow: BitsWire,
    #[serde(default)]
    pub deny: BitsWire,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions as p;

    fn id(value: u64) -> IdWire {
        IdWire(p::Id::new(value).unwrap())
    }

    #[test]
    fn numeric_bits_are_never_accepted() {
        let top: BitsWire = serde_json::from_str("8").unwrap();
        assert_eq!(top, BitsWire(None));

        let role: RoleWire = serde_json::from_str(r#"{"id":"1","permissions":8}"#).unwrap();
        assert_eq!(role.permissions, BitsWire(None));

        let overwrite: OverwriteWire =
            serde_json::from_str(r#"{"id":"1","type":1,"allow":8,"deny":0}"#).unwrap();
        assert_eq!(overwrite.allow, BitsWire(None));
        assert_eq!(overwrite.deny, BitsWire(None));
    }

    #[test]
    fn high_u64_bits_are_preserved() {
        let wire: BitsWire = serde_json::from_str("\"18446744073709551615\"").unwrap();
        assert_eq!(wire, BitsWire(Some(p::PermissionBits::from_bits(u64::MAX))));

        let overflow: BitsWire = serde_json::from_str("\"18446744073709551616\"").unwrap();
        assert_eq!(overflow, BitsWire(None));
    }

    #[test]
    fn long_name_is_truncated_on_a_char_boundary() {
        let long = "€".repeat(100); // 300 UTF-8 bytes, 3 bytes per code point
        let json = format!(r#"{{"id":"1","name":"{long}"}}"#);
        let role: RoleWire = serde_json::from_str(&json).unwrap();
        assert!(role.name.len() <= MAX_NAME_BYTES);
        assert!(role.name.is_char_boundary(role.name.len()));
        assert_eq!(role.name.len(), 255);
    }

    #[test]
    fn zero_and_non_string_ids_are_rejected_sanitized() {
        let error = serde_json::from_str::<RoleWire>(r#"{"id":"0"}"#).unwrap_err();
        assert!(error.to_string().contains("ZeroId"));

        // A numeric id is not a decimal string and must not be coerced.
        assert!(serde_json::from_str::<RoleWire>(r#"{"id":123}"#).is_err());
    }

    #[test]
    fn overwrite_type_is_renamed_to_kind() {
        let wire: OverwriteWire =
            serde_json::from_str(r#"{"id":"42","type":1,"allow":"8","deny":"0"}"#).unwrap();
        assert_eq!(wire.kind, 1);
        assert_eq!(wire.id, id(42));
        assert_eq!(wire.allow, BitsWire(Some(p::PermissionBits::from_bits(8))));
        assert_eq!(wire.deny, BitsWire(Some(p::PermissionBits::NONE)));
    }

    #[test]
    fn invalid_metadata_falls_back_to_defaults() {
        let role: RoleWire = serde_json::from_str(
            r#"{"id":"1","name":{"nested":true},"color":16777216,"position":"x","permissions":"nope","unknown":{"a":1}}"#,
        )
        .unwrap();
        assert_eq!(role.name, "");
        assert_eq!(role.color, 0);
        assert_eq!(role.position, 0);
        assert_eq!(role.permissions, BitsWire(None));
    }

    #[test]
    fn missing_optional_fields_use_defaults() {
        let role: RoleWire = serde_json::from_str(r#"{"id":"7"}"#).unwrap();
        assert_eq!(
            role,
            RoleWire {
                colors:None,
                id: id(7),
                permissions: BitsWire(None),
                name: String::new(),
                color: 0,
                position: 0,
            }
        );

        assert!(serde_json::from_str::<OverwriteWire>(r#"{"id":"7"}"#).is_err());
    }
}
