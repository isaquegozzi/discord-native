//! Bounded display metadata for message embeds. No arbitrary JSON is retained.
use serde::{Deserialize, Serialize};
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Debug)]
pub struct EmbedField {
    #[serde(default, deserialize_with = "small")]
    pub name: String,
    #[serde(default, deserialize_with = "medium")]
    pub value: String,
    #[serde(default)]
    pub inline: bool,
}
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Debug)]
pub struct Embed {
    #[serde(default, deserialize_with = "optional_small")]
    pub title: Option<String>,
    #[serde(default, deserialize_with = "optional_large")]
    pub description: Option<String>,
    #[serde(default, deserialize_with = "optional_url")]
    pub url: Option<String>,
    #[serde(default)]
    pub color: Option<u32>,
    #[serde(default, deserialize_with = "fields")]
    pub fields: Vec<EmbedField>,
    #[serde(skip)]
    pub truncated: bool,
}
fn bounded<'de, D: serde::Deserializer<'de>, const N: usize>(d: D) -> Result<String, D::Error> {
    struct Text<const N: usize>;
    impl<'de, const N: usize> serde::de::Visitor<'de> for Text<N> {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("bounded display text")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
            let mut end = N.min(v.len());
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            Ok(v[..end].into())
        }
        fn visit_string<E: serde::de::Error>(self, mut v: String) -> Result<String, E> {
            crate::model::truncate_utf8(&mut v, N);
            Ok(v)
        }
    }
    d.deserialize_string(Text::<N>)
}
fn small<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    bounded::<D, 256>(d)
}
fn medium<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    bounded::<D, 1024>(d)
}
fn large<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    bounded::<D, 4096>(d)
}
macro_rules! opt {
    ($name:ident,$guard:literal) => {
        fn $name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
            #[derive(Deserialize)]
            struct V(#[serde(deserialize_with=$guard)] String);
            Ok(Option::<V>::deserialize(d)?.map(|v| v.0))
        }
    };
}
opt!(optional_small, "small");
opt!(optional_large, "large");
opt!(optional_url, "crate::model::bounded_url");
fn fields<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<EmbedField>, D::Error> {
    crate::model::bounded_vec::<D, EmbedField, 25>(d)
}
fn take(value: &mut String, budget: &mut usize) -> bool {
    let old = value.len();
    crate::model::truncate_utf8(value, *budget);
    *budget = budget.saturating_sub(value.len());
    old != value.len()
}
impl Embed {
    pub fn retained_bytes(&self) -> usize {
        self.title.as_ref().map_or(0, String::len)
            + self.description.as_ref().map_or(0, String::len)
            + self.url.as_ref().map_or(0, String::len)
            + self
                .fields
                .iter()
                .map(|f| f.name.len() + f.value.len())
                .sum::<usize>()
    }
    fn trim(&mut self, budget: &mut usize) {
        for value in [&mut self.title, &mut self.description, &mut self.url]
            .into_iter()
            .flatten()
        {
            self.truncated |= take(value, budget);
        }
        for field in &mut self.fields {
            self.truncated |= take(&mut field.name, budget);
            self.truncated |= take(&mut field.value, budget);
        }
        self.fields
            .retain(|f| !f.name.is_empty() || !f.value.is_empty());
    }
}
pub fn deserialize_embeds<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Embed>, D::Error> {
    struct Items;
    impl<'de> serde::de::Visitor<'de> for Items {
        type Value = Vec<Embed>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("up to ten bounded embeds")
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(vec![])
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            let mut budget = 6000;
            let mut seen = 0;
            while let Some(mut item) = seq.next_element::<Embed>()? {
                seen += 1;
                if seen > 10 {
                    return Err(serde::de::Error::custom("embed count exceeded"));
                }
                item.trim(&mut budget);
                if item.retained_bytes() > 0 {
                    out.push(item);
                }
            }
            Ok(out)
        }
    }
    d.deserialize_any(Items)
}
pub fn optional_embeds<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<Embed>>, D::Error> {
    #[derive(Deserialize)]
    struct V(#[serde(deserialize_with = "deserialize_embeds")] Vec<Embed>);
    Ok(Option::<V>::deserialize(d)?.map(|v| v.0))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Deserialize)]
    struct Wrapper {
        #[serde(deserialize_with = "deserialize_embeds")]
        embeds: Vec<Embed>,
    }
    #[test]
    fn embeds_have_an_aggregate_budget_and_ignore_unknown_data() {
        let data = serde_json::json!({"embeds":[{"title":"t","description":"é".repeat(3000),"fields":[{"name":"n","value":"x".repeat(2000)}],"ignored":{"large":"not retained"}},{"description":"z".repeat(4096)}]});
        let w: Wrapper = serde_json::from_value(data).unwrap();
        assert!(w.embeds.iter().map(Embed::retained_bytes).sum::<usize>() <= 6000);
        assert!(w.embeds.iter().any(|e| e.truncated));
    }
}
