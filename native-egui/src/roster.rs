//! Bounded, passive display metadata. These entries never authorize voice/MLS,
//! open a device, or request an account/member subscription.
use crate::{
    model::{User, VoiceMember, VoiceState},
    social::List,
};
use serde::Deserialize;

pub const MEMBER_BATCH_LIMIT: usize = 256;

#[derive(Clone, Deserialize, Default)]
pub struct Supplement {
    #[serde(default)]
    pub guilds: List<GuildRoster, { crate::protocol::MAX_GUILDS }>,
    #[serde(default)]
    pub users: List<User, { crate::social::USER_LIMIT }>,
    #[serde(default)]
    pub merged_presences: crate::social::MergedPresences,
    #[serde(default)]
    pub merged_members: Startup<VoiceMember, {crate::member_directory::MAX_MEMBERS}>,
}

/// Positional startup arrays must retain malformed slots. Dropping one slot
/// would silently attach every subsequent member/presence to the wrong guild.
/// Both per-guild and aggregate admission are bounded while decoding.
#[derive(Clone)]
pub struct Startup<T,const TOTAL:usize> {
    pub batches: Vec<Option<List<T,MEMBER_BATCH_LIMIT>>>,
    pub omitted: usize,
}
impl<T,const TOTAL:usize> Default for Startup<T,TOTAL> {
    fn default()->Self {Self{batches:Vec::new(),omitted:0}}
}
impl<'de,T:serde::de::DeserializeOwned,const TOTAL:usize> Deserialize<'de> for Startup<T,TOTAL> {
    fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error> {
        struct V<T,const TOTAL:usize>(std::marker::PhantomData<T>);
        impl<'de,T:serde::de::DeserializeOwned,const TOTAL:usize> serde::de::Visitor<'de> for V<T,TOTAL> {
            type Value=Startup<T,TOTAL>;
            fn expecting(&self,f:&mut std::fmt::Formatter)->std::fmt::Result{f.write_str("bounded guild batches")}
            fn visit_seq<A:serde::de::SeqAccess<'de>>(self,mut seq:A)->Result<Self::Value,A::Error>{
                let mut out=Startup::default();let mut retained=0;
                while out.batches.len()<crate::protocol::MAX_GUILDS {
                    let Some(raw)=seq.next_element::<Box<serde_json::value::RawValue>>()? else{return Ok(out);};
                    let batch=serde_json::from_str::<List<T,MEMBER_BATCH_LIMIT>>(raw.get()).ok().filter(|b|b.valid);
                    if let Some(mut batch)=batch {
                        let keep=batch.items.len().min(TOTAL.saturating_sub(retained));
                        batch.omitted=batch.omitted.saturating_add(batch.items.len()-keep);
                        batch.items.truncate(keep);batch.items.shrink_to_fit();retained+=keep;
                        out.omitted=out.omitted.saturating_add(batch.omitted);
                        out.batches.push(Some(batch));
                    }else{out.omitted=out.omitted.saturating_add(1);out.batches.push(None);}
                }
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some(){out.omitted=out.omitted.saturating_add(1);}
                Ok(out)
            }
        }
        d.deserialize_seq(V::<T,TOTAL>(std::marker::PhantomData))
    }
}

#[derive(Clone, Deserialize)]
pub struct GuildRoster {
    #[serde(deserialize_with = "crate::model::bounded_id")]
    pub id: String,
    #[serde(default)]
    pub voice_states: List<DisplayVoice, MEMBER_BATCH_LIMIT>,
}

/// Session IDs in startup display snapshots are never used for voice pairing.
#[derive(Clone)]
pub struct DisplayVoice(pub VoiceState);
impl<'de> Deserialize<'de> for DisplayVoice {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut voice = VoiceState::deserialize(d)?;
        zeroize::Zeroize::zeroize(&mut voice.session_id);
        Ok(Self(voice))
    }
}

#[derive(Clone)]
pub struct GuildMembers {
    pub snapshot:bool,
    pub presences:Vec<crate::social::Presence>,
    pub guild_id: String,
    pub members: List<VoiceMember, MEMBER_BATCH_LIMIT>,
}
impl<'de> Deserialize<'de> for GuildMembers {
    fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error>{
        #[derive(Deserialize)]
        struct Wire {
            #[serde(deserialize_with="crate::model::bounded_id")] guild_id:String,
            #[serde(default)] members:List<VoiceMember,MEMBER_BATCH_LIMIT>,
            #[serde(default)] presences:List<crate::social::Presence,MEMBER_BATCH_LIMIT>,
        }
        let mut wire=Wire::deserialize(d)?;
        let budget=crate::access::Budget::default();
        for member in &mut wire.members.items {
            let mut access=crate::access::Member{roles:std::mem::take(&mut member.roles.0),timeout:Default::default(),confirmed:false};
            budget.member(&mut access);member.roles.0=access.roles;
        }
        Ok(Self{guild_id:wire.guild_id,members:wire.members,snapshot:true,presences:wire.presences.items})
    }
}

/// A member update is one member, whereas a chunk contains an array. Unknown
/// member/role/profile fields are not retained in this display-only path.
pub fn member_update(data: &str) -> Result<GuildMembers, serde_json::Error> {
    #[derive(Deserialize)]
    struct Update {
        #[serde(deserialize_with = "crate::model::bounded_id")]
        guild_id: String,
    }
    let update: Update = serde_json::from_str(data)?;
    // Deserialize the member directly from JSON: serde flatten buffers fields
    // in ContentDeserializer, which cannot preserve RawValue streaming lists.
    let member:VoiceMember=serde_json::from_str(data)?;
    Ok(GuildMembers {
        snapshot:false,presences:Vec::new(),
        guild_id: update.guild_id,
        members: List {
            items: vec![member],
            valid: true,
            omitted: 0,
        },
    })
}

/// Aggregate presence admission shared by every guild in one READY parser.
/// Member arrays are independently bounded to 256 per guild so that the
/// authenticated user's permission record can be found before the display
/// cache applies its smaller fair READY quota.
#[derive(Clone,Default)]
pub(crate) struct DisplayBudget(std::rc::Rc<std::cell::Cell<usize>>);
impl DisplayBudget {
    fn trim<T,const N:usize>(&self,list:&mut List<T,N>,cap:usize) {
        let used=self.0.get();let keep=list.items.len().min(cap.saturating_sub(used));
        list.omitted=list.omitted.saturating_add(list.items.len()-keep);
        list.items.truncate(keep);list.items.shrink_to_fit();
        self.0.set(used+keep);
    }
    pub fn presences<const N:usize>(&self,list:&mut List<crate::social::Presence,N>){self.trim(list,crate::social::SOCIAL_LIMIT);}
}
