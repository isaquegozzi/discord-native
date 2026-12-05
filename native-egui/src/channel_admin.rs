//! Independently authored, bounded channel administration requests.
//! Public contracts: developers/resources/{guild,channel}; no I/O here.
use crate::{
    model::Channel,
    permissions::{Decision, Id},
    state::AppState,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Create {
        guild: String,
        kind: u8,
        name: String,
        parent: Option<String>,
    },
    Rename {
        guild: String,
        channel: String,
        kind: u8,
        name: String,
    },
}
impl Operation {
    pub fn guild(&self) -> &str {
        match self {
            Self::Create { guild, .. } | Self::Rename { guild, .. } => guild,
        }
    }
    pub fn kind(&self) -> u8 {
        match self {
            Self::Create { kind, .. } | Self::Rename { kind, .. } => *kind,
        }
    }
    pub fn name(&self) -> &str {
        match self {
            Self::Create { name, .. } | Self::Rename { name, .. } => name,
        }
    }
    pub fn validate(&self) -> bool {
        self.guild().parse::<Id>().is_ok()
            && matches!(self.kind(), 0 | 2 | 4)
            && valid_name(self.name())
            && match self {
                Self::Create { kind, parent, .. } => parent
                    .as_deref()
                    .is_none_or(|id| *kind != 4 && id.parse::<Id>().is_ok()),
                Self::Rename { channel, .. } => channel.parse::<Id>().is_ok(),
            }
    }
    /// Current received context is checked at both form and command boundaries.
    pub fn decision(&self, state: &AppState) -> Decision {
        if !self.validate() {
            return Decision::Denied;
        }
        let Some(guild) = state
            .guilds
            .iter()
            .find(|g| g.id == self.guild() && !g.unavailable)
        else {
            return Decision::Unknown;
        };
        match self {
            Self::Create { parent, .. } => {
                let base = state.guild_manage_channels(self.guild());
                if let Some(parent) = parent {
                    if !guild.channels.iter().any(|c| {
                        c.id == *parent
                            && c.kind == 4
                            && c.guild_id.as_deref() == Some(self.guild())
                    }) {
                        return Decision::Unknown;
                    }
                    base.and(state.channel_permissions(parent).actions.manage_channels)
                } else {
                    base
                }
            }
            Self::Rename { channel, kind, .. } => {
                if !guild.channels.iter().any(|c| {
                    c.id == *channel
                        && c.kind == *kind
                        && c.guild_id.as_deref() == Some(self.guild())
                }) {
                    return Decision::Unknown;
                }
                state.channel_permissions(channel).actions.manage_channels
            }
        }
    }
    pub fn accepts(&self, channel: &Channel) -> bool {
        channel.id.parse::<Id>().is_ok()
            && channel.guild_id.as_deref() == Some(self.guild())
            && channel.kind == self.kind()
            && valid_name(&channel.name)
            && match self {
                Self::Create { parent, .. } => &channel.parent_id == parent,
            Self::Rename { channel: id, name, .. } => &channel.id == id && &channel.name == name,
            }
    }
}
pub fn valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name == name.trim()
        && name.chars().count() <= 100
        && !name.chars().any(char::is_control)
}
