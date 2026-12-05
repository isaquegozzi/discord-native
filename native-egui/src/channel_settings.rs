//! Independent single-field Modify Channel operations. No network or cache writes.
//! https://docs.discord.com/developers/resources/channel#modify-channel
use crate::{model::Channel, permissions::{Decision, Id}, state::AppState};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Setting {
    Topic(Option<String>),
    Slowmode(u32),
    Bitrate(u32),
    UserLimit(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edit {
    pub guild: String,
    pub channel: String,
    pub kind: u8,
    pub setting: Setting,
}

impl Edit {
    pub fn validate(&self) -> bool {
        self.guild.parse::<Id>().is_ok() && self.channel.parse::<Id>().is_ok()
            && match &self.setting {
                Setting::Topic(t) => matches!(self.kind, 0 | 5)
                    && t.as_ref().is_none_or(|v| v.chars().count() <= 1024
                        && v.len() <= 4096
                        && !v.chars().any(|c| c.is_control() && c != '\n')),
                // According to the guild-channel JSON params, announcement is
                // not a supported slowmode target. Stage is out of local scope.
                Setting::Slowmode(s) => matches!(self.kind, 0 | 2) && *s <= 21600,
                // A conservative local cap without evidence of a guild's
                // entitlement to higher bitrate. The API may enforce a lower
                // guild-specific cap; do not assume this request will succeed.
                Setting::Bitrate(b) => self.kind == 2 && (8000..=96000).contains(b),
                Setting::UserLimit(n) => self.kind == 2 && *n <= 99,
            }
    }

    pub fn decision(&self, state: &AppState) -> Decision {
        if !self.validate() { return Decision::Denied; }
        let Some(guild) = state.guilds.iter().find(|g| g.id == self.guild && !g.unavailable)
            else { return Decision::Unknown; };
        if !guild.channels.iter().any(|c| c.id == self.channel && c.kind == self.kind
            && c.guild_id.as_deref() == Some(self.guild.as_str())) { return Decision::Unknown; }
        state.channel_permissions(&self.channel).actions.manage_channels
    }

    pub fn payload(&self) -> Option<serde_json::Value> {
        if !self.validate() { return None; }
        use serde_json::json;
        Some(match &self.setting {
            Setting::Topic(v) => json!({"topic":v}),
            Setting::Slowmode(v) => json!({"rate_limit_per_user":v}),
            Setting::Bitrate(v) => json!({"bitrate":v}),
            Setting::UserLimit(v) => json!({"user_limit":v}),
        })
    }

    /// Validate the exact field echoed by HTTP without changing Gateway state.
    /// A missing property is Unknown, never success.
    pub fn accepts(&self, response: &Channel) -> bool {
        self.validate() && response.id == self.channel && response.kind == self.kind
            && response.guild_id.as_deref() == Some(self.guild.as_str())
            && match &self.setting {
                // Clearing topic with null and missing field look alike in
                // a flat Option; the REST decoder verifies field presence.
                Setting::Topic(v) => response.topic.as_ref() == v.as_ref(),
                Setting::Slowmode(v) => response.rate_limit_per_user == Some(*v),
                Setting::Bitrate(v) => response.bitrate == Some(*v),
                Setting::UserLimit(v) => response.user_limit == Some(*v),
            }
    }
}
