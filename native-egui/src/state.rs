use crate::model::{Channel, Guild, Message, User, VoiceState};
use std::collections::VecDeque;

pub const MESSAGE_LIMIT: usize = 512;
pub const CONTENT_LIMIT: usize = crate::protocol::MAX_CONTENT_BYTES;
pub const COMPOSER_LIMIT: usize = 2000;

pub const VOICE_PARTICIPANT_LIMIT:usize=256;
/// UI roster only. Never used as MLS membership authorization; that requires
/// Clients Connect from the authenticated voice WebSocket.
#[derive(Clone)]
pub struct VoiceParticipant {
    pub guild_id:Option<String>, pub channel_id:String, pub user:User,
    pub mute:bool, pub deaf:bool,
    pub self_mute:Option<bool>, pub self_deaf:Option<bool>, pub suppress:Option<bool>,
    /// Guild nickname is separate from the global identity and survives later
    /// user hydration. Never insert a guild nickname into the global cache.
    pub nick:Option<String>,
}
impl VoiceParticipant {
    pub fn muted(&self)->bool {self.mute||self.deaf||self.self_mute==Some(true)||self.self_deaf==Some(true)}
    pub fn deafened(&self)->bool {self.deaf||self.self_deaf==Some(true)}
}

/// Viewer-side screen-share admission. Display-only facts: the value is set
/// from correlated worker events, never from the roster.
///
/// `VoiceParticipant` above is UI roster only and is never read here. A proven
/// live stream requires `discovery` admission against an authenticated voice
/// membership that does not exist yet, so every watch request resolves to
/// `Blocked`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WatchPhase {
    /// No verified `StreamAnnounce` for this channel. The honest label is
    /// "Transmissão indisponível"; there is nothing to watch.
    #[default]
    Unavailable,
    /// A verified `StreamAnnounce` was seen. `stream_id` is an opaque 16-byte
    /// presence identifier: not a key, not an authorization.
    Announced { stream_id: [u8; 16] },
    /// A correlated admission request is in flight.
    Joining,
    /// Terminal until a pinned `PeerBinding` and an authenticated voice
    /// membership exist. The UI shows `reason` and decodes nothing.
    Blocked { reason: &'static str },
    /// Reached only through a verified media path. No producer exists yet.
    Watching,
}

/// Broadcaster state. A UI click is only an intent; a live session requires a
/// verified Native peer admission, an active encoder and an authenticated media
/// transport. No code may promote `Requested` into `Live` using a voice roster.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BroadcastPhase {
    #[default]
    Idle,
    Requested,
    Blocked { reason: &'static str },
    Live,
}

/// Bounded screen-share facts for one channel. No keys, payloads, signed URLs
/// or pipewire fds live here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScreenShare {
    /// Channel the facts belong to, as an opaque id.
    pub channel: String,
    pub watch: WatchPhase,
    pub broadcast: BroadcastPhase,
}

impl ScreenShare {
    /// The ONLY source of the "AO VIVO" badge. A stream is proven live only
    /// when a verified media path exists and live voice is supported; neither
    /// holds yet, so this is always false today.
    pub fn is_proven_live(&self) -> bool {
        matches!(self.broadcast, BroadcastPhase::Live)
    }

    /// Media facts never survive a reconnect, leave or account switch.
    pub fn reset_transport(&mut self) {
        self.channel.clear();
        self.watch = WatchPhase::Unavailable;
        self.broadcast = BroadcastPhase::Idle;
    }
}

#[derive(Clone, Default)]
pub struct AppState {
    pub member_list:crate::member_list::MemberList,
    pub user: User,
    pub guilds: Vec<Guild>,
    pub members: Vec<User>,
    pub private_channels: Vec<Channel>,
    pub social:crate::social::SocialState,
    pub directory:crate::member_directory::Directory,
    pub reading:crate::read_state::ReadState,
    pub pins:crate::social::Pins,
    pub selected_guild: usize,
    pub selected_channel: String,
    pub messages: VecDeque<Message>,
    /// The retained window evicted recent messages while paging backwards.
    /// A correlated latest-page replacement must reset this before merging live rows.
    pub history_detached: bool,
    /// New activity outside the detached window; no extra message body is retained.
    pub history_recent_activity: bool,
    /// IDs deleted in the selected channel while a REST history page may be in flight.
    /// Bounded to the same retention budget as the local message timeline.
    pub deleted_message_ids: VecDeque<String>,
    pub voice: Option<VoiceState>,
    pub voice_participants: Vec<VoiceParticipant>,
    /// Screen-share facts. Its own field on purpose: `voice_participants` is
    /// display-only and never authorizes watching.
    pub screen_share: ScreenShare,
    /// Recent incremental identities fence delayed guild/startup snapshots,
    /// including leaves. At capacity, stop accepting either snapshot source
    /// until a fresh READY; unfenced identities may have newer updates too.
    pub voice_roster_updates:VecDeque<(String,String)>,
    pub voice_supplement_blocked:bool,
    pub voice_roster_incomplete:bool,
    pub locally_authenticated: bool,
    pub total_history: usize,
    pub timeline_revision:u64,
    /// Local retention omissions, reset on a fresh READY.
    pub omitted_guilds: usize,
    pub omitted_channels: usize,
    pub permissions_suspended:bool,
}

impl AppState {
    /// Expose only observations for a current, accessible text conversation.
    /// Counts describe received metadata, not push eligibility or unread totals.
    pub fn channel_reading(&self, channel:&Channel)->crate::read_state::Received {
        if !matches!(channel.kind,0|1|3|5) || !self.channel_permissions(&channel.id).actions.view.is_allowed() {
            return Default::default();
        }
        self.reading.get(&self.user.id,&channel.id)
    }
    /// Guild-scoped retention facts for the members UI. Always describes partial
    /// display observations, never the guild's full member population.
    pub fn display_status(&self,guild:Option<&str>,user:&str)->crate::social::Status {
        if user==self.user.id&&self.social.own_status!=crate::social::Status::Unknown {return self.social.own_status;}
        match guild {
            Some(g)=>{
                if self.member_list.guild==g&&self.member_list.received {
                    if let Some(status)=self.member_list.status(user){return status;}
                }
                self.social.guild_presence(g,user)
            },
            None=>self.social.presence(user),
        }
    }
    pub fn guild_member_coverage(&self, guild:&str)->Option<crate::member_directory::GuildCoverage> {
        self.guilds.iter().any(|g|g.id==guild&&!g.unavailable)
            .then(||self.directory.coverage(guild))
    }
    /// Prioritize members from this guild as *future permitted events arrive*.
    /// No member requests are sent; this only controls bounded cache admission.
    pub fn focus_guild_members(&mut self, guild:&str)->bool {
        if !self.guilds.iter().any(|g|g.id==guild&&!g.unavailable) {return false;}
        self.directory.focus_guild(Some(guild));
        true
    }
    fn forget_guild_reading(&mut self, guild:&str) {
        if let Some(g)=self.guilds.iter().find(|g|g.id==guild) {
            for c in &g.channels {self.reading.remove(&c.id);}
        }
    }
    pub fn member_name<'a>(&'a self,guild:&str,user:&'a User)->&'a str {
        let user=self.social.user(&user.id).unwrap_or(user);
        self.directory.get(guild,&user.id).and_then(|m|m.nick.as_deref()).filter(|n|!n.is_empty())
            .or_else(||user.global_name.as_deref().filter(|n|!n.is_empty()))
            .unwrap_or(if user.username.is_empty(){"Nome indisponível"}else{&user.username})
    }
    pub fn member_color(&self,guild:&str,user:&str)->Option<u32> {
        let member=self.directory.get(guild,user)?;
        if member.roles.coverage()!=crate::permissions::Coverage::Complete{return None;}
        let roles=&self.guilds.iter().find(|g|g.id==guild&&!g.unavailable)?.access.roles.display;
        if member.roles.ids().iter().any(|id|!roles.iter().any(|r|&r.id==id)){return None;}
        let guild_id=guild.parse::<crate::permissions::Id>().ok();
        roles.iter().filter(|r|r.color!=0 && (member.roles.contains(r.id)||Some(r.id)==guild_id))
            .max_by_key(|r|(r.position,std::cmp::Reverse(r.id))).map(|r|r.color)
    }
    /// Permission decisions are derived from current received metadata only.
    pub fn channel_permissions(&self,id:&str)->crate::permissions::Evaluation {
        self.channel_permissions_at(id,crate::access::now_millis())
    }
    pub fn channel_permissions_at(&self,id:&str,now_ms:i64)->crate::permissions::Evaluation {
        use crate::permissions as p;
        if self.permissions_suspended{return p::Evaluation::default();}
        if self.private_channels.iter().any(|c|c.id==id&&c.guild_id.is_none()&&matches!(c.kind,1|3)) {
            return p::Evaluation{actions:p::ChannelActions{view:p::Decision::Allowed,send:p::Decision::Allowed,attach:p::Decision::Allowed,embed:p::Decision::Allowed,read_pins:p::Decision::Allowed,pin_messages:p::Decision::Allowed,..Default::default()},..Default::default()};
        }
        let Some(guild)=self.guilds.iter().find(|g|g.channels.iter().any(|c|c.id==id)) else{return p::Evaluation::default();};
        if guild.unavailable{return p::Evaluation::default();}
        let Some(channel)=guild.channels.iter().find(|c|c.id==id&&c.guild_id.as_deref()==Some(guild.id.as_str())) else{return p::Evaluation::default();};
        let (Ok(guild_id),Ok(user_id),Ok(channel_id))=(guild.id.parse(),self.user.id.parse(),channel.id.parse()) else{return p::Evaluation::default();};
        let source=guild.access.member.clone().unwrap_or_default();
        let identity_confirmed=source.confirmed||guild.access.owner_id==Some(user_id);
        let member=p::Member{guild_id,user_id,roles:source.roles,timeout:source.timeout.at(now_ms)};
        let context=p::Guild{id:guild_id,owner_id:guild.access.owner_id,roles:guild.access.roles.catalog.clone()};
        let channel=p::Channel{guild_id,id:channel_id,kind:p::ChannelKind::from_wire(channel.kind.into()),data:channel.flags.data(),overwrites:channel.permission_overwrites.0.clone()};
        let result=p::evaluate(&context,&member,&channel);
        if identity_confirmed {result}else{p::Evaluation{everyone_view:result.everyone_view,..Default::default()}}
    }
    pub fn guild_manage_channels(&self,id:&str)->crate::permissions::Decision {
        use crate::permissions as p;
        if self.permissions_suspended{return p::Decision::Unknown;}
        let Some(g)=self.guilds.iter().find(|g|g.id==id&&!g.unavailable) else{return p::Decision::Unknown;};
        let (Ok(guild_id),Ok(user_id))=(g.id.parse(),self.user.id.parse()) else{return p::Decision::Unknown;};
        let source=g.access.member.clone().unwrap_or_default();
        if !source.confirmed&&g.access.owner_id!=Some(user_id){return p::Decision::Unknown;}
        let member=p::Member{guild_id,user_id,roles:source.roles,timeout:source.timeout.at(crate::access::now_millis())};
        let context=p::Guild{id:guild_id,owner_id:g.access.owner_id,roles:g.access.roles.catalog.clone()};
        p::guild_permission(&context,&member,p::Permission::ManageChannels)
    }
    fn admit_guild_permissions(&self,guild:&mut Guild) {
        let mut roles=0usize;let mut rules=0usize;let mut members=0usize;
        for g in self.guilds.iter().filter(|g|g.id!=guild.id) {
            roles+=g.access.roles.catalog.len();
            rules+=g.channels.iter().map(|c|c.permission_overwrites.0.entries().len()).sum::<usize>();
            members+=g.access.member.as_ref().map_or(0,|m|m.roles.ids().len());
        }
        guild.access.roles.trim(crate::access::ROLE_BUDGET.saturating_sub(roles));
        if let Some(m)=&mut guild.access.member{m.trim(crate::access::MEMBER_ROLE_BUDGET.saturating_sub(members));}
        for c in &mut guild.channels {
            c.permission_overwrites.trim(crate::access::OVERWRITE_BUDGET.saturating_sub(rules));
            rules+=c.permission_overwrites.0.entries().len();
        }
    }
    pub fn select_channel(&mut self, id: String) {
        if !id.is_empty() && !self.channel_is_selectable(&id) {return;}
        if let Some(index)=self.guilds.iter().position(|g|g.channels.iter().any(|c|c.id==id)) {
            self.selected_guild=index;
            self.directory.focus_guild(Some(&self.guilds[index].id));
        } else if self.selected_guild>=self.guilds.len() {
            self.selected_guild=0;
        }
        if self.private_channels.iter().any(|c|c.id==id) || id.is_empty(){self.directory.focus_guild(None);}
        self.pins.clear();
        if self.selected_channel!=id {self.member_list.clear();}
        self.selected_channel = id;
        self.messages.clear();
        self.history_detached=false;
        self.history_recent_activity=false;
        self.deleted_message_ids.clear();
        self.timeline_revision=self.timeline_revision.wrapping_add(1);
        self.members.clear();
    }
    pub fn apply_gateway(&mut self, event: crate::protocol::GatewayEvent) {
        use crate::protocol::GatewayEvent;
        match event {
            GatewayEvent::Ready(ready) => {
                let same_user=self.user.id==ready.user.id;
                let previous_guild=self.guilds.get(self.selected_guild).map(|g|g.id.clone());
                if !same_user {self.select_channel(String::new());}
                self.reading.reset(&ready.user.id,ready.read_state);
                self.user = ready.user;
                self.permissions_suspended=false;
                // A fresh READY cannot reclassify a detached old window as current.
                if self.history_detached {
                    self.messages.clear();self.members.clear();
                    self.timeline_revision=self.timeline_revision.wrapping_add(1);
                }
                self.history_detached=false;
                self.history_recent_activity=false;
                self.deleted_message_ids.clear();
                self.voice=None;
                self.voice_participants.clear();
                self.voice_roster_updates.clear();
                self.screen_share.reset_transport();
                self.voice_supplement_blocked=false;
                self.voice_roster_incomplete=false;
                self.guilds.clear();
                self.directory=Default::default();
                self.member_list.clear();
                self.private_channels = ready.private_channels;
                self.pins.clear();
                self.social.apply_snapshot(ready.social,true);
                self.social.upsert_user(self.user.clone());
                self.hydrate_private_channels();
                self.sort_dms_by_activity();
                self.omitted_guilds = ready.omitted_guilds;
                // Guild-local omissions are already included in READY's total.
                // apply_guild below adds those back as each guild enters state.
                let guild_omissions = ready
                    .guilds
                    .iter()
                    .fold(0usize, |n, g| n.saturating_add(g.omitted_channels));
                self.omitted_channels = ready.omitted_channels.saturating_sub(guild_omissions);
                self.omitted_channels = self.omitted_channels.saturating_add(
                    self.private_channels
                        .len()
                        .saturating_sub(crate::protocol::MAX_CHANNELS),
                );
                if self.private_channels.len() > crate::protocol::MAX_CHANNELS {
                    self.private_channels
                        .truncate(crate::protocol::MAX_CHANNELS);
                    self.private_channels.shrink_to_fit();
                }
                for channel in &mut self.private_channels {
                    compact_channel(channel);
                }
                for guild in ready.guilds {
                    self.apply_guild(guild,true);
                }
                if same_user {
                    if let Some(index)=previous_guild.and_then(|id|self.guilds.iter().position(|g|g.id==id)) {
                        self.selected_guild=index;
                    }
                }
                self.reconcile_channel_selection();
                self.select_first_channel();
                self.locally_authenticated = true;
            }
            GatewayEvent::RoleUpdate(update)=>{
                if let Some(g)=self.guilds.iter_mut().find(|g|g.id==update.guild_id){
                    let role=crate::permissions::Role{id:update.role.id.0,permissions:update.role.permissions.0};
                    let display=crate::access::RoleDisplay::from(&update.role);
                    g.access.roles.display=g.access.roles.display.iter().filter(|r|r.id!=role.id).cloned().chain(std::iter::once(display)).collect();
                    let mut entries=g.access.roles.catalog.entries().iter().copied().filter(|r|r.id!=role.id).collect::<Vec<_>>();
                    entries.push(role);g.access.roles.catalog=crate::permissions::RoleCatalog::new(entries).unwrap_or_default();
                    if g.access.roles.catalog.is_empty(){g.access.roles.display=Default::default();}
                }
                let mut remaining=crate::access::ROLE_BUDGET;
                for g in &mut self.guilds {g.access.roles.trim(remaining);remaining=remaining.saturating_sub(g.access.roles.catalog.len());}
                self.reconcile_channel_selection();
            },
            GatewayEvent::RoleDelete(update)=>{
                if let Some(g)=self.guilds.iter_mut().find(|g|g.id==update.guild_id){
                    g.access.roles.catalog=crate::permissions::RoleCatalog::new(g.access.roles.catalog.entries().iter().copied().filter(|r|r.id!=update.role_id.0)).unwrap_or_default();
                    g.access.roles.display=g.access.roles.display.iter().filter(|r|r.id!=update.role_id.0).cloned().collect();
                }
                self.reconcile_channel_selection();
            },
            GatewayEvent::GuildAccessUpdate(update)=>{
                if let Some(g)=self.guilds.iter_mut().find(|g|g.id==update.id){
                    if let Some(owner)=update.owner_id {g.access.owner_id=owner.map(|id|id.0);}
                    if let Some(name)=update.name {g.name=name;}
                    if let Some(icon)=update.icon {g.icon=icon;}
                    if let Some(banner)=update.banner {g.banner=banner;}
                }
                self.reconcile_channel_selection();
            },
            GatewayEvent::GuildMemberRemoved{guild,user}=>{
                self.member_list.remove_user(&guild,&user);
                if user==self.user.id&&self.member_list.guild==guild{self.member_list.clear();}
                self.directory.remove(&guild,&user);
                self.social.guild_presences.remove(&(guild.clone(),user.clone()));
                self.voice_participants.retain(|p|p.guild_id.as_deref()!=Some(guild.as_str())||p.user.id!=user);
                if user==self.user.id {self.forget_guild_reading(&guild);self.directory.remove_guild(&guild);self.social.guild_presences.retain(|(g,_),_|g!=&guild);if let Some(g)=self.guilds.iter_mut().find(|g|g.id==guild){g.unavailable=true;g.access=Default::default();}}
                self.reconcile_channel_selection();
            },
            GatewayEvent::MessageNotice(notice)=>{
                if notice.author.id!=self.user.id&&!self.permissions_suspended {
                    if let Some(channel)=self.private_channels.iter().chain(self.guilds.iter().flat_map(|g|&g.channels)).find(|c|c.id==notice.channel_id) {
                        let visible=self.channel_permissions(&channel.id).actions.view.is_allowed();
                        let dm=matches!(channel.kind,1|3);
                        let direct=notice.mentions.items.iter().any(|u|u.id==self.user.id);
                        let role=self.guilds.iter().find(|g|g.channels.iter().any(|c|c.id==channel.id))
                            .and_then(|g|g.access.member.as_ref()).is_some_and(|m|notice.mention_roles.items.iter()
                                .filter_map(|r|crate::read_state::id(&r.0)).any(|r|m.roles.ids().iter().any(|id|id.get()==r)));
                        if visible {self.reading.notice(&self.user.id,&channel.id,&notice.id,dm||direct||role||notice.mention_everyone,channel.last_message_id.as_deref());}
                    }
                }
            },
            GatewayEvent::ReadAck(update)=>self.reading.ack(&self.user.id,update),
            GatewayEvent::ReadInvalidated=>self.reading.invalidate(),
            GatewayEvent::Resumed=>{self.permissions_suspended=false;self.reading.resumed();},
            GatewayEvent::AccessInvalidated(guild)=>{
                if guild.as_ref().is_none_or(|g|g==&self.member_list.guild){self.member_list.clear();}
                let affected=self.guilds.iter().filter(|g|guild.as_ref().is_none_or(|id|id==&g.id)).map(|g|g.id.clone()).collect::<Vec<_>>();
                for id in affected{self.forget_guild_reading(&id);self.directory.remove_guild(&id);}
                for g in &mut self.guilds {if guild.as_ref().is_none_or(|id|id==&g.id){g.access=Default::default();for c in &mut g.channels{c.flags=crate::access::Flags(None);c.permission_overwrites=Default::default();}}}
                self.reconcile_channel_selection();
            },
            GatewayEvent::GuildCreate(guild) => {
                let select_first=self.selected_channel.is_empty();
                self.apply_guild(guild,false);
                self.reconcile_channel_selection();
                if select_first {self.select_first_channel();}
            },
            GatewayEvent::MessageCreate(message) => {
                // A message changes activity, never a received reading cursor.
                if let Some(id)=crate::read_state::id(&message.id) {
                    for c in self.guilds.iter_mut().flat_map(|g|&mut g.channels).filter(|c|c.id==message.channel_id) {
                        if c.last_message_id.as_deref().and_then(crate::read_state::id).is_none_or(|old|old<id) {
                            c.last_message_id=Some(message.id.clone());
                        }
                    }
                }

                if !message.channel_id.is_empty() && message.channel_id == self.selected_channel
                    && (!self.history_detached || self.messages.iter().any(|m|m.id==message.id))
                    && self.members.len() < 64
                    && !self.members.iter().any(|u| u.id == message.author.id)
                {
                    self.members.push(message.author.clone());
                }
                if self.push_message(message) {
                    self.total_history = self.total_history.saturating_add(1);
                }
            }
            GatewayEvent::MessageUpdate(update) => {
                if let Some(content)=&update.content {
                    for m in self.messages.iter_mut().chain(self.pins.page.items.iter_mut().map(|p|&mut p.message)) {
                        if m.channel_id==update.channel_id&&m.interaction.message_reference.as_ref().is_some_and(|r|r.message_id.as_deref()==Some(update.id.as_str())&&r.channel_id.as_deref().is_none_or(|c|c==update.channel_id)) {
                            if let Some(Some(preview))=&mut m.interaction.referenced_message {
                                if preview.id==update.id {preview.content=content.chars().take(300).collect();if let Some(author)=&update.author{preview.author=author.clone();}}
                            }
                        }
                    }
                    self.timeline_revision=self.timeline_revision.wrapping_add(1);
                }
                if self.pins.channel==update.channel_id&&self.pins.page.items.iter().any(|p|p.message.id==update.id){self.pins.stale=true;}
                if update.pinned==Some(false){self.pins.page.items.retain(|p|p.message.id!=update.id||p.message.channel_id!=update.channel_id);}
                for pin in &mut self.pins.page.items {
                    let message=&mut pin.message;
                    if message.channel_id!=update.channel_id||message.id!=update.id{continue;}
                    message.interaction.forward_kind=None;
                    if let Some(content)=&update.content{
                        message.content=content.clone();message.interaction.revision=self.timeline_revision;
                        message.interaction.mention_users.clear();message.interaction.mention_roles.clear();
                        message.interaction.mention_everyone=false;
                    }
                    if let Some(author)=&update.author{message.author=author.clone();}
                    if let Some(timestamp)=&update.timestamp{message.timestamp=timestamp.clone();}
                    if let Some(attachments)=&update.attachments{message.attachments=attachments.clone();}
                    if let Some(embeds)=&update.embeds{message.embeds=embeds.clone();}
                    if let Some(pinned)=update.pinned{message.pinned=pinned;}
                    if let Some(edited)=&update.edited_timestamp{message.interaction.edited_timestamp=Some(edited.clone());}
                    if let Some(reactions)=&update.reactions{message.interaction.reactions=reactions.clone();message.interaction.reaction_revision=self.timeline_revision.wrapping_add(1);}
                }
                if update.channel_id == self.selected_channel {
                    if let Some(existing) = self.messages.iter().find(|m| m.id == update.id) {
                        let mut message = existing.clone();
                        message.interaction.forward_kind=None;
                        if let Some(content) = update.content {
                            message.content = content;
                            // This partial event carries no replacement mention
                            // metadata. Old identities must not resolve new text.
                            message.interaction.mention_users.clear();
                            message.interaction.mention_roles.clear();
                            message.interaction.mention_everyone=false;
                        }
                        if let Some(author) = update.author {
                            message.author = author;
                        }
                        if let Some(timestamp) = update.timestamp {
                            message.timestamp = timestamp;
                        }
                        if let Some(attachments) = update.attachments {
                            message.attachments = attachments;
                        }
                        if let Some(pinned)=update.pinned{message.pinned=pinned;}
                        if let Some(embeds)=update.embeds{message.embeds=embeds;}
                        if let Some(edited)=update.edited_timestamp{message.interaction.edited_timestamp=Some(edited);}
                        if let Some(reactions)=update.reactions{message.interaction.reactions=reactions;}
                        self.push_message(message);
                    }
                }
            }
            GatewayEvent::SocialPartial=>self.social.omitted=self.social.omitted.saturating_add(1),
            GatewayEvent::SocialSnapshot(snapshot)=>{
                let metadata=!snapshot.users.is_empty()||snapshot.relationships.is_some();
                if snapshot.presence_reset{self.member_list.clear_presence();}
                for presence in &snapshot.presences{self.member_list.update_presence(presence);}
                self.social.apply_snapshot(snapshot,false);
                if metadata{self.hydrate_private_channels();self.hydrate_voice_users();}
            },
            GatewayEvent::Relationship(relationship)=>{self.social.upsert_relationship(relationship);self.hydrate_private_channels();self.hydrate_voice_users();},
            GatewayEvent::RosterSupplement(supplement)=>self.apply_roster_supplement(supplement),
            GatewayEvent::GuildMembers(members)=>{
                if let Some(g)=self.guilds.iter_mut().find(|g|g.id==members.guild_id) {
                    if let Some(m)=crate::access::self_member(&members.members.items,&self.user.id) {g.access.member=Some(m);}
                    else if !members.members.valid||members.members.omitted>0 {g.access.member=None;}
                }
                // Enforce the self-membership aggregate after incremental updates.
                let mut remaining=crate::access::MEMBER_ROLE_BUDGET;
                for g in &mut self.guilds {if let Some(m)=&mut g.access.member{m.trim(remaining);remaining=remaining.saturating_sub(m.roles.ids().len());}}
                let snapshot=members.snapshot;self.apply_voice_members(members,snapshot);
                self.reconcile_channel_selection();
            },
            GatewayEvent::OwnStatus(status)=>self.social.own_status=status,
            GatewayEvent::MemberList(update)=>{
                let active=self.guilds.get(self.selected_guild).is_some_and(|g|g.id==update.guild_id&&!g.unavailable
                    &&g.channels.iter().any(|c|c.id==self.selected_channel));
                if active&&!self.permissions_suspended&&self.channel_permissions(&self.selected_channel).actions.view.is_allowed() {
                    self.member_list.apply(update);
                    let guild=self.member_list.guild.clone();
                    for (member,presence) in self.member_list.members() {
                        if self.directory.upsert(&guild,member,false) {
                            if let Some(user)=&member.user {self.social.upsert_user(user.clone());}
                        }
                        if let Some(presence)=presence {self.social.upsert_presence(presence);}
                    }
                }
            },
            GatewayEvent::RelationshipRemove(id)=>self.social.remove_relationship(&id.id),
            GatewayEvent::Presence(presence)=>{self.member_list.update_presence(&presence);self.social.upsert_presence(presence);},
            GatewayEvent::ChannelUpsert(channel)=>self.upsert_channel(channel),
            GatewayEvent::ChannelDelete(id)=>self.delete_channel(&id.id),
            GatewayEvent::PinsUpdate(channel)=>{if self.pins.channel==channel.channel_id{self.pins.mark_stale();}},
            GatewayEvent::MessageDelete(message)=>{
                if message.channel_id==self.selected_channel{
                    self.messages.retain(|m|m.id!=message.id);
                    for m in &mut self.messages {
                        if m.interaction.message_reference.as_ref().is_some_and(|r|r.message_id.as_deref()==Some(&message.id)&&r.channel_id.as_deref().is_none_or(|c|c==message.channel_id)) {
                            m.interaction.referenced_message=Some(None);
                        }
                    }
                    if !self.deleted_message_ids.contains(&message.id) {
                        if self.deleted_message_ids.len()==MESSAGE_LIMIT{self.deleted_message_ids.pop_front();}
                        self.deleted_message_ids.push_back(message.id.clone());
                    }
                    self.timeline_revision=self.timeline_revision.wrapping_add(1);
                }
                if message.channel_id==self.pins.channel{self.pins.page.items.retain(|p|p.message.id!=message.id);self.pins.mark_stale();}
            },
            GatewayEvent::ReactionAdd(reaction)=>self.apply_reaction(reaction,true),
            GatewayEvent::ReactionRemove(reaction)=>self.apply_reaction(reaction,false),
            GatewayEvent::ReactionsCleared(clear)=>{
                self.timeline_revision=self.timeline_revision.wrapping_add(1);
                for m in self.messages.iter_mut().chain(self.pins.page.items.iter_mut().map(|p|&mut p.message)) {
                    if m.channel_id==clear.channel_id&&m.id==clear.message_id {
                        if let Some(emoji)=&clear.emoji{m.interaction.reactions.retain(|r|!r.emoji.same(emoji));}
                        else{m.interaction.reactions.clear();}
                        m.interaction.reaction_revision=self.timeline_revision;
                    }
                }
            },
            GatewayEvent::VoiceStateUpdate(state) => {
                if let (Some(guild),Some(member))=(&state.guild_id,&state.member) {
                    if self.guilds.iter().any(|g|g.id==*guild&&!g.unavailable) && member.identity()==Some(state.user_id.as_str()) {
                        let missing=self.directory.get(guild,&state.user_id).is_none();
                        // Voice metadata is an observational seed; a later member
                        // snapshot may hydrate its roles. It never replaces roles received
                        // from guild/member metadata and never grants authorization.
                        if missing{self.directory.upsert(guild,member,true);}
                        if let Some(user)=&member.user {self.social.upsert_user(user.clone());}
                    }
                }
                if let Some(guild)=&state.guild_id {
                    let key=(guild.clone(),state.user_id.clone());
                    if !self.voice_roster_updates.contains(&key) {
                        if self.voice_roster_updates.len()<VOICE_PARTICIPANT_LIMIT {self.voice_roster_updates.push_back(key);}
                        else {self.voice_supplement_blocked=true;self.voice_roster_incomplete=true;}
                    }
                }
                self.apply_voice_state(state);
            },
            GatewayEvent::Reconnecting => {self.social.own_status=crate::social::Status::Unknown;self.member_list.clear();self.reading.reconnect();self.permissions_suspended=true;self.voice=None;self.voice_participants.clear();self.voice_roster_updates.clear();self.voice_supplement_blocked=true;self.social.clear_presences();self.pins.mark_stale();self.screen_share.reset_transport();},
            _ => {}
        }
    }
    fn hydrate_private_channels(&mut self){
        for channel in &self.private_channels {for user in &channel.recipients{self.social.upsert_user(user.clone());}}
        for channel in &mut self.private_channels {
            for id in &channel.recipient_ids {
                if id!=&self.user.id&&channel.recipients.len()<64&&!channel.recipients.iter().any(|u|&u.id==id){
                    if let Some(user)=self.social.user(id){channel.recipients.push(user.clone());}
                }
            }
            for user in &mut channel.recipients{if let Some(updated)=self.social.user(&user.id){*user=updated.clone();}}
        }
    }
    fn sort_dms_by_activity(&mut self){
        self.private_channels.sort_by_cached_key(|c|std::cmp::Reverse(dm_activity(c)));
    }
    fn note_dm_message(&mut self,channel_id:&str,message_id:&str){
        let Some(id)=message_id.parse::<u64>().ok()else{return;};
        let Some(index)=self.private_channels.iter().position(|c|c.id==channel_id)else{return;};
        if dm_activity(&self.private_channels[index]).is_some_and(|old|old>=id){return;}
        let mut channel=self.private_channels.remove(index);
        channel.last_message_id=Some(message_id.to_owned());
        let position=self.private_channels.partition_point(|c|dm_activity(c).is_some_and(|old|old>=id));
        self.private_channels.insert(position,channel);
    }
    /// Merge the fetched chronological page with events already accepted for
    /// this selection. Current copies win over an older HTTP snapshot.
    pub fn apply_history(&mut self,channel:&str,messages:Vec<Message>)->bool{
        if channel.is_empty()||channel!=self.selected_channel||!self.channel_is_selectable(channel)
            ||messages.len()>MESSAGE_LIMIT||messages.iter().any(|m|m.channel_id!=channel){return false;}
        for message in messages{
            if !self.deleted_message_ids.contains(&message.id)&&!self.messages.iter().any(|current|current.id==message.id){self.push_message(message);}
        }
        self.members.clear();
        for message in &self.messages{
            if self.members.len()<64&&!self.members.iter().any(|u|u.id==message.author.id){self.members.push(message.author.clone());}
        }
        self.timeline_revision=self.timeline_revision.wrapping_add(1);
        true
    }
    /// Return from a detached older window to a recent REST page without
    /// erasing deletions or accepted Gateway edits that raced the request.
    /// `select_channel` intentionally clears tombstones when changing channel;
    /// reusing it unconditionally for the *same* channel would resurrect rows
    /// deleted after the REST request began.
    pub fn replace_recent_history(&mut self,channel:&str,messages:Vec<Message>)->bool{
        if channel.is_empty()||channel!=self.selected_channel||!self.channel_is_selectable(channel)
            ||messages.len()>MESSAGE_LIMIT||messages.iter().any(|m|m.channel_id!=channel){return false;}
        let received:std::collections::HashSet<&str>=messages.iter().map(|m|m.id.as_str()).collect();
        let newest=messages.iter().filter_map(|m|m.id.parse::<u64>().ok()).max();
        // Gateway events accepted while GET was pending are newer than its
        // snapshot. Preserve both overlapping edits and rows above the page's
        // last server ID; discarded detached older rows stay discarded.
        let overlapping:Vec<Message>=self.messages.iter().filter(|m|
            !self.deleted_message_ids.contains(&m.id) && (
                received.contains(m.id.as_str())
                || newest.is_some_and(|top|m.id.parse::<u64>().ok().is_some_and(|id|id>top))
            )).cloned().collect();
        let deleted=self.deleted_message_ids.clone();
        self.select_channel(channel.to_owned());
        self.deleted_message_ids=deleted;
        for message in overlapping{self.push_message(message);}
        self.apply_history(channel,messages)
    }
    /// Older pages keep a bounded window by evicting newest rows once full.
    /// Never infer the remote history size from a locally retained page.
    pub fn apply_older_history(&mut self,channel:&str,before:&str,messages:Vec<Message>)->bool{
        self.apply_older_history_cursor(channel,before,before,messages)
    }
    /// Merge a server page while separately fencing the visible oldest row and
    /// the remote cursor. Deleted messages can consume an entire server page
    /// without advancing the visible front; the next request must still use
    /// that page's oldest *remote* ID, which can be below `current_front`.
    pub fn apply_older_history_cursor(&mut self,channel:&str,current_front:&str,requested_before:&str,messages:Vec<Message>)->bool{
        if channel!=self.selected_channel || !self.channel_is_selectable(channel)
            || !self.channel_permissions(channel).actions.read_pins.is_allowed() || messages.len()>50{return false;}
        // Live eviction/deletion may have moved the requested boundary while HTTP
        // was pending. Retry from the current front rather than hide a missing row.
        if self.messages.front().is_none_or(|m|m.id!=current_front){return false;}
        let (Ok(front),Ok(before))=(current_front.parse::<u64>(),requested_before.parse::<u64>()) else{return false;};
        if front==0 || before==0 || before>front{return false;}
        let mut ids=std::collections::BTreeSet::new();
        if messages.iter().any(|m|m.channel_id!=channel||m.content.len()>CONTENT_LIMIT
            ||m.id.parse::<u64>().ok().is_none_or(|id|id==0||id>=before||!ids.insert(id))
            ||m.attachments.len()>16||m.embeds.len()>10){return false;}
        if messages.windows(2).any(|pair|pair[0].id.parse::<u64>().ok()>=pair[1].id.parse::<u64>().ok()){
            return false;
        }
        let mut changed=false;
        for mut message in messages.into_iter().rev(){
            if self.deleted_message_ids.contains(&message.id)
                ||self.messages.iter().any(|old|old.id==message.id){continue;}
            self.timeline_revision=self.timeline_revision.wrapping_add(1);
            message.interaction.revision=self.timeline_revision;
            message.interaction.reaction_revision=self.timeline_revision;
            self.messages.push_front(message);
            if self.messages.len()>MESSAGE_LIMIT{
                self.messages.pop_back();
                self.history_detached=true;
            }
            changed=true;
        }
        if changed{
            self.members.clear();
            for m in &self.messages{
                if self.members.len()<64&&!self.members.iter().any(|u|u.id==m.author.id){self.members.push(m.author.clone());}
            }
        }
        true
    }
    pub fn upsert_dm(&mut self,mut channel:Channel)->bool{
        if !matches!(channel.kind,1|3)||!valid_channel_ids(&channel)||channel.guild_id.is_some()
            ||self.guilds.iter().any(|g|g.channels.iter().any(|c|c.id==channel.id)){return false;}
        compact_channel(&mut channel);
        if let Some(i)=self.private_channels.iter().position(|c|c.id==channel.id){
            if dm_activity(&channel).is_none_or(|incoming|dm_activity(&self.private_channels[i]).is_some_and(|old|old>incoming)){
                channel.last_message_id=self.private_channels[i].last_message_id.clone();
            }
            self.private_channels[i]=channel;
        }
        else if self.retained_channel_count()<crate::protocol::MAX_CHANNELS{self.private_channels.push(channel);}
        else {self.omitted_channels=self.omitted_channels.saturating_add(1);return false;}
        self.hydrate_private_channels();self.sort_dms_by_activity();true
    }

    pub fn channel_is_selectable(&self,id:&str)->bool {
        if id.is_empty()||id.len()>crate::model::MAX_ID_BYTES {return false;}
        if let Some(guild)=self.guilds.iter().find(|g|g.channels.iter().any(|c|c.id==id)) {
            return !guild.unavailable&&self.channel_permissions(id).actions.view!=crate::permissions::Decision::Denied&&guild.channels.iter().any(|c|c.id==id
                &&c.guild_id.as_deref()==Some(guild.id.as_str())&&matches!(c.kind,0|5));
        }
        if let Some(channel)=self.private_channels.iter().find(|c|c.id==id) {
            return channel.guild_id.is_none()&&matches!(channel.kind,1|3);
        }
        // History-only offline fixtures can select before metadata arrives.
        // Once navigation is populated, unknown IDs must not become targets.
        !self.locally_authenticated&&self.guilds.is_empty()&&self.private_channels.is_empty()
    }

    fn reconcile_channel_selection(&mut self) {
        let revoked=self.guilds.iter().flat_map(|g|&g.channels)
            .filter(|c|self.channel_permissions(&c.id).actions.view==crate::permissions::Decision::Denied)
            .map(|c|c.id.clone()).collect::<Vec<_>>();
        for id in revoked {self.reading.remove(&id);}

        let guild=self.guilds.iter().position(|g|g.channels.iter().any(|c|c.id==self.selected_channel));
        let known=guild.is_some()||self.private_channels.iter().any(|c|c.id==self.selected_channel);
        if !self.selected_channel.is_empty()&&(!known||!self.channel_is_selectable(&self.selected_channel)) {
            self.select_channel(String::new());
        } else if let Some(index)=guild {
            self.selected_guild=index;
        }
        if self.selected_guild>=self.guilds.len() {self.selected_guild=0;}
    }

    fn upsert_channel(&mut self,mut channel:Channel) {
        if matches!(channel.kind,1|3) {self.upsert_dm(channel);return;}
        if !valid_channel_ids(&channel) {return;}
        let previous=self.guilds.iter().position(|g|g.channels.iter().any(|c|c.id==channel.id));
        let guild_id=channel.guild_id.as_deref().or_else(||previous.map(|i|self.guilds[i].id.as_str()));
        let target=guild_id.and_then(|id|self.guilds.iter().position(|g|g.id==id));
        let Some(index)=target.filter(|&i|!self.guilds[i].unavailable
            &&previous.is_none_or(|old|old==i)
            &&!self.private_channels.iter().any(|c|c.id==channel.id)) else {
            // No placeholder guild, guessed permissions or unbounded backlog.
            self.omitted_channels=self.omitted_channels.saturating_add(1);
            return;
        };
        if let Some(parent)=channel.parent_id.as_deref() {
            if parent==channel.id||self.private_channels.iter().any(|c|c.id==parent)
                ||self.guilds.iter().enumerate().any(|(i,g)|g.channels.iter().any(|c|c.id==parent&&(i!=index||c.kind!=4))) {
                self.omitted_channels=self.omitted_channels.saturating_add(1);
                return;
            }
        }
        let existing=self.guilds[index].channels.iter().position(|c|c.id==channel.id);
        if existing.is_none()&&self.retained_channel_count()>=crate::protocol::MAX_CHANNELS {
            self.guilds[index].omitted_channels=self.guilds[index].omitted_channels.saturating_add(1);
            self.omitted_channels=self.omitted_channels.saturating_add(1);
            return;
        }
        let used=self.guilds.iter().flat_map(|g|&g.channels).filter(|c|c.id!=channel.id).map(|c|c.permission_overwrites.0.entries().len()).sum::<usize>();
        channel.permission_overwrites.trim(crate::access::OVERWRITE_BUDGET.saturating_sub(used));
        compact_channel(&mut channel);
        channel.guild_id=Some(self.guilds[index].id.clone());
        if let Some(i)=existing {
            let old=&self.guilds[index].channels[i];
            if dm_activity(&channel).is_none_or(|incoming|dm_activity(old).is_some_and(|last|last>incoming)) {
                channel.last_message_id=old.last_message_id.clone();
            }
            if old.kind==4&&channel.kind!=4 {
                for child in &mut self.guilds[index].channels {
                    if child.parent_id.as_deref()==Some(channel.id.as_str()) {child.parent_id=None;}
                }
            }
            if !matches!(channel.kind,2|13) {self.forget_channel_voice(&channel.id);}
            self.guilds[index].channels[i]=channel;
        } else {
            self.guilds[index].channels.push(channel);
        }
        self.reconcile_channel_selection();
    }

    fn forget_channel_voice(&mut self,id:&str) {
        self.voice_participants.retain(|p|p.channel_id!=id);
        if self.voice.as_ref().is_some_and(|v|v.channel_id.as_deref()==Some(id)) {
            self.voice=None;
            self.screen_share.reset_transport();
        }
    }

    fn delete_channel(&mut self,id:&str) {
        if id.is_empty()||id.len()>crate::model::MAX_ID_BYTES {return;}
        self.reading.remove(id);
        self.private_channels.retain(|c|c.id!=id);
        for guild in &mut self.guilds {
            if guild.channels.iter().any(|c|c.id==id) {
                guild.channels.retain(|c|c.id!=id);
                // Deleting a category does not delete its channels.
                for child in &mut guild.channels {
                    if child.parent_id.as_deref()==Some(id) {child.parent_id=None;}
                }
            }
        }
        self.forget_channel_voice(id);
        if self.selected_channel==id {self.select_channel(String::new());}
        else if self.pins.channel==id {self.pins.clear();}
        if self.selected_guild>=self.guilds.len() {self.selected_guild=0;}
    }

    fn apply_voice_state(&mut self, state:VoiceState) {
        let previous=self.voice_participants.iter().find(|p|p.user.id==state.user_id&&p.guild_id==state.guild_id).cloned();
        self.voice_participants.retain(|p|p.user.id!=state.user_id || p.guild_id!=state.guild_id);
        if let Some(channel)=state.channel_id.as_ref() {
            let member=state.member.as_ref().filter(|m|(m.user.is_none()&&m.user_id.is_none())||m.identity()==Some(state.user_id.as_str()));
            let user=if state.user_id==self.user.id {self.user.clone()} else {
                member.and_then(|m|m.user.as_ref()).cloned()
                    .or_else(||self.social.user(&state.user_id).cloned())
                    .or_else(||self.members.iter().find(|u|u.id==state.user_id).cloned())
                    .or_else(||previous.as_ref().map(|p|p.user.clone()))
                    .unwrap_or_else(||User{id:state.user_id.clone(),username:"Participante (nome indisponível)".into(),..Default::default()})
            };
            let nick=member.map(|m|m.nick.clone()).unwrap_or_else(||previous.as_ref().and_then(|p|p.nick.clone()));
            // Keep fresh joins/moves even if old guild snapshots filled the
            // bounded cache. Eviction never removes/changes MLS authorization.
            if self.voice_participants.len()>=VOICE_PARTICIPANT_LIMIT { self.voice_participants.remove(0);self.voice_roster_incomplete=true; }
            if self.voice_participants.len()<VOICE_PARTICIPANT_LIMIT {
                self.voice_participants.push(VoiceParticipant{guild_id:state.guild_id.clone(),channel_id:channel.clone(),user,mute:state.mute,deaf:state.deaf,self_mute:state.self_mute,self_deaf:state.self_deaf,suppress:state.suppress,nick});
            }
        }
        if state.user_id==self.user.id {
            let moved=self.voice.as_ref().is_some_and(|old|old.channel_id!=state.channel_id || old.guild_id!=state.guild_id);
            if state.channel_id.is_none() || moved { self.screen_share.reset_transport(); }
            self.voice=if state.channel_id.is_some(){Some(state)}else{None};
        }
    }

    fn hydrate_voice_users(&mut self) {
        for p in &mut self.voice_participants {
            if let Some(user)=self.social.user(&p.user.id).filter(|u|!u.username.is_empty()) {
                p.user=user.clone();
            }
        }
    }

    fn apply_voice_members(&mut self, batch:crate::roster::GuildMembers, snapshot:bool) {
        if !self.guilds.iter().any(|g|g.id==batch.guild_id&&!g.unavailable) {return;}
        for mut presence in batch.presences {
            if presence.guild_id.as_deref().is_none_or(|g|g==batch.guild_id) {
                presence.guild_id=Some(batch.guild_id.clone());self.social.snapshot_presence(presence);
            }
        }
        self.directory.note_source_omissions(&batch.guild_id,batch.members.omitted);
        self.social.omitted=self.social.omitted.saturating_add(batch.members.omitted);
        self.voice_roster_incomplete|=batch.members.omitted>0;
        let mut identities=std::collections::BTreeMap::<String,usize>::new();
        for m in &batch.members.items{if let Some(id)=m.identity(){*identities.entry(id.to_owned()).or_default()+=1;}}
        for member in batch.members.items {
            let Some(id)=member.identity() else {continue;};
            if identities.get(id).is_some_and(|n|*n>1) {if !snapshot||self.directory.snapshot_allowed(&batch.guild_id,id){self.directory.remove(&batch.guild_id,id);}self.directory.note_conflict(&batch.guild_id);continue;}
            let accepted=self.directory.upsert(&batch.guild_id,&member,snapshot);
            if accepted{self.timeline_revision=self.timeline_revision.wrapping_add(1);}
            if !accepted && snapshot {continue;}
            for p in &mut self.voice_participants {
                if p.guild_id.as_deref()==Some(&batch.guild_id)&&p.user.id==id
                    &&(!snapshot||(!self.voice_supplement_blocked
                        &&!self.voice_roster_updates.iter().any(|(g,u)|g==&batch.guild_id&&u==id))) {
                    if member.nick_received||member.nick.is_some(){p.nick=member.nick.clone();}
                }
            }
            if let Some(user)=member.user {self.social.upsert_user(user);}
        }
        self.hydrate_voice_users();
    }

    /// Only an explicit, untruncated voice array can remove snapshot-only
    /// peers. Missing/malformed metadata is unknown, and bounded partial lists
    /// merge without treating absent peers as leaves. The parser aggregates
    /// voice/member omissions, so either omission conservatively prevents a
    /// destructive replacement. This is display coverage, never MLS authority.
    fn apply_guild_voice_snapshot(&mut self,guild:&mut Guild) {
        let Some(states)=guild.voice_states.take() else {return;};
        if self.voice_supplement_blocked||guild.unavailable {
            self.voice_roster_incomplete=true;
            return;
        }
        let valid=|v:&VoiceState|!v.user_id.is_empty()&&v.user_id.len()<=crate::model::MAX_ID_BYTES
            &&v.guild_id.as_deref().is_none_or(|id|id==guild.id)
            &&v.channel_id.as_deref().is_none_or(|id|!id.is_empty()&&id.len()<=crate::model::MAX_ID_BYTES);
        let complete=guild.omitted_voice_metadata==0&&states.iter().all(|voice|valid(voice));
        if !complete {self.voice_roster_incomplete=true;}
        if complete {
            self.voice_participants.retain(|p|p.guild_id.as_deref()!=Some(guild.id.as_str())
                ||self.voice_roster_updates.iter().any(|(g,u)|g==&guild.id&&u==&p.user.id));
            if self.voice.as_ref().is_some_and(|v|v.guild_id.as_deref()==Some(guild.id.as_str())
                &&!self.voice_roster_updates.iter().any(|(g,u)|g==&guild.id&&u==&v.user_id)) {
                    self.voice=None;
                    self.screen_share.reset_transport();
                }
        }
        for voice in states {
            if valid(&voice) {self.merge_snapshot_voice(voice,&guild.id);}
        }
    }

    fn merge_snapshot_voice(&mut self,mut voice:VoiceState,guild:&str) {
        // Leaves are fenced too. At retention capacity a startup snapshot
        // must not evict a more recent incremental participant from any guild.
        if self.voice_supplement_blocked||self.voice_roster_updates.iter().any(|(g,u)|g==guild&&u==&voice.user_id) {return;}
        if self.voice_participants.len()>=VOICE_PARTICIPANT_LIMIT
            &&!self.voice_participants.iter().any(|p|p.guild_id.as_deref()==Some(guild)&&p.user.id==voice.user_id) {
            self.voice_roster_incomplete=true;
            return;
        }
        voice.guild_id=Some(guild.to_owned());
        zeroize::Zeroize::zeroize(&mut voice.session_id);
        self.apply_voice_state(voice);
    }

    fn apply_roster_supplement(&mut self, supplement:crate::roster::Supplement) {
        self.social.omitted=self.social.omitted.saturating_add(supplement.guilds.omitted).saturating_add(supplement.users.omitted);
        self.voice_roster_incomplete|=supplement.guilds.omitted>0||supplement.users.omitted>0;
        for user in supplement.users.items {self.social.upsert_user(user);}
        let intact=supplement.guilds.valid&&supplement.guilds.omitted==0;
        let guild_count=supplement.guilds.items.len();
        let mut presences=supplement.merged_presences.guilds.batches.into_iter();
        let mut members=supplement.merged_members.batches.into_iter();
        let pair_presences=intact&&presences.len()==guild_count;
        let pair_members=intact&&members.len()==guild_count;
        for guild in supplement.guilds.items {
            let presence_batch=presences.next().flatten();
            let member_batch=members.next().flatten();
            if intact&&!self.voice_supplement_blocked&&self.guilds.iter().any(|g|g.id==guild.id&&!g.unavailable) {
                let members=if pair_members {member_batch.unwrap_or_default()}else{Default::default()};
                let presences=if pair_presences {presence_batch.map(|b|b.items).unwrap_or_default()}else{Vec::new()};
                self.apply_voice_members(crate::roster::GuildMembers{guild_id:guild.id.clone(),snapshot:true,members,presences},true);
            }
            // An explicit guild identity is required. No positional pairing of
            // independently truncated arrays and no invented guild/channel.
            if self.voice_supplement_blocked||!self.guilds.iter().any(|g|g.id==guild.id) {continue;}
            self.social.omitted=self.social.omitted.saturating_add(guild.voice_states.omitted);
            self.voice_roster_incomplete|=guild.voice_states.omitted>0;
            for crate::roster::DisplayVoice(voice) in guild.voice_states.items {
                if !voice.channel_id.as_ref().is_some_and(|id|self.guilds.iter().any(|g|g.id==guild.id&&g.channels.iter().any(|c|&c.id==id&&matches!(c.kind,2|13)))) {continue;}
                self.merge_snapshot_voice(voice,&guild.id);
            }
        }
        self.hydrate_voice_users();
    }

    /// Numeric retention warning for the UI; contains no account/session data.
    pub fn omission_warning(&self) -> Option<String> {
        if self.voice_roster_incomplete {
            return Some(format!("Lista de voz parcial: limite local ou dados incompletos. {} servidores e {} canais omitidos.",self.omitted_guilds,self.omitted_channels));
        }
        if self.omitted_guilds == 0 && self.omitted_channels == 0 {
            return None;
        }
        Some(format!(
            "Limite local: {} servidores e {} canais omitidos.",
            self.omitted_guilds, self.omitted_channels
        ))
    }

    pub fn retained_channel_count(&self) -> usize {
        self.private_channels.len() + self.guilds.iter().map(|g| g.channels.len()).sum::<usize>()
    }

    fn apply_guild(&mut self, mut guild: Guild, ready:bool) {
        use crate::protocol::{MAX_CHANNELS, MAX_GUILDS};
        let existing = self.guilds.iter().position(|g| g.id == guild.id);
        if existing.is_none() && self.guilds.len() >= MAX_GUILDS {
            self.omitted_guilds = self.omitted_guilds.saturating_add(1);
            self.omitted_channels = self
                .omitted_channels
                .saturating_add(guild.channels.len())
                .saturating_add(guild.omitted_channels);
            return;
        }
        let previous_channels = existing.map_or(0, |i| self.guilds[i].channels.len());
        let available = MAX_CHANNELS.saturating_sub(
            self.retained_channel_count()
                .saturating_sub(previous_channels),
        );
        guild.omitted_channels = guild
            .omitted_channels
            .saturating_add(guild.channels.len().saturating_sub(available));
        if guild.channels.len() > available {
            guild.channels.truncate(available);
            guild.channels.shrink_to_fit();
        }
        self.voice_roster_incomplete|=guild.omitted_voice_metadata>0;
        guild.access.member=crate::access::self_member(&guild.members,&self.user.id);
        if guild.unavailable {
            if self.member_list.guild==guild.id{self.member_list.clear();}
            self.forget_guild_reading(&guild.id);
            guild.access=Default::default();guild.members.clear();guild.presences.clear();
            self.directory.remove_guild(&guild.id);
            self.social.guild_presences.retain(|(g,_),_|g!=&guild.id);
            self.voice_participants.retain(|p|p.guild_id.as_deref()!=Some(guild.id.as_str()));
        }
        self.admit_guild_permissions(&mut guild);
        let mut members=std::mem::take(&mut guild.members);
        if ready && members.len()>crate::member_directory::READY_MEMBERS_PER_GUILD {
            guild.omitted_members=guild.omitted_members.saturating_add(members.len()-crate::member_directory::READY_MEMBERS_PER_GUILD);
            members.truncate(crate::member_directory::READY_MEMBERS_PER_GUILD);
            members.shrink_to_fit();
        }
        let presences=std::mem::take(&mut guild.presences);let omitted_members=guild.omitted_members;
        let guild_id=guild.id.clone();
        self.apply_guild_voice_snapshot(&mut guild);
        crate::model::truncate_utf8(&mut guild.name, crate::model::MAX_NAME_BYTES);
        for channel in &mut guild.channels {
            compact_channel(channel);
            if channel.guild_id.is_none() {
                channel.guild_id = Some(guild.id.clone());
            }
        }
        if let Some(i) = existing {
            for c in &self.guilds[i].channels {
                if !guild.channels.iter().any(|new|new.id==c.id) {self.reading.remove(&c.id);}
            }
            self.omitted_channels = self
                .omitted_channels
                .saturating_sub(self.guilds[i].omitted_channels);
            self.omitted_channels = self.omitted_channels.saturating_add(guild.omitted_channels);
            self.guilds[i] = guild;
        } else {
            self.omitted_channels = self.omitted_channels.saturating_add(guild.omitted_channels);
            self.guilds.push(guild);
        }
        self.apply_voice_members(crate::roster::GuildMembers{guild_id,snapshot:true,presences,members:crate::social::List{items:members,omitted:omitted_members,valid:true}},true);
    }

    fn select_first_channel(&mut self) {
        if self.selected_channel.is_empty() {
            if let Some(id) = self
                .guilds
                .iter()
                .filter(|g|!g.unavailable)
                .flat_map(|g| &g.channels)
                .find(|c| matches!(c.kind,0|5))
                .or_else(|| self.private_channels.iter().find(|c|c.guild_id.is_none()&&matches!(c.kind,1|3)))
                .map(|c|c.id.clone())
            {
                self.select_channel(id);
            }
        }
    }

    pub fn demo() -> Self {
        let mut state = Self {
            user: User {
                id: "1".into(),
                username: "Isaque".into(),
                global_name: None,
                ..Default::default()
            },
            guilds: vec![
                Guild {
                    id: "10".into(),
                    name: "Comunidade".into(),
                    channels: vec![
                        Channel {
                            id: "100".into(),
                            guild_id: Some("10".into()),
                            name: "geral".into(),
                            kind: 0,
                            ..Default::default()
                        },
                        Channel {
                            id: "101".into(),
                            guild_id: Some("10".into()),
                            name: "projetos".into(),
                            kind: 0,
                            ..Default::default()
                        },
                        Channel {
                            id: "102".into(),
                            guild_id: Some("10".into()),
                            name: "design".into(),
                            kind: 0,
                            ..Default::default()
                        },
                        Channel {
                            id: "103".into(),
                            guild_id: Some("10".into()),
                            name: "Sala de conversa".into(),
                            kind: 2,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                Guild {
                    id: "20".into(),
                    name: "Laboratório".into(),
                    channels: vec![
                        Channel {
                            id: "200".into(),
                            guild_id: Some("20".into()),
                            name: "rust".into(),
                            kind: 0,
                            ..Default::default()
                        },
                        Channel {
                            id: "201".into(),
                            guild_id: Some("20".into()),
                            name: "Testes de áudio".into(),
                            kind: 2,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                Guild {
                    id: "30".into(),
                    name: "Amigos".into(),
                    channels: vec![Channel {
                        id: "300".into(),
                        guild_id: Some("30".into()),
                        name: "conversa".into(),
                        kind: 0,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            private_channels: vec![Channel {
                id: "400".into(),
                kind: 1,
                recipients: vec![User {
                    id: "2".into(),
                    username: "Marina".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            selected_channel: "100".into(),
            total_history: 10_000,
            members: ["Marina", "Lucas", "Sofia", "Isaque"]
                .into_iter()
                .enumerate()
                .map(|(i, name)| User {
                    id: (i + 1).to_string(),
                    username: name.into(),
                    global_name: None,
                    ..Default::default()
                })
                .collect(),
            voice_participants: Vec::new(),
            voice: Some(VoiceState {
                user_id: "1".into(),
                channel_id: Some("103".into()),
                guild_id: Some("10".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        if let Some(peer)=state.private_channels.first().and_then(|c|c.recipients.first()).cloned(){
            state.social.relationships_received=true;
            state.social.upsert_relationship(crate::social::Relationship{id:peer.id.clone(),kind:1,user:Some(peer.clone()),nickname:None});
            state.social.upsert_presence(crate::social::Presence{user:Some(crate::social::PresenceUser{id:peer.id}),status:crate::social::Status::Online,activities:vec![crate::social::Activity{name:"Atividade de demonstração".into(),..Default::default()}],..Default::default()});
            for (id,name,kind) in [("5","Rafa (demo)",3),("6","Bia (demo)",4),("7","Conta de exemplo",2)]{
                state.social.upsert_relationship(crate::social::Relationship{id:id.into(),kind,user:Some(User{id:id.into(),username:name.into(),..Default::default()}),nickname:None});
            }
        }
        for guild in &mut state.guilds {
            let gid=crate::permissions::Id::new(guild.id.parse().unwrap()).unwrap();
            guild.access=crate::access::GuildAccess{owner_id:Some(crate::permissions::Id::new(999).unwrap()),roles:crate::access::Roles{display:Default::default(),catalog:crate::permissions::RoleCatalog::new([crate::permissions::Role{id:gid,permissions:Some(crate::permissions::PermissionBits::from_bits(u64::MAX & !crate::permissions::Permission::Administrator.bit()))}]).unwrap()},member:Some(crate::access::Member{roles:crate::permissions::MemberRoles::new(crate::permissions::Coverage::Complete,[]).unwrap(),timeout:crate::access::Deadline::Inactive,confirmed:true})};
            for channel in &mut guild.channels {channel.permission_overwrites=crate::access::Rules(crate::permissions::Overwrites::new(crate::permissions::Coverage::Complete,[]).unwrap());}
        }
        state.load_demo_page(10_000 - MESSAGE_LIMIT);
        state
    }

    pub fn load_demo_page(&mut self, start: usize) {
        self.messages.clear();
        self.timeline_revision=self.timeline_revision.wrapping_add(1);
        for index in start..(start + MESSAGE_LIMIT).min(self.total_history) {
            let user = ["Marina", "Lucas", "Sofia", "Isaque"][index % 4];
            let content = [
                "Bom dia! Vamos reunir as ideias e organizar o próximo encontro? 👋",
                "A versão nativa já tem navegação entre canais e histórico virtualizado.",
                "Gostei da ideia. Vou deixar os detalhes no canal de projetos.",
                "Fechado. Este histórico é uma demonstração local, sem conexão com contas.",
                "O objetivo é uma interface familiar, com menos memória e trabalho em segundo plano.",
                "Podemos revisar os testes de protocolo antes de avançar para a próxima etapa.",
            ][index % 6];
            let message = Message {
                interaction:Default::default(),
                id: (index + 1000).to_string(),
                channel_id: self.selected_channel.clone(),
                author: User {
                    id: (index % 4 + 1).to_string(),
                    username: user.into(),
                    global_name: None,
                    ..Default::default()
                },
                content: content.into(),
                timestamp: format!("2026-10-13T{:02}:{:02}:00Z", 9 + index % 9, index % 60),
                pinned:index%32==0,
                attachments: vec![],
                embeds:vec![],
            };
            self.push_message(message);
        }
    }

    pub fn push_message(&mut self, mut message: Message) -> bool {
        if message.channel_id.is_empty()||(message.channel_id==self.selected_channel&&!self.channel_is_selectable(&message.channel_id)){return false;}
        if message.interaction.reactions.len()>crate::message_actions::REACTION_LIMIT{return false;}
        if message.interaction.reactions.iter().any(|r|r.emoji.name.as_ref().is_some_and(|s|s.len()>128)||r.emoji.id.as_ref().is_some_and(|s|s.len()>64))
            ||message.interaction.referenced_message.as_ref().and_then(Option::as_ref).is_some_and(|r|r.content.len()>1200||r.id.len()>64||r.author.username.len()>128){return false;}
        if message.channel_id==self.selected_channel&&message.interaction.message_reference.as_ref().is_some_and(|r|r.channel_id.as_deref().is_none_or(|c|c==message.channel_id)&&r.message_id.as_ref().is_some_and(|id|self.deleted_message_ids.contains(id))){message.interaction.referenced_message=Some(None);}
        if message.interaction.message_snapshots.len()>1||message.interaction.message_snapshots.iter().any(|s|
            s.message.attachments.len()>10||s.message.embeds.len()>10||!crate::protocol::content_is_bounded(&s.message.content)
            ||s.message.retained_bytes()>48*1024){return false;}
        if message.embeds.len()>10 || message.embeds.iter().map(crate::message_visual::Embed::retained_bytes).sum::<usize>()>6000 {return false;}
        if message.content.len() > CONTENT_LIMIT
            || message.author.username.len() > 128
            || message.id.len() > 64
            || message.channel_id.len() > 64
            || message.attachments.len() > 16
        {
            return false;
        }
        if message.channel_id==self.selected_channel&&self.deleted_message_ids.contains(&message.id){return false;}
        // Identity may arrive through history after voice state. Refresh only
        // already observed participants, never invent voice membership from a
        // message author or build a guild member list from chat history.
        for participant in &mut self.voice_participants {
            if participant.user.id==message.author.id&&(participant.user.username.is_empty()||participant.user.username=="Participante (nome indisponível)")&&!message.author.username.is_empty(){participant.user=message.author.clone();}
        }
        self.note_dm_message(&message.channel_id,&message.id);
        if message.channel_id != self.selected_channel {
            return false;
        }
        if self.history_detached&&!self.messages.iter().any(|item|item.id==message.id) {
            self.history_recent_activity=true;
            return false;
        }
        self.timeline_revision=self.timeline_revision.wrapping_add(1);
        if let Some(existing) = self.messages.iter_mut().find(|item| item.id == message.id) {
            message.interaction.revision=if message.content==existing.content&&message.interaction.edited_timestamp==existing.interaction.edited_timestamp {existing.interaction.revision}else{self.timeline_revision};
            message.interaction.reaction_revision=if message.interaction.reactions==existing.interaction.reactions {existing.interaction.reaction_revision}else{self.timeline_revision};
            *existing = message;
            return true;
        }
        let position=message.id.parse::<u64>().ok().map(|id|self.messages.iter().position(|m|m.id.parse::<u64>().ok().is_some_and(|old|old>id)).unwrap_or(self.messages.len())).unwrap_or(self.messages.len());
        let position=if self.messages.len()==MESSAGE_LIMIT{
            if position==0{return false;}
            self.messages.pop_front();position-1
        }else{position};
        message.interaction.revision=self.timeline_revision;
        message.interaction.reaction_revision=self.timeline_revision;
        self.messages.insert(position,message);
        true
    }

    fn apply_reaction(&mut self, event:crate::protocol::MessageReaction, add:bool) {
        if event.kind>1{return;}
        let own=event.user_id==self.user.id&&event.kind==0&&!event.burst;
        self.change_reaction(&event.channel_id,&event.message_id,&event.emoji,add,own);
    }
    /// Acknowledgements and the corresponding own Gateway dispatch may arrive
    /// in either order. The `me` bit makes the normal self reaction idempotent.
    pub fn confirm_own_reaction(&mut self, channel:&str, message:&str, emoji:&crate::message_actions::Emoji, add:bool) {
        self.change_reaction(channel,message,emoji,add,true);
    }
    fn change_reaction(&mut self, channel:&str, message:&str, emoji:&crate::message_actions::Emoji, add:bool, own:bool) {
        use crate::message_actions::{Reaction,REACTION_LIMIT};
        self.timeline_revision=self.timeline_revision.wrapping_add(1);
        for m in self.messages.iter_mut().chain(self.pins.page.items.iter_mut().map(|p|&mut p.message)) {
            if m.channel_id!=channel||m.id!=message{continue;}
            let reactions=&mut m.interaction.reactions;
            if let Some(index)=reactions.iter().position(|r|r.emoji.same(emoji)) {
                let r=&mut reactions[index];
                if !own||r.me!=add {
                    r.count=if add{r.count.saturating_add(1)}else{r.count.saturating_sub(1)};
                    if own{r.me=add;}
                }
                if r.count==0{reactions.remove(index);}
            }else if add&&reactions.len()<REACTION_LIMIT {
                reactions.push(Reaction{emoji:emoji.clone(),count:1,me:own});
            }
            m.interaction.reaction_revision=self.timeline_revision;
        }
    }

    pub fn selected_channel_name(&self) -> &str {
        self.guilds
            .iter()
            .flat_map(|g| g.channels.iter())
            .chain(self.private_channels.iter())
            .find(|c| c.id == self.selected_channel)
            .map(|c| c.name.as_str())
            .unwrap_or("geral")
    }

    pub fn retained_content_bytes(&self) -> usize {
        self.messages
            .iter()
            .map(|m| {
                m.content.len()
                    + m.author.username.len()
                    + m.timestamp.len()
                    + m.id.len()
                    + m.channel_id.len()
                    + m.embeds.iter().map(crate::message_visual::Embed::retained_bytes).sum::<usize>()
                    + m.interaction.retained_bytes()
            })
            .sum()
    }
}

fn dm_activity(channel:&Channel)->Option<u64>{channel.last_message_id.as_deref()?.parse().ok()}

fn valid_channel_ids(channel:&Channel)->bool {
    let valid=|id:&str|!id.is_empty()&&id.len()<=crate::model::MAX_ID_BYTES;
    valid(&channel.id)&&channel.guild_id.as_deref().is_none_or(valid)
        &&channel.parent_id.as_deref().is_none_or(valid)
        &&channel.last_message_id.as_deref().is_none_or(valid)
}

fn compact_channel(channel: &mut Channel) {
    crate::model::truncate_utf8(&mut channel.name, crate::model::MAX_NAME_BYTES);
    if channel.recipients.len() > 64 {
        channel.recipients.truncate(64);
        channel.recipients.shrink_to_fit();
    }
    for user in &mut channel.recipients {
        crate::model::truncate_utf8(&mut user.username, 128);
        if let Some(name) = &mut user.global_name {
            crate::model::truncate_utf8(name, crate::model::MAX_NAME_BYTES);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn older_history_page_keeps_oldest_window_and_rejects_invalid_order(){
        let mut state=AppState::default();
        state.private_channels.push(Channel{id:"100".into(),kind:1,..Default::default()});
        state.select_channel("100".into());
        let message=|id:u64|Message{id:id.to_string(),channel_id:"100".into(),
            author:User{id:"42".into(),username:"fixture".into(),..Default::default()},content:"synthetic".into(),..Default::default()};
        for id in 100..(100+MESSAGE_LIMIT as u64){assert!(state.push_message(message(id)));}
        assert_eq!(state.messages.len(),MESSAGE_LIMIT);
        assert!(state.apply_older_history("100","100",vec![message(98),message(99)]));
        assert_eq!(state.messages.front().unwrap().id,"98");
        assert_eq!(state.messages.len(),MESSAGE_LIMIT);
        assert!(!state.apply_older_history("100","98",vec![message(97),message(96)]));
        assert_eq!(state.messages.front().unwrap().id,"98");
    }
    #[test]
    fn remote_cursor_advances_through_tombstones_while_front_remains_stable() {
        let mut state=AppState::default();
        state.private_channels.push(Channel{id:"100".into(),kind:1,..Default::default()});
        state.select_channel("100".into());
        let message=|id:u64|Message{id:id.to_string(),channel_id:"100".into(),
            author:User{id:"42".into(),username:"fixture".into(),..Default::default()},
            content:"synthetic".into(),..Default::default()};
        assert!(state.push_message(message(100)));
        state.deleted_message_ids.extend(["99".into(),"98".into()]);
        assert!(state.apply_older_history_cursor("100","100","100",vec![message(98),message(99)]));
        assert_eq!(state.messages.front().unwrap().id,"100","all tombstones leave visible oldest row unchanged");
        assert!(!state.apply_older_history_cursor("100","100","101",vec![message(97)]),"cannot skip newer cursor");
        assert!(state.apply_older_history_cursor("100","100","98",vec![message(96),message(97)]));
        assert_eq!(state.messages.iter().map(|m|m.id.as_str()).collect::<Vec<_>>(),["96","97","100"]);
        assert!(!state.apply_older_history_cursor("100","100","96",vec![message(95)]),"stale visible front must not accept a delayed page");
        assert!(state.apply_older_history_cursor("100","96","96",vec![message(95)]));
        assert_eq!(state.messages.front().unwrap().id,"95");
    }
    #[test]
    fn returning_to_recent_preserves_gateway_deletion_and_received_edits() {
        use crate::protocol::{GatewayEvent,MessageDeleted,MessageUpdate};
        let mut state=AppState::default();
        state.private_channels.push(Channel{id:"100".into(),kind:1,..Default::default()});
        state.select_channel("100".into());
        let row=|id:&str,content:&str|Message{id:id.into(),channel_id:"100".into(),
            author:User{id:"42".into(),username:"fixture".into(),..Default::default()},
            content:content.into(),..Default::default()};
        state.push_message(row("301","texto anterior"));
        state.history_detached=true;
        state.apply_gateway(GatewayEvent::MessageDelete(MessageDeleted{id:"300".into(),channel_id:"100".into()}));
        let edited:MessageUpdate=serde_json::from_value(serde_json::json!({
            "id":"301","channel_id":"100","content":"edição recebida pelo Gateway"
        })).unwrap();
        state.apply_gateway(GatewayEvent::MessageUpdate(edited));
        assert!(state.replace_recent_history("100",vec![row("300","excluída em trânsito"),row("301","texto anterior")]));
        assert_eq!(state.messages.len(),1);
        assert_eq!(state.messages.front().unwrap().id,"301");
        assert_eq!(state.messages.front().unwrap().content,"edição recebida pelo Gateway");
        assert!(state.deleted_message_ids.contains(&"300".to_owned()));
        assert!(!state.history_detached);
    }
    #[test]
    fn recent_page_keeps_gateway_message_newer_than_fetched_snapshot() {
        let mut state=AppState::default();
        state.private_channels.push(Channel{id:"100".into(),kind:1,..Default::default()});
        state.select_channel("100".into());
        let row=|id:u64|Message{id:id.to_string(),channel_id:"100".into(),
            author:User{id:"42".into(),username:"fixture".into(),..Default::default()},
            content:"synthetic".into(),..Default::default()};
        assert!(state.push_message(row(303)));
        assert!(state.push_message(row(304)));
        assert!(state.replace_recent_history("100",vec![row(301),row(302),row(303)]));
        assert_eq!(state.messages.iter().map(|m|m.id.as_str()).collect::<Vec<_>>(),["301","302","303","304"]);
        assert!(state.replace_recent_history("100",vec![row(310),row(309)]));
        assert_eq!(state.messages.len(),2,"older unrelated stale rows are dropped");
    }
    fn pagination_message(id:u64)->Message {
        Message{id:id.to_string(),channel_id:"100".into(),
            author:User{id:"42".into(),username:"fixture".into(),..Default::default()},
            content:"synthetic".into(),..Default::default()}
    }
    fn pagination_state(count:usize)->AppState {
        let mut state=AppState::default();
        for id in ["100","101"] {
            state.private_channels.push(Channel{id:id.into(),kind:1,..Default::default()});
        }
        state.locally_authenticated=true;
        state.select_channel("100".into());
        for id in 100..100+count as u64 {assert!(state.push_message(pagination_message(id)));}
        state
    }
    #[test]
    fn detached_history_drops_new_bodies_but_keeps_activity_and_existing_updates() {
        use crate::protocol::{GatewayEvent,MessageUpdate};
        let mut state=pagination_state(MESSAGE_LIMIT);
        assert!(state.apply_older_history("100","100",(50..100).map(pagination_message).collect()));
        assert!(state.history_detached);
        assert!(!state.history_recent_activity);
        assert_eq!(state.messages.back().unwrap().id,"561");
        let ids:Vec<_>=state.messages.iter().map(|m|m.id.clone()).collect();
        let retained=state.retained_content_bytes();
        let revision=state.timeline_revision;
        for id in 612..1612 {state.apply_gateway(GatewayEvent::MessageCreate(pagination_message(id)));}
        assert!(state.history_recent_activity);
        assert_eq!(state.messages.len(),MESSAGE_LIMIT);
        assert_eq!(state.messages.iter().map(|m|m.id.clone()).collect::<Vec<_>>(),ids);
        assert_eq!(state.retained_content_bytes(),retained);
        assert_eq!(state.timeline_revision,revision,"activity alone must not rebuild the timeline");
        assert_eq!(state.private_channels.iter().find(|c|c.id=="100").unwrap().last_message_id.as_deref(),Some("1611"));
        let update:MessageUpdate=serde_json::from_value(serde_json::json!({
            "id":"200","channel_id":"100","content":"updated synthetic"
        })).unwrap();
        state.apply_gateway(GatewayEvent::MessageUpdate(update));
        assert_eq!(state.messages.iter().find(|m|m.id=="200").unwrap().content,"updated synthetic");
        assert_eq!(state.messages.len(),MESSAGE_LIMIT);
    }
    #[test]
    fn history_detaches_only_after_eviction_and_rejects_a_moved_boundary() {
        use crate::protocol::GatewayEvent;
        let mut state=pagination_state(MESSAGE_LIMIT-50);
        assert!(state.apply_older_history("100","100",(50..100).map(pagination_message).collect()));
        assert_eq!(state.messages.len(),MESSAGE_LIMIT);
        assert!(!state.history_detached);
        state.apply_gateway(GatewayEvent::MessageCreate(pagination_message(612)));
        assert!(!state.history_recent_activity);
        assert!(!state.apply_older_history("100","50",vec![pagination_message(49)]));
        assert!(!state.history_detached);
        let before=state.messages.front().unwrap().id.clone();
        assert!(state.apply_older_history("100",&before,vec![pagination_message(49)]));
        assert!(state.history_detached);
        state.history_recent_activity=false;
        let mut other=pagination_message(700);other.channel_id="101".into();
        state.apply_gateway(GatewayEvent::MessageCreate(other));
        assert!(!state.history_recent_activity);
    }
    #[test]
    fn selected_channel_and_fresh_ready_reset_detached_history() {
        use crate::protocol::{GatewayEvent,Ready};
        let mut state=pagination_state(MESSAGE_LIMIT);
        state.history_detached=true;state.history_recent_activity=true;
        state.select_channel("101".into());
        assert!(!state.history_detached&&!state.history_recent_activity);
        assert!(state.messages.is_empty());
        state.select_channel("100".into());
        state.push_message(pagination_message(200));
        state.history_detached=true;state.history_recent_activity=true;
        state.apply_gateway(GatewayEvent::Ready(Ready{
            user:state.user.clone(),private_channels:state.private_channels.clone(),..Default::default()
        }));
        assert!(!state.history_detached&&!state.history_recent_activity);
        assert!(state.messages.is_empty());
    }
    #[test]
    fn selecting_channel_immediately_removes_previous_history_even_if_fetch_fails() {
        let mut state = AppState::demo();
        state.select_channel("101".into());
        assert!(state.messages.is_empty());
        assert!(state.members.is_empty());
        assert_eq!(state.selected_channel_name(), "projetos");
        assert!(!state.push_message(Message {
            channel_id: "100".into(),
            ..Default::default()
        }));
    }
    #[test]
    fn long_history_and_incoming_stream_are_bounded() {
        let mut state = AppState::demo();
        assert_eq!(state.messages.len(), MESSAGE_LIMIT);
        assert_eq!(state.total_history, 10_000);
        for id in 0..20_000 {
            state.push_message(Message {
                id: id.to_string(),
                channel_id: "100".into(),
                content: "sample".into(),
                ..Default::default()
            });
        }
        assert_eq!(state.messages.len(), MESSAGE_LIMIT);
        assert!(state.retained_content_bytes() < 150_000);
        assert!(!state.push_message(Message {
            id: "x".into(),
            channel_id: "100".into(),
            content: "x".repeat(CONTENT_LIMIT + 1),
            ..Default::default()
        }));
    }
    #[test]
    fn duplicate_event_updates_instead_of_growing() {
        let mut state = AppState::demo();
        let mut last = state.messages.back().unwrap().clone();
        last.content = "updated".into();
        assert!(state.push_message(last));
        assert_eq!(state.messages.len(), MESSAGE_LIMIT);
        assert_eq!(state.messages.back().unwrap().content, "updated");
    }
    #[test]
    fn models_are_shared_wire_structs() {
        let state = AppState::demo();
        let msg = state.messages.front().unwrap();
        let wire = serde_json::to_vec(msg).unwrap();
        let parsed: Message = serde_json::from_slice(&wire).unwrap();
        assert_eq!(&parsed, msg);
    }
    #[test]
    fn gateway_changes_the_same_state_rendered_by_demo_and_preserves_patches() {
        use crate::protocol::{GatewayEvent, MessageUpdate, Ready};
        let mut state = AppState::default();
        state.apply_gateway(GatewayEvent::Ready(Ready {
            v: 10,
            user: User {
                id: "1".into(),
                username: "Local".into(),
                global_name: None,
                ..Default::default()
            },
            guilds: vec![],
            private_channels: vec![],
            session_id: "synthetic-session".into(),
            resume_gateway_url: "ws://127.0.0.1:1/gateway".into(),
            ..Default::default()
        }));
        let mut guild = AppState::demo().guilds.remove(0);
        guild.name = "👋".repeat(300);
        state.apply_gateway(GatewayEvent::GuildCreate(guild));
        assert!(state.locally_authenticated);
        assert_eq!(state.selected_channel, "100");
        assert_eq!(state.guilds[0].name.chars().count(), 128);
        let message = AppState::demo().messages.front().unwrap().clone();
        state.apply_gateway(GatewayEvent::MessageCreate(message.clone()));
        let update: MessageUpdate = serde_json::from_value(
            serde_json::json!({"id":message.id,"channel_id":"100","content":"edited"}),
        )
        .unwrap();
        state.apply_gateway(GatewayEvent::MessageUpdate(update));
        assert_eq!(state.messages.front().unwrap().content, "edited");
        assert_eq!(state.messages.front().unwrap().author, message.author);
        assert_eq!(state.messages.len(), 1);
    }
}

#[cfg(test)]
mod voice_roster_tests {
    use super::*;
    use crate::protocol::GatewayEvent;
    fn update(id:&str,channel:Option<&str>)->VoiceState {
        VoiceState{guild_id:Some("10".into()),user_id:id.into(),channel_id:channel.map(str::to_owned),
            member:Some(crate::model::VoiceMember{user:Some(User{id:id.into(),username:format!("Pessoa {id}"),..Default::default()}),..Default::default()}),..Default::default()}
    }
    #[test]
    fn voice_roster_moves_leaves_and_survives_text_navigation() {
        let mut state=AppState::demo();state.voice_participants.clear();
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("1",Some("103"))));
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",Some("103"))));
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",Some("103"))));
        assert_eq!(state.voice_participants.len(),2);
        assert_eq!(state.voice_participants.iter().find(|p|p.user.id=="2").unwrap().user.username,"Pessoa 2");
        state.select_channel("101".into());assert_eq!(state.voice_participants.len(),2);
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",Some("104"))));
        assert_eq!(state.voice_participants.iter().filter(|p|p.channel_id=="103").count(),1);
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",None)));
        assert_eq!(state.voice_participants.len(),1);
        state.apply_gateway(GatewayEvent::Reconnecting);
        assert!(state.voice_participants.is_empty() && state.voice.is_none());
    }
    #[test]
    fn voice_roster_retention_is_bounded_and_updates_existing_members() {
        let mut state=AppState::default();
        for i in 1..400 {state.apply_gateway(GatewayEvent::VoiceStateUpdate(update(&i.to_string(),Some("103"))));}
        assert_eq!(state.voice_participants.len(),VOICE_PARTICIPANT_LIMIT);
        assert!(state.voice_participants.iter().any(|p|p.user.id=="399"));
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",Some("104"))));
        assert_eq!(state.voice_participants.len(),VOICE_PARTICIPANT_LIMIT);
        assert_eq!(state.voice_participants.iter().find(|p|p.user.id=="2").unwrap().channel_id,"104");
    }
    #[test]
    fn bounded_guild_voice_snapshot_seeds_roster_and_empty_snapshot_clears_it() {
        let states:Vec<_>=(1..100).map(|i|serde_json::json!({"user_id":i.to_string(),"channel_id":"103","session_id":"synthetic-session","member":{"user":{"id":i.to_string(),"username":"Pessoa"}}})).collect();
        let guild:Guild=serde_json::from_value(serde_json::json!({"id":"10","name":"Fixture","channels":[],"voice_states":states})).unwrap();
        assert_eq!(guild.voice_states.as_ref().unwrap().len(),64);
        assert!(guild.voice_states.as_ref().unwrap().iter().all(|v|v.session_id.is_empty()));
        let mut state=AppState::default();state.apply_gateway(GatewayEvent::GuildCreate(guild));
        assert_eq!(state.voice_participants.len(),64);
        assert!(state.guilds[0].voice_states.is_none());
        let guild:Guild=serde_json::from_value(serde_json::json!({"id":"10","name":"Fixture","channels":[],"voice_states":[]})).unwrap();
        state.apply_gateway(GatewayEvent::GuildCreate(guild));assert!(state.voice_participants.is_empty());
        let state:VoiceState=serde_json::from_value(serde_json::json!({"user_id":"2","channel_id":"103","member":{"user":{"id":"bad","username":null}}})).unwrap();
        assert!(state.member.is_none());
        let guild:Guild=serde_json::from_value(serde_json::json!({"id":"10","name":"Fixture","channels":[],"voice_states":{"unknown":[]}})).unwrap();
        assert!(guild.voice_states.is_none());
    }
    #[test]
    fn received_guild_banner_updates_preserve_or_clear_exact_metadata() {
        let mut state=AppState::demo();
        let hash="0123456789abcdef0123456789abcdef";
        let update=|payload:serde_json::Value| GatewayEvent::GuildAccessUpdate(serde_json::from_value(payload).unwrap());
        state.apply_gateway(update(serde_json::json!({"id":"10","banner":hash})));
        assert_eq!(state.guilds[0].banner.as_deref(),Some(hash));
        state.apply_gateway(update(serde_json::json!({"id":"10","name":"Novo nome"})));
        assert_eq!(state.guilds[0].banner.as_deref(),Some(hash));
        assert_eq!(state.guilds[0].name,"Novo nome");
        state.apply_gateway(update(serde_json::json!({"id":"20","banner":null})));
        assert_eq!(state.guilds[0].banner.as_deref(),Some(hash));
        state.apply_gateway(update(serde_json::json!({"id":"10","banner":null})));
        assert_eq!(state.guilds[0].banner,None);
        assert!(serde_json::from_value::<crate::access::GuildUpdate>(serde_json::json!({"id":"10","banner":123})).is_err());
    }
    #[test]
    fn screen_share_is_unproven_and_never_derived_from_roster() {
        let mut state=AppState::default();
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",Some("103"))));
        // Roster presence is display-only: it never produces a proven stream.
        assert_eq!(state.voice_participants.len(),1);
        assert!(!state.screen_share.is_proven_live());
        assert_eq!(state.screen_share.watch,WatchPhase::Unavailable);
        assert_eq!(crate::presentation::broadcast_badge(false,&state.screen_share),"Transmissão indisponível");
        state.screen_share.watch=WatchPhase::Watching;
        assert!(!state.screen_share.is_proven_live(),"watching without a verified media path is not live");
        state.apply_gateway(GatewayEvent::Reconnecting);
        assert_eq!(state.screen_share.watch,WatchPhase::Unavailable);
        assert!(state.screen_share.channel.is_empty());
    }
    #[test]
    fn screen_share_clears_when_self_moves_or_leaves_voice() {
        let mut state=AppState::demo();
        state.user.id="2".into();
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",Some("103"))));
        state.screen_share.channel="103".into();
        state.screen_share.watch=WatchPhase::Joining;
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",Some("104"))));
        assert_eq!(state.screen_share.watch,WatchPhase::Unavailable);
        assert!(state.screen_share.channel.is_empty());
        state.screen_share.channel="104".into();
        state.screen_share.watch=WatchPhase::Blocked{reason:"Transmissão indisponível"};
        state.apply_gateway(GatewayEvent::VoiceStateUpdate(update("2",None)));
        assert_eq!(state.screen_share.watch,WatchPhase::Unavailable);
        assert!(state.screen_share.channel.is_empty());
    }
}
