//! Real HTTP transport restricted by the caller's explicit NetworkPolicy.
//! `/auth/login` is ONLY a local test contract. No public account login is implemented.
//! Message wire: https://github.com/discord/discord-api-docs/blob/main/developers/resources/message.mdx
use crate::message_actions::Emoji;
use crate::model::{Attachment, Channel, Message, User};
use crate::net_policy::NetworkPolicy;
use crate::protocol::{MAX_BODY_BYTES, content_is_bounded, loopback_url};
use crate::rest_policy::{RawHeaders, RateLimitPolicy, RouteKey, fits_budget, interpret, millis_ceil};
use reqwest::{Client, Method, header::HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{fmt, sync::Arc, time::{Duration, Instant}};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

pub const MAX_UPLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Total per-operation deadline: mutex wait, cooldown wait, connect/send and
/// body streaming. Never shortened to fit a rate-limit wait; the operation
/// fails locally with `RateLimited` instead.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Response header copies beyond this size are treated as hostile and ignored.
const MAX_HEADER_COPY: usize = 512;
pub const MAX_UPLOAD_FILES: usize = 4;
pub const MAX_UPLOAD_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Exact observed source used to reject a changed forward candidate after the
/// server-side GET and before the one POST. No message data is logged.
#[derive(Clone,PartialEq,Eq)]
pub struct ForwardExpectation {
    pub kind:u8,
    pub content:String,
    pub edited_timestamp:Option<String>,
    pub attachments:Vec<(String,String,u64,String)>,
}
impl ForwardExpectation {
    pub fn from_received(message:&Message)->Option<Self>{
        let kind=message.interaction.forward_kind?;
        if !crate::message_actions::forwardable_kind(kind)||message.attachments.len()>16{return None;}
        Some(Self{kind,content:message.content.clone(),edited_timestamp:message.interaction.edited_timestamp.clone(),
            attachments:message.attachments.iter().map(|a|(a.id.clone(),a.filename.clone(),a.size,a.url.clone())).collect()})
    }
}

enum RequestBody {
    Json(Vec<u8>),
    Multipart(reqwest::multipart::Form),
}

pub type Result<T> = std::result::Result<T, RestError>;

#[derive(Debug, thiserror::Error)]
pub enum RestError {
    #[error("HTTP or discovery origin is outside the selected network policy")]
    InvalidOrigin,
    #[error("invalid or oversized input")]
    InvalidInput,
    #[error("authentication required")]
    MissingSession,
    #[error("additional authentication is required by the local fixture")]
    AdditionalAuthentication,
    #[error("password authentication is not available in manual live mode")]
    UnsupportedAuthentication,
    #[error("additional authentication challenge; no automatic retry was performed")]
    AuthenticationChallenge,
    #[error("HTTP transport failed")]
    Transport,
    #[error("HTTP request timed out")]
    Timeout,
    /// The request was refused locally because an explicit rate-limit cooldown
    /// (recorded from a previous 429/remaining=0) did not fit this operation's
    /// total deadline. No network traffic was attempted; the previous response
    /// is never retried implicitly.
    #[error("rate limited locally; retry after {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
    #[error("HTTP status {0}")]
    Status(u16),
    #[error("HTTP body exceeds the research limit")]
    BodyTooLarge,
    #[error("invalid response schema")]
    InvalidResponse,
}

#[derive(Clone)]
pub struct AuthSession {
    token: Zeroizing<String>,
    pub user: Option<User>,
}

impl AuthSession {
    /// For an explicit LOCAL fixture token. Never extracts browser credentials.
    pub fn new(token: impl Into<String>) -> Result<Self> {
        let token = Zeroizing::new(token.into());
        if token.is_empty() || token.len() > 8192 || HeaderValue::from_str(&token).is_err() {
            return Err(RestError::InvalidInput);
        }
        Ok(Self { token, user: None })
    }

    pub fn with_token(token: impl Into<String>) -> Result<Self> {
        Self::new(token)
    }

    /// Secret accessor for the Gateway handshake; do not display or log it.
    pub fn token(&self) -> &str {
        &self.token
    }
}

impl fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthSession { token: [REDACTED], .. }")
    }
}

#[derive(Clone)]
pub struct RestClient {
    base: Url,
    policy: NetworkPolicy,
    http: Client,
    session: Option<AuthSession>,
    // Shared across clones, including login, so workers do not flood the fixture.
    serial: Arc<Mutex<()>>,
    // Per-account/session bounded cooldown state; shared by clones of THIS
    // client only. A new login/session builds a fresh client and inherits no
    // cooldown from the previous account.
    rate: Arc<RateLimitPolicy>,
    // Total operation deadline; only crate tests shorten it.
    request_deadline: Duration,
}

impl fmt::Debug for RestClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RestClient { session: [REDACTED], .. }")
    }
}

impl RestClient {
    pub fn new(base: &str) -> Result<Self> {
        let policy = NetworkPolicy::loopback(base).map_err(|_| RestError::InvalidOrigin)?;
        Self::with_policy(policy)
    }

    pub fn with_policy(policy: NetworkPolicy) -> Result<Self> {
        let mut base = policy.rest_base();
        policy
            .validate_rest_url(&base)
            .map_err(|_| RestError::InvalidOrigin)?;
        if base.query().is_some() {
            return Err(RestError::InvalidOrigin);
        }
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| RestError::Transport)?;
        Ok(Self {
            base,
            policy,
            http,
            session: None,
            serial: Arc::new(Mutex::new(())),
            rate: Arc::new(RateLimitPolicy::new()),
            request_deadline: REQUEST_DEADLINE,
        })
    }

    pub fn with_session(mut self, session: AuthSession) -> Self {
        self.session = Some(session);
        self
    }

    pub fn set_session(&mut self, session: AuthSession) {
        self.session = Some(session);
    }

    /// Single explicit request, with no automatic retry or optimistic local mutation.
    pub async fn channel_admin(&self,operation:&crate::channel_admin::Operation)->Result<Channel> {
        use crate::channel_admin::Operation;
        if !operation.validate(){return Err(RestError::InvalidInput);}
        let (method,path,body)=match operation {
            Operation::Create{guild,kind,name,parent} => (Method::POST,format!("guilds/{guild}/channels"),serde_json::json!({"name":name,"type":kind,"parent_id":parent})),
            Operation::Rename{channel,name,..} => (Method::PATCH,format!("channels/{channel}"),serde_json::json!({"name":name})),
        };
        let bytes=serde_json::to_vec(&body).map_err(|_|RestError::InvalidInput)?;
        let raw:Box<serde_json::value::RawValue>=self.request(method,&path,Some(bytes),true).await?;
        let channel=crate::model::parse_live_channel(raw.get()).map_err(|_|RestError::InvalidResponse)?;
        if !operation.accepts(&channel){return Err(RestError::InvalidResponse);}
        Ok(channel)
    }

    /// One explicit single-field Modify Channel request; never changes Gateway cache.
    pub async fn channel_setting(&self, edit:&crate::channel_settings::Edit)->Result<Channel>{
        if !edit.validate(){return Err(RestError::InvalidInput);}
        let payload=edit.payload().ok_or(RestError::InvalidInput)?;
        let bytes=serde_json::to_vec(&payload).map_err(|_|RestError::InvalidInput)?;
        let path=format!("channels/{}",edit.channel);
        let raw:Box<serde_json::value::RawValue>=self.request(Method::PATCH,&path,Some(bytes),true).await?;
        // A successful status alone is insufficient. The exact requested
        // property must be present, including null for clearing a topic.
        let wire:serde_json::Value=serde_json::from_str(raw.get()).map_err(|_|RestError::InvalidResponse)?;
        let key=match &edit.setting {
            crate::channel_settings::Setting::Topic(_)=>"topic",
            crate::channel_settings::Setting::Slowmode(_)=>"rate_limit_per_user",
            crate::channel_settings::Setting::Bitrate(_)=>"bitrate",
            crate::channel_settings::Setting::UserLimit(_)=>"user_limit",
        };
        let present=wire.as_object().and_then(|obj|obj.get(key)).ok_or(RestError::InvalidResponse)?;
        let correct_type=match &edit.setting {
            crate::channel_settings::Setting::Topic(Some(_))=>present.is_string(),
            crate::channel_settings::Setting::Topic(None)=>present.is_null(),
            _=>present.as_u64().is_some(),
        };
        // Compare raw values before the tolerant Gateway parser can truncate
        // a topic. An oversized echo with the expected prefix is not a receipt.
        if !correct_type||payload.get(key)!=Some(present){return Err(RestError::InvalidResponse);}
        let channel=crate::model::parse_live_channel(raw.get()).map_err(|_|RestError::InvalidResponse)?;
        if !edit.accepts(&channel){return Err(RestError::InvalidResponse);}
        Ok(channel)
    }

    /// Local `/auth/login` JSON contract: `{login,password}` -> `{token,user?}`.
    /// MFA/CAPTCHA responses are surfaced, never bypassed or retried.
    pub async fn login(&self, login: &str, password: &str) -> Result<AuthSession> {
        // Password login is solely the local fixture contract. Live auth is owned
        // by the explicit manual official-flow UI, not this transport.
        if self.policy.is_live() {
            return Err(RestError::UnsupportedAuthentication);
        }
        if login.is_empty() || password.is_empty() || login.len() > 1024 || password.len() > 4096 {
            return Err(RestError::InvalidInput);
        }
        #[derive(Serialize)]
        struct Login<'a> {
            login: &'a str,
            password: &'a str,
        }
        #[derive(Deserialize)]
        struct AuthReply {
            token: Option<String>,
            #[serde(default)]
            user: Option<User>,
            #[serde(default)]
            mfa: bool,
            #[serde(default)]
            captcha_key: Option<serde::de::IgnoredAny>,
        }
        let body =
            serde_json::to_vec(&Login { login, password }).map_err(|_| RestError::InvalidInput)?;
        let reply: AuthReply = self
            .request(Method::POST, "auth/login", Some(body), false)
            .await?;
        if reply.mfa || reply.captcha_key.is_some() {
            return Err(RestError::AdditionalAuthentication);
        }
        let mut session = AuthSession::new(reply.token.ok_or(RestError::InvalidResponse)?)
            .map_err(|_| RestError::InvalidResponse)?;
        session.user = reply.user;
        Ok(session)
    }

    /// Fixed local `GET /gateway` discovery, returning `{url: string}`.
    /// Discovery needs no Authorization header; the secret is sent only in the
    /// subsequent validated local Gateway handshake. No public URL is followed.
    pub async fn fetch_gateway(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct GatewayReply {
            url: String,
        }
        let reply: GatewayReply = self.request(Method::GET, "gateway", None, false).await?;
        if reply.url.len() > 256 {
            return Err(RestError::InvalidResponse);
        }
        let url = Url::parse(&reply.url).map_err(|_| RestError::InvalidOrigin)?;
        self.policy
            .validate_gateway_url(&url)
            .map_err(|_| RestError::InvalidOrigin)?;
        if !self.policy.is_live() {
            loopback_url(&reply.url, "ws").map_err(|_| RestError::InvalidOrigin)?;
        }
        Ok(reply.url)
    }

    pub async fn fetch_messages(&self, channel_id: &str) -> Result<Vec<Message>> {
        self.fetch_messages_before(channel_id, None, 50).await
    }

    /// Bounded `before` pagination. The UI must also authorize current access.
    pub async fn fetch_messages_before(&self, channel_id: &str, before: Option<&str>, limit: u8) -> Result<Vec<Message>> {
        let (path,cursor)=history_page_path(channel_id,before,limit)?;
        let mut messages:MessageList=self.request(Method::GET,&path,None,true).await?;
        validate_history_page(channel_id,cursor,limit,&messages.0)?;
        messages.0.reverse();
        Ok(messages.0)
    }

    pub async fn send_message(&self, channel_id: &str, content: &str) -> Result<Message> {
        validate_id(channel_id)?;
        // Incoming content uses a 16384-byte guard; outgoing composition stays at 2000 characters.
        if content.is_empty() || !content_is_bounded(content) || content.chars().count() > 2000 {
            return Err(RestError::InvalidInput);
        }
        #[derive(Serialize)]
        struct AllowedMentions {
            parse: Vec<&'static str>,
        }
        #[derive(Serialize)]
        struct Create<'a> {
            content: &'a str,
            allowed_mentions: AllowedMentions,
        }
        let body = serde_json::to_vec(&Create {
            content,
            allowed_mentions: AllowedMentions { parse: Vec::new() },
        })
        .map_err(|_| RestError::InvalidInput)?;
        let message: Message = self
            .request(
                Method::POST,
                &format!("channels/{channel_id}/messages"),
                Some(body),
                true,
            )
            .await?;
        if !content_is_bounded(&message.content) {
            return Err(RestError::InvalidResponse);
        }
        self.validate_message_context(&message, channel_id)?;
        // Attachments are parsed metadata only. No download/upload or URL fetching.
        Ok(message)
    }

    /// One explicit text reply. Never falls back to an unrelated ordinary send,
    /// pings the replied user, or automatically retries a failed mutation.
    pub async fn reply_message(
        &self,
        channel: &str,
        message: &str,
        content: &str,
    ) -> Result<Message> {
        validate_id(channel)?;
        validate_id(message)?;
        validate_action_content(content)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "content": content,
            "message_reference": {
                "message_id": message,
                "channel_id": channel,
                "fail_if_not_exists": true,
                "type": 0,
            },
            "allowed_mentions": { "parse": [], "replied_user": false },
        })).map_err(|_| RestError::InvalidInput)?;
        let reply: Message = self.request(
            Method::POST, &format!("channels/{channel}/messages"), Some(body), true,
        ).await?;
        let matching_reference = reply.interaction.message_reference.as_ref().is_some_and(|reference| {
            reference.kind == 0
                && reference.message_id.as_deref() == Some(message)
                && reference.channel_id.as_deref().is_none_or(|id| id == channel)
        });
        let wrong_preview = reply.interaction.referenced_message.as_ref()
            .and_then(Option::as_ref).is_some_and(|preview| preview.id != message);
        if reply.channel_id != channel || validate_id(&reply.id).is_err()
            || reply.id == message || !content_is_bounded(&reply.content)
            || reply.content != content || !matching_reference || wrong_preview
        {
            return Err(RestError::InvalidResponse);
        }
        self.validate_message_context(&reply, channel)?;
        Ok(reply)
    }

    /// Text-only edit: deliberately omit attachments so existing files remain.
    /// The server authorizes the edit; the caller additionally checks the
    /// returned author against its current authenticated session before apply.
    pub async fn edit_message(
        &self,
        channel: &str,
        message: &str,
        content: &str,
    ) -> Result<Message> {
        validate_id(channel)?;
        validate_id(message)?;
        validate_action_content(content)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "content": content,
            "allowed_mentions": { "parse": [] },
        })).map_err(|_| RestError::InvalidInput)?;
        let edited: Message = self.request(
            Method::PATCH, &format!("channels/{channel}/messages/{message}"), Some(body), true,
        ).await?;
        if edited.channel_id != channel || edited.id != message
            || !content_is_bounded(&edited.content) || edited.content != content
        {
            return Err(RestError::InvalidResponse);
        }
        Ok(edited)
    }

    /// A single guarded delete. The existing empty-response helper accepts 204.
    pub async fn delete_message(&self, channel: &str, message: &str) -> Result<()> {
        validate_id(channel)?;
        validate_id(message)?;
        self.request(
            Method::DELETE, &format!("channels/{channel}/messages/{message}"), None, true,
        ).await
    }

    /// Add/remove only the current session's reaction, never another user's.
    pub async fn set_reaction(
        &self,
        channel: &str,
        message: &str,
        emoji: &Emoji,
        add: bool,
    ) -> Result<()> {
        validate_id(channel)?;
        validate_id(message)?;
        let emoji = reaction_segment(emoji)?;
        self.request(
            if add { Method::PUT } else { Method::DELETE },
            &format!("channels/{channel}/messages/{message}/reactions/{emoji}/@me"),
            None, true,
        ).await
    }

    /// Explicit getter; no polling, implicit account action, or retry.
    pub async fn fetch_guild_channels(&self, guild_id: &str) -> Result<Vec<Channel>> {
        validate_id(guild_id)?;
        let mut channels: ChannelList = self
            .request(
                Method::GET,
                &format!("guilds/{guild_id}/channels"),
                None,
                true,
            )
            .await?;
        if channels.0.iter().any(|channel| {
            channel.guild_id.as_deref().is_some_and(|id| id != guild_id)
        }) {
            return Err(RestError::InvalidResponse);
        }
        for channel in &mut channels.0 {
            if channel.guild_id.is_none() {
                channel.guild_id = Some(guild_id.into());
            }
        }
        Ok(channels.0)
    }

    /// Account-specific DM listing is a research contract, not a bot compatibility claim.
    pub async fn fetch_dm_channels(&self) -> Result<Vec<Channel>> {
        let channels: ChannelList = self
            .request(Method::GET, "users/@me/channels", None, true)
            .await?;
        Ok(channels.0)
    }

    /// A single explicit user click. Never starts a conversation or sends text.
    pub async fn open_dm(&self,recipient:&str)->Result<Channel>{
        validate_id(recipient)?;
        let body=serde_json::to_vec(&serde_json::json!({"recipient_id":recipient})).map_err(|_|RestError::InvalidInput)?;
        let channel:Channel=self.request(Method::POST,"users/@me/channels",Some(body),true).await?;
        if channel.kind!=1||channel.id.is_empty()||!channel.recipients.iter().any(|u|u.id==recipient)&&!channel.recipient_ids.iter().any(|id|id==recipient){return Err(RestError::InvalidResponse);}
        Ok(channel)
    }
    pub async fn fetch_pins(&self,channel:&str,before:Option<&str>)->Result<crate::social::PinPage>{
        validate_id(channel)?;
        let mut path=format!("channels/{channel}/messages/pins?limit=50");
        if let Some(before)=before{
            if before.is_empty()||before.len()>64||before.chars().any(char::is_control){return Err(RestError::InvalidInput);}
            path.push('&');path.push_str(&url::form_urlencoded::Serializer::new(String::new()).append_pair("before",before).finish());
        }
        let mut page:crate::social::PinPage=self.request(Method::GET,&path,None,true).await?;
        if page.items.iter().any(|pin|pin.message.channel_id!=channel||pin.pinned_at.is_empty())||page.has_more&&page.items.is_empty(){return Err(RestError::InvalidResponse);}
        let mut seen=std::collections::HashSet::new();
        if page.items.iter().any(|pin|!seen.insert(pin.message.id.as_str())){return Err(RestError::InvalidResponse);}
        if before.is_some_and(|cursor|page.has_more&&page.items.last().is_some_and(|p|p.pinned_at==cursor)){return Err(RestError::InvalidResponse);}
        for pin in &mut page.items{pin.message.pinned=true;}
        Ok(page)
    }
    pub async fn set_pin(&self,channel:&str,message:&str,pinned:bool)->Result<()>{
        validate_id(channel)?;validate_id(message)?;
        self.request(if pinned{Method::PUT}else{Method::DELETE},&format!("channels/{channel}/messages/pins/{message}"),None,true).await
    }

    /// Bytes must come from an explicit UI selection. This module reads no disk paths.
    /// One file, maximum 8 MiB; no automatic resend of this non-idempotent request.
    pub async fn upload(
        &self,
        channel_id: &str,
        filename: &str,
        bytes: Vec<u8>,
    ) -> Result<Message> {
        self.upload_with_caption(channel_id, filename, bytes, "").await
    }

    /// A single multipart Create Message: the selected file and the explicit
    /// caption belong to the same atomic API operation. No second text send.
    pub async fn upload_with_caption(
        &self,
        channel_id: &str,
        filename: &str,
        bytes: Vec<u8>,
        content: &str,
    ) -> Result<Message> {
        self.upload_with_reference(channel_id,filename,bytes,content,None).await
    }

    /// One explicit multipart reply, including its file and optional caption.
    /// The caller must bind this operation to its current session/permissions
    /// and an explicitly reviewed target. This method never reads a file path.
    pub async fn upload_reply(
        &self,channel_id:&str,filename:&str,bytes:Vec<u8>,content:&str,
        target:&crate::message_actions::ReplyAttachmentTarget,
    )->Result<Message>{
        if !target.valid_for(channel_id){return Err(RestError::InvalidInput);}
        self.upload_with_reference(channel_id,filename,bytes,content,Some(target)).await
    }

    async fn upload_with_reference(
        &self, channel_id: &str, filename: &str, bytes: Vec<u8>, content: &str,
        reply: Option<&crate::message_actions::ReplyAttachmentTarget>,
    ) -> Result<Message> {
        self.upload_many_with_reference(channel_id, vec![(filename.to_owned(), bytes)], content, reply).await
    }

    /// Multiple explicit local selections enter exactly one Create Message.
    /// The whole batch is rejected before HTTP if any filename or size is
    /// invalid. No mutation is retried after a failed/ambiguous POST.
    pub async fn upload_many_with_reference(
        &self, channel_id: &str, files: Vec<(String, Vec<u8>)>, content: &str,
        reply: Option<&crate::message_actions::ReplyAttachmentTarget>,
    ) -> Result<Message> {
        validate_id(channel_id)?;
        if reply.is_some_and(|target| !target.valid_for(channel_id))
            || !content_is_bounded(content) || content.chars().count() > 2000 || content.contains('\0')
            || files.is_empty() || files.len() > MAX_UPLOAD_FILES
        { return Err(RestError::InvalidInput); }
        let mut total=0usize;
        for (filename,bytes) in &files {
            if invalid_upload_filename(filename) || bytes.len() > MAX_UPLOAD_BYTES {
                return Err(RestError::InvalidInput);
            }
            total=total.checked_add(bytes.len()).ok_or(RestError::InvalidInput)?;
            if total > MAX_UPLOAD_TOTAL_BYTES {return Err(RestError::InvalidInput);}
        }
        let original:Vec<_>=files.iter().map(|(name,bytes)|(name.clone(),bytes.len() as u64)).collect();
        let names:Vec<_>=files.iter().map(|(name,_)|name.as_str()).collect();
        let payload=upload_many_payload_json(&names,content,reply)?;
        let mut form=reqwest::multipart::Form::new().text("payload_json",payload);
        for (i,(name,bytes)) in files.into_iter().enumerate(){
            let part=reqwest::multipart::Part::bytes(bytes).file_name(name)
                .mime_str("application/octet-stream").map_err(|_|RestError::InvalidInput)?;
            form=form.part(format!("files[{i}]"),part);
        }
        let raw:Box<serde_json::value::RawValue>=self.request_body(
            Method::POST,&format!("channels/{channel_id}/messages"),Some(RequestBody::Multipart(form)),true,
        ).await?;
        let message=if let Some(target)=reply {
            #[derive(Deserialize)]
            struct ReplyReceipt { #[serde(rename="type")] kind:u8, #[serde(flatten)] message:Message }
            let receipt:ReplyReceipt=serde_json::from_str(raw.get()).map_err(|_|RestError::InvalidResponse)?;
            if receipt.kind!=19||!target.accepts(&receipt.message){return Err(RestError::InvalidResponse);}
            let mut message=receipt.message;message.interaction.forward_kind=Some(receipt.kind);message
        }else{serde_json::from_str(raw.get()).map_err(|_|RestError::InvalidResponse)?};
        if !content_is_bounded(&message.content) || message.content!=content
            ||message.attachments.len()!=original.len(){return Err(RestError::InvalidResponse);}
        self.validate_message_context(&message,channel_id)?;
        let mut expected=original;
        expected.sort();
        let mut received=Vec::with_capacity(message.attachments.len());
        let mut received_ids=std::collections::HashSet::new();
        for a in &message.attachments {
            if a.id.parse::<u64>().ok().is_none_or(|id|id==0)
                ||!received_ids.insert(a.id.as_str()) {return Err(RestError::InvalidResponse);}
            received.push((a.filename.clone(),a.size));
        }
        received.sort();
        if received!=expected {return Err(RestError::InvalidResponse);}
        Ok(message)
    }

    /// The reviewed source fingerprint is derived only from received metadata.
    /// It detects edits and attachment changes observed by the fresh GET.
    pub async fn forward_message(
        &self,destination:&str,target:&crate::message_actions::ForwardTarget,
    )->Result<crate::message_actions::ForwardReceipt>{
        self.forward_message_checked(destination,target,None).await
    }
    /// The caller must authorize ATTACH_FILES before this GET, since a server
    /// can add an attachment between review and mutation. There is no server
    /// conditional POST contract here; refuse known drift before submitting.
    pub async fn forward_message_checked(
        &self,destination:&str,target:&crate::message_actions::ForwardTarget,
        expected:Option<&ForwardExpectation>,
    )->Result<crate::message_actions::ForwardReceipt>{
        use crate::message_actions::{ForwardReceipt,ForwardSnapshot,forwardable_kind};
        if !target.valid_for(destination){return Err(RestError::InvalidInput);}
        #[derive(Deserialize)]
        struct Source {
            #[serde(rename="type")] kind:u8,
            id:String,channel_id:String,
            #[serde(default)] content:Option<String>,
            #[serde(default)] edited_timestamp:Option<String>,
            #[serde(default)] attachments:Option<Vec<Attachment>>,
            #[serde(default)] poll:Option<serde::de::IgnoredAny>,
            #[serde(default)] call:Option<serde::de::IgnoredAny>,
            #[serde(default)] activity:Option<serde::de::IgnoredAny>,
        }
        let source:Source=self.request(Method::GET,&format!("channels/{}/messages/{}",target.channel,target.message),None,true).await?;
        if source.id!=target.message||source.channel_id!=target.channel
            ||!forwardable_kind(source.kind)||source.poll.is_some()||source.call.is_some()||source.activity.is_some(){
            return Err(RestError::InvalidResponse);
        }
        if let Some(expected)=expected {
            let actual=ForwardExpectation{kind:source.kind,content:source.content.ok_or(RestError::InvalidResponse)?,
                edited_timestamp:source.edited_timestamp,
                attachments:source.attachments.ok_or(RestError::InvalidResponse)?.iter()
                    .map(|a|(a.id.clone(),a.filename.clone(),a.size,a.url.clone())).collect()};
            if &actual!=expected{return Err(RestError::InvalidResponse);}
        }
        let payload=serde_json::json!({"message_reference":{"type":1,"channel_id":target.channel,"message_id":target.message},
            "allowed_mentions":{"parse":[]}});
        let raw:Box<serde_json::value::RawValue>=self.request(Method::POST,&format!("channels/{destination}/messages"),
            Some(serde_json::to_vec(&payload).map_err(|_|RestError::InvalidInput)?),true).await?;
        #[derive(Deserialize)]
        struct Snapshot { message:ForwardSnapshot }
        fn snapshots<'de,D:serde::Deserializer<'de>>(d:D)->std::result::Result<Vec<Snapshot>,D::Error>{
            crate::model::bounded_vec::<D,Snapshot,1>(d)
        }
        #[derive(Deserialize)]
        struct Receipt {
            #[serde(flatten)] message:Message,
            #[serde(deserialize_with="snapshots")] message_snapshots:Vec<Snapshot>,
        }
        let mut receipt:Receipt=serde_json::from_str(raw.get()).map_err(|_|RestError::InvalidResponse)?;
        self.validate_message_context(&receipt.message,destination)?;
        if !target.accepts(&receipt.message)||!receipt.message.content.is_empty()
            ||!receipt.message.attachments.is_empty()||receipt.message_snapshots.len()!=1{
            return Err(RestError::InvalidResponse);
        }
        let snapshot=receipt.message_snapshots.pop().ok_or(RestError::InvalidResponse)?.message;
        if !forwardable_kind(snapshot.kind)||snapshot.kind!=source.kind||snapshot.timestamp.is_empty(){return Err(RestError::InvalidResponse);}
        receipt.message.interaction.message_snapshots=vec![crate::message_actions::MessageSnapshot{message:snapshot.clone()}];
        Ok(ForwardReceipt{message:receipt.message,snapshot})
    }

    /// Rejects a message whose success response does not describe the request:
    /// the channel must match, identifiers must be well-formed, and a
    /// session-bound author must match the authenticated user. Read-only; no
    /// automatic retry of the already-committed mutation.
    fn validate_message_context(&self, message: &Message, channel_id: &str) -> Result<()> {
        let author_mismatch = self
            .session
            .as_ref()
            .and_then(|session| session.user.as_ref())
            .is_some_and(|user| user.id != message.author.id);
        if message.channel_id != channel_id
            || validate_id(&message.id).is_err()
            || validate_id(&message.author.id).is_err()
            || author_mismatch
        {
            return Err(RestError::InvalidResponse);
        }
        Ok(())
    }

    /// Fetches bounded attachment bytes only from the exact CDN allowed by policy.
    /// No Authorization header or redirects are used. Loopback policies deny CDN.
    pub async fn fetch_attachment(&self, attachment: &Attachment) -> Result<Vec<u8>> {
        if attachment.url.len() > 2048 || attachment.size > MAX_UPLOAD_BYTES as u64 {
            return Err(RestError::InvalidInput);
        }
        let url = Url::parse(&attachment.url).map_err(|_| RestError::InvalidOrigin)?;
        self.policy
            .validate_cdn_url(&url)
            .map_err(|_| RestError::InvalidOrigin)?;
        tokio::time::timeout(self.request_deadline, async {
            let _guard = self.serial.lock().await;
            let response = self
                .http
                .get(url)
                .send()
                .await
                .map_err(|_| RestError::Transport)?;
            if !response.status().is_success() {
                return Err(RestError::Status(response.status().as_u16()));
            }
            read_body(response, MAX_UPLOAD_BYTES).await
        })
        .await
        .map_err(|_| RestError::Timeout)?
    }

    async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        authenticated: bool,
    ) -> Result<T> {
        self.request_body(method, path, body.map(RequestBody::Json), authenticated)
            .await
    }

    async fn request_body<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<RequestBody>,
        authenticated: bool,
    ) -> Result<T> {
        // Includes queue wait, cooldown wait, response streaming and the body
        // deadline in one total budget.
        let deadline = self.request_deadline;
        let started = Instant::now();
        tokio::time::timeout(deadline, async {
            let _guard = self.serial.lock().await;
            let url = self.base.join(path).map_err(|_| RestError::InvalidInput)?;
            if url.origin() != self.base.origin() {
                return Err(RestError::InvalidOrigin);
            }
            self.policy
                .validate_rest_url(&url)
                .map_err(|_| RestError::InvalidOrigin)?;
            let route = RouteKey::from_request(method.as_str(), url.path());
            // A cooldown recorded by an earlier explicit response only delays
            // this request; it is never shortened and never turned into an
            // automatic resend of the failed operation.
            if let Some(wait) = self.rate.cooldown(&route, Instant::now()) {
                let budget = deadline.saturating_sub(started.elapsed());
                if fits_budget(wait, budget) {
                    tokio::time::sleep(wait).await;
                } else {
                    return Err(RestError::RateLimited {
                        retry_after_ms: millis_ceil(wait),
                    });
                }
            }
            let mut request = self.http.request(method, url);
            if authenticated {
                let session = self.session.as_ref().ok_or(RestError::MissingSession)?;
                let mut value =
                    HeaderValue::from_str(session.token()).map_err(|_| RestError::InvalidInput)?;
                value.set_sensitive(true);
                request = request.header(reqwest::header::AUTHORIZATION, value);
            }
            if let Some(body) = body {
                request = match body {
                    RequestBody::Json(bytes) => {
                        if bytes.len() > MAX_BODY_BYTES {
                            return Err(RestError::BodyTooLarge);
                        }
                        request
                            .header(reqwest::header::CONTENT_TYPE, "application/json")
                            .body(bytes)
                    }
                    RequestBody::Multipart(form) => request.multipart(form),
                };
            }
            let response = request.send().await.map_err(|_| RestError::Transport)?;
            let status = response.status();
            let is_429 = status == reqwest::StatusCode::TOO_MANY_REQUESTS;
            // Copy bounded rate-limit header values before the body consumes
            // the response. Missing/invalid values fall back conservatively.
            let retry_after = header_value(&response, "retry-after");
            let bucket = header_value(&response, "x-ratelimit-bucket");
            let global = header_value(&response, "x-ratelimit-global");
            let scope = header_value(&response, "x-ratelimit-scope");
            let remaining = header_value(&response, "x-ratelimit-remaining");
            let reset_after = header_value(&response, "x-ratelimit-reset-after");
            let raw = RawHeaders {
                retry_after: retry_after.as_deref(),
                bucket: bucket.as_deref(),
                global: global.as_deref(),
                scope: scope.as_deref(),
                remaining: remaining.as_deref(),
                reset_after: reset_after.as_deref(),
            };
            // Record header-only signals before the body is consumed: a 429 (or
            // an exhausted bucket) whose body stalls until the operation
            // deadline must not lose the cooldown its headers already
            // announced. `observe` keeps the later deadline, so the full
            // observation below can only extend it with body-derived waits.
            let headers_only = interpret(&raw, b"", is_429);
            if headers_only.wait.is_some() {
                self.rate.observe(&route, &headers_only, Instant::now());
            }
            let bytes = read_body(response, MAX_BODY_BYTES).await?;
            let observed = interpret(&raw, &bytes, is_429);
            self.rate.observe(&route, &observed, Instant::now());
            if !status.is_success() {
                // Only classify challenge presence; never retain or report the body,
                // challenge key, ticket, account data, or provider text.
                #[derive(Deserialize)]
                struct Challenge {
                    #[serde(default)]
                    captcha_key: Option<serde::de::IgnoredAny>,
                    #[serde(default)]
                    captcha_sitekey: Option<serde::de::IgnoredAny>,
                    #[serde(default)]
                    mfa: bool,
                }
                if serde_json::from_slice::<Challenge>(&bytes)
                    .is_ok_and(|c| c.captcha_key.is_some() || c.captcha_sitekey.is_some() || c.mfa)
                {
                    return Err(RestError::AuthenticationChallenge);
                }
                // The 429 itself stays a status error for compatibility, but its
                // cooldown was recorded above and will gate later requests.
                return Err(RestError::Status(status.as_u16()));
            }
            let json=if status==reqwest::StatusCode::NO_CONTENT&&bytes.is_empty(){b"null".as_slice()}else{bytes.as_slice()};
            serde_json::from_slice(json).map_err(|_| RestError::InvalidResponse)
        })
        .await
        .map_err(|_| RestError::Timeout)?
    }
}

/// Bounded copy of one response header value; oversized or non-text values are
/// treated as absent rather than parsed.
fn header_value(response: &reqwest::Response, name: &'static str) -> Option<String> {
    let value = response.headers().get(name)?;
    if value.as_bytes().len() > MAX_HEADER_COPY {
        return None;
    }
    value.to_str().ok().map(str::to_owned)
}

async fn read_body(mut response: reqwest::Response, cap: usize) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|n| n > cap as u64) {
        return Err(RestError::BodyTooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| RestError::Transport)? {
        if chunk.len() > cap - bytes.len() {
            return Err(RestError::BodyTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn history_page_path(channel:&str,before:Option<&str>,limit:u8)->Result<(String,Option<u64>)>{
    validate_id(channel)?;
    if !(1..=50).contains(&limit){return Err(RestError::InvalidInput);}
    let mut path=format!("channels/{channel}/messages?limit={limit}");
    let cursor=if let Some(value)=before{
        validate_id(value)?;
        let id=value.parse::<u64>().map_err(|_|RestError::InvalidInput)?;
        if id==0{return Err(RestError::InvalidInput);}
        path.push_str("&before=");path.push_str(value);Some(id)
    }else{None};
    Ok((path,cursor))
}
fn validate_history_page(channel:&str,cursor:Option<u64>,limit:u8,messages:&[Message])->Result<()> {
    if messages.len()>usize::from(limit){return Err(RestError::InvalidResponse);}
    let mut ids=std::collections::BTreeSet::new();
    let mut previous=None;
    for m in messages{
        let id=m.id.parse::<u64>().map_err(|_|RestError::InvalidResponse)?;
        if id==0||!ids.insert(id)||cursor.is_some_and(|before|id>=before)
            ||previous.is_some_and(|newer|id>=newer)
            ||m.channel_id!=channel||!content_is_bounded(&m.content){return Err(RestError::InvalidResponse);}
        previous=Some(id);
    }
    Ok(())
}
#[derive(Deserialize)]
struct MessageList(#[serde(deserialize_with = "bounded_messages")] Vec<Message>);
fn bounded_messages<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<Message>, D::Error> {
    crate::model::bounded_vec::<D, Message, 512>(d)
}
#[derive(Deserialize)]
struct ChannelList(#[serde(deserialize_with = "bounded_channels")] Vec<Channel>);
fn bounded_channels<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<Channel>, D::Error> {
    crate::model::bounded_vec::<D, Channel, { crate::protocol::MAX_CHANNELS }>(d)
}

fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 20 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RestError::InvalidInput);
    }
    Ok(())
}

fn validate_action_content(content: &str) -> Result<()> {
    if content.trim().is_empty() || !content_is_bounded(content) || content.chars().count() > 2000 {
        return Err(RestError::InvalidInput);
    }
    Ok(())
}

fn invalid_upload_filename(name:&str)->bool {
    name.is_empty()||name.len()>255||name.chars().any(|c|c.is_control()||c=='/'||c=='\\')
        ||matches!(name,"."|"..")
}

/// Filenames are the exact explicitly selected local basenames; no implicit
/// mentions or second send, including when replying.
fn upload_many_payload_json(names:&[&str],content:&str,
    reply:Option<&crate::message_actions::ReplyAttachmentTarget>)->Result<String>{
    if names.is_empty()||names.len()>MAX_UPLOAD_FILES||names.iter().any(|n|invalid_upload_filename(n))
        ||content.chars().count()>2000||!content_is_bounded(content)||content.contains('\0'){
        return Err(RestError::InvalidInput);
    }
    let attachments:Vec<_>=names.iter().enumerate().map(|(index,name)|serde_json::json!({"id":index,"filename":name})).collect();
    let mut payload=serde_json::json!({"attachments":attachments,"allowed_mentions":{"parse":[]}});
    if !content.is_empty(){payload["content"]=serde_json::Value::String(content.into());}
    if let Some(target)=reply {
        if !target.valid_for(&target.channel){return Err(RestError::InvalidInput);}
        payload["message_reference"]=serde_json::json!({"type":0,"channel_id":target.channel,
            "message_id":target.message,"fail_if_not_exists":true});
        payload["allowed_mentions"]["replied_user"]=serde_json::Value::Bool(false);
    }
    Ok(payload.to_string())
}
fn upload_payload_json(filename:&str,content:&str)->Result<String>{
    upload_many_payload_json(&[filename],content,None)
}
fn upload_reply_payload_json(channel:&str,filename:&str,content:&str,
    target:&crate::message_actions::ReplyAttachmentTarget)->Result<String>{
    if !target.valid_for(channel){return Err(RestError::InvalidInput);}
    upload_many_payload_json(&[filename],content,Some(target))
}

fn reaction_segment(emoji: &Emoji) -> Result<String> {
    let token = emoji.route_token().ok_or(RestError::InvalidInput)?;
    // Encode UTF-8 bytes and every reserved delimiter, including ':' in custom
    // name:id, exactly once. Never let an emoji introduce a path/query/fragment.
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut segment = String::with_capacity(token.len() * 3);
    for byte in token.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            segment.push(char::from(byte));
        } else {
            segment.push('%');
            segment.push(char::from(HEX[usize::from(byte >> 4)]));
            segment.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    Ok(segment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_multiple_files_have_correlated_parts_and_no_implicit_mentions() {
        let target=crate::message_actions::ReplyAttachmentTarget{channel:"100".into(),message:"200".into()};
        let names=["áudio.wav","foto.png","plano.pdf"];
        let value:serde_json::Value=serde_json::from_str(&upload_many_payload_json(&names,"Olá @everyone",Some(&target)).unwrap()).unwrap();
        assert_eq!(value["attachments"].as_array().unwrap().len(),3);
        for (i,name) in names.iter().enumerate(){
            assert_eq!(value["attachments"][i]["id"],i);
            assert_eq!(value["attachments"][i]["filename"],*name);
        }
        assert_eq!(value["allowed_mentions"]["parse"],serde_json::json!([]));
        assert_eq!(value["allowed_mentions"]["replied_user"],false);
        assert_eq!(value["message_reference"]["message_id"],"200");
        assert!(upload_many_payload_json(&[],"",None).is_err());
        assert!(upload_many_payload_json(&["x";MAX_UPLOAD_FILES+1],"",None).is_err());
        assert!(upload_many_payload_json(&["../secret"],"",None).is_err());
    }
    #[test]
    fn upload_caption_is_single_message_with_mentions_disabled() {
        let json = upload_payload_json("foto-ação.png", "Olá @everyone, texto de teste").unwrap();
        let object: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(object["content"], "Olá @everyone, texto de teste");
        assert_eq!(object["attachments"][0]["filename"], "foto-ação.png");
        assert_eq!(object["attachments"].as_array().unwrap().len(), 1);
        assert_eq!(object["allowed_mentions"]["parse"], serde_json::json!([]));
    }

    #[test]
    fn upload_caption_rejects_oversize_or_control_text_and_invalid_names() {
        assert!(upload_payload_json("file.png", &"x".repeat(2001)).is_err());
        assert!(upload_payload_json("file.png", "text\0inject").is_err());
        assert!(upload_payload_json("../secret", "safe").is_err());
        let legacy = upload_payload_json("file.png", "").unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&legacy).unwrap().get("content").is_none());
    }

    #[test]
    fn history_query_rejects_path_injection_and_invalid_cursor(){
        assert_eq!(history_page_path("123",Some("456"),50).unwrap(),("channels/123/messages?limit=50&before=456".into(),Some(456)));
        assert!(history_page_path("123",Some("0"),50).is_err());
        assert!(history_page_path("123",Some("456&limit=100"),50).is_err());
        assert!(history_page_path("123",Some("18446744073709551616"),50).is_err());
        assert!(history_page_path("123",None,51).is_err());
        assert!(history_page_path("123",None,0).is_err());
    }
    #[test]
    fn history_page_rejects_duplicates_wrong_channel_and_nonolder(){
        let m=|id:&str,channel:&str|->Message{serde_json::from_value(serde_json::json!({"id":id,"channel_id":channel,"author":{"id":"42","username":"offline"},"content":"synthetic"})).unwrap()};
        assert!(validate_history_page("100",Some(400),50,&[m("300","100")]).is_ok());
        assert!(validate_history_page("100",Some(400),50,&[m("400","100")]).is_err());
        assert!(validate_history_page("100",Some(400),50,&[m("300","101")]).is_err());
        assert!(validate_history_page("100",Some(400),50,&[m("300","100"),m("300","100")]).is_err());
        assert!(validate_history_page("100",None,1,&[m("1","100"),m("2","100")]).is_err());
        assert!(validate_history_page("100",None,2,&[m("1","100"),m("2","100")]).is_err());
    }
    #[test]
    fn debug_redacts_and_rejects_header_injection() {
        let session = AuthSession::new("local-secret-token").unwrap();
        assert!(!format!("{session:?}").contains("local-secret-token"));
        assert!(AuthSession::new("token\r\nX: injected").is_err());
        assert!(RestClient::new("https://discord.com/api/v10").is_err());
        assert!(validate_id("1/../../auth/login").is_err());
    }

    /// The total deadline covers a silent server: the operation fails with
    /// Timeout after exactly one wire request and is never retried.
    #[tokio::test]
    async fn total_deadline_covers_a_silent_connection_without_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buffer).await;
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut socket,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]",
                )
                .await;
            }
        });
        let mut client = RestClient::new(&format!("http://{address}/"))
            .unwrap()
            .with_session(AuthSession::new("deadline-fixture-token").unwrap());
        client.request_deadline = Duration::from_millis(300);
        let started = Instant::now();
        assert!(matches!(client.fetch_messages("100").await, Err(RestError::Timeout)));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(count.load(Ordering::SeqCst), 1, "one request, no retry");
        server.abort();
    }

    /// A legitimate wait that does not fit the budget becomes a typed local
    /// error without a second request; it is never shortened.
    #[tokio::test]
    async fn cooldown_longer_than_the_budget_fails_locally_without_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buffer = [0u8; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buffer).await;
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut socket,
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await;
            }
        });
        let mut client = RestClient::new(&format!("http://{address}/"))
            .unwrap()
            .with_session(AuthSession::new("rate-limit-fixture-token").unwrap());
        client.request_deadline = Duration::from_millis(500);
        assert!(matches!(
            client.fetch_messages("100").await,
            Err(RestError::Status(429))
        ));
        let started = Instant::now();
        let blocked = client.fetch_messages("100").await;
        assert!(
            matches!(&blocked, Err(RestError::RateLimited { retry_after_ms }) if *retry_after_ms >= 29_000),
            "typed cooldown error expected: {blocked:?}"
        );
        assert!(started.elapsed() < Duration::from_millis(400));
        assert_eq!(count.load(Ordering::SeqCst), 1, "no traffic during cooldown");
        server.abort();
    }

    /// A 429 whose body never completes still records the header cooldown from
    /// the first bytes: later requests stay blocked locally without touching
    /// the wire, and the stalled body is cut by the operation deadline.
    #[tokio::test]
    async fn a_429_with_a_stalled_body_records_the_header_cooldown() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buffer = [0u8; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buffer).await;
                counter.fetch_add(1, Ordering::SeqCst);
                // Headers and one body byte arrive; the body never completes.
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut socket,
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{",
                )
                .await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let mut client = RestClient::new(&format!("http://{address}/"))
            .unwrap()
            .with_session(AuthSession::new("stalled-429-fixture-token").unwrap());
        client.request_deadline = Duration::from_millis(300);
        assert!(matches!(
            client.fetch_messages("100").await,
            Err(RestError::Timeout)
        ));
        let started = Instant::now();
        let blocked = client.fetch_messages("100").await;
        assert!(
            matches!(&blocked, Err(RestError::RateLimited { retry_after_ms }) if *retry_after_ms >= 29_000),
            "typed cooldown error expected: {blocked:?}"
        );
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(count.load(Ordering::SeqCst), 1, "no traffic during cooldown");
        server.abort();
    }
}
