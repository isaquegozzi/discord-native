//! Binary-private, anonymous CDN images. The UI supplies `live` only after manual
//! authentication, and calls `clear` on logout/account changes (even live -> live).
//! Returned handles are for immediate painting; retaining clones outside this
//! cache also retains their GPU allocations beyond the cache's 128-entry limit.
use discord_native_egui::model::{Guild, User};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    collections::{HashSet, VecDeque},
    future::Future,
    io::Cursor,
    sync::{Arc, mpsc as sync_mpsc},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

const MAX_TEXTURES: usize = 128;
const MAX_PENDING: usize = 32;
const MAX_ACTIVE: usize = 4;
const MAX_BYTES: usize = 256 * 1024;
const MAX_SIDE: u32 = 256;
// These are drawn at 22–40 logical pixels, even on high-DPR screens. A
// prefiltered 96px texture avoids sampling a single pair of texels from a
// 128/256px original when the GL renderer reduces it to a tiny circle.
// Enlarged user profiles still retain their full 256px source.
const AVATAR_THUMB_SIDE: usize = 96;
// Only requested after a real click. One high-resolution preview may be
// decoding at a time; the global 8 MiB texture LRU still applies.
const PREVIEW_BYTES: usize = 2 * 1024 * 1024;
const PREVIEW_SIDE: u32 = 768;
// Retained textures <=8 MiB; <=32 pending/completed images, with at most one
// 768x768 preview and all others <=256x256. Queued pixels <=10 MiB, so cache-
// owned retained plus queued pixel data <=18 MiB; excludes temporary decode
// buffers and handles deliberately retained by the caller.
const TEXTURE_BYTES: usize = 8 * 1024 * 1024;
const MAX_QUEUED_RGBA_BYTES: usize = (MAX_PENDING - 1) * (MAX_SIDE as usize * MAX_SIDE as usize * 4)
    + PREVIEW_SIDE as usize * PREVIEW_SIDE as usize * 4;
const TIMEOUT: Duration = Duration::from_secs(5);
const POOL_IDLE: Duration = Duration::from_secs(15);

// Public, nonpersonal Discord defaults, downloaded 2026-10-15, unchanged PNGs.
// Each source is https://cdn.discordapp.com/embed/avatars/{index}.png.
// SHA-256, in index order (also checked by the offline provenance test):
#[cfg(test)]
const DEFAULT_SHA256: [&str; 6] = [
    "2b4a9c8f3fc1e08227a34e42518a289c6b1229bec46b32bd44e32a1038447d3b",
    "ca0dad323eee0d24eb0d75846e3d57fbf76750d8d0f4485a9f68e0fc4498e7d6",
    "9a013cd568e05ca7eabd6169ca0fbbfaec75ce60e434a9e0e6e5060e54061ec1",
    "231b4c298ff1c0749744d5cb3ace1dd2149e8a1ecd5febbf87a22aef35938ead",
    "e3cbf10f4a5715d7b6127922661635516488b3b0d81767402ca86f126cc89d7b",
    "cc09f86501f3b6bb73598a0bab23802b83f31ad6f26c5328810f9ba562460f25",
];
const DEFAULT_PNG: [&[u8]; 6] = [
    include_bytes!("../assets/avatars/0.png"),
    include_bytes!("../assets/avatars/1.png"),
    include_bytes!("../assets/avatars/2.png"),
    include_bytes!("../assets/avatars/3.png"),
    include_bytes!("../assets/avatars/4.png"),
    include_bytes!("../assets/avatars/5.png"),
];

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Default(u8),
    DemoBanner,
    User(u64, String),
    UserLarge(u64, String),
    Guild(u64, String),
    GuildBanner(u64, String),
    // Signed query is retained in memory only; never format this key for logs,
    // UI texture names, persistence, or telemetry.
    Attachment(String),
    AttachmentPreview(String),
}

impl Key {
    fn guild_banner(id: &str, hash: &str) -> Option<Self> {
        // Both identifiers must satisfy the same strict CDN grammar as icons.
        match Self::remote(id, hash, true)? {
            Self::Guild(id, hash) => Some(Self::GuildBanner(id, hash)),
            _ => None,
        }
    }
    fn remote(id: &str, hash: &str, guild: bool) -> Option<Self> {
        let id = snowflake(id)?;
        let hex = hash.strip_prefix("a_").unwrap_or(hash);
        if hex.len() != 32
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        Some(if guild {
            Self::Guild(id, hash.to_owned())
        } else {
            Self::User(id, hash.to_owned())
        })
    }

    // Construct from validated components only; never accept a model-supplied URL.
    fn url(&self) -> Option<String> {
        let (kind, id, hash) = match self {
            Self::User(id, hash) | Self::UserLarge(id, hash) => ("avatars", id, hash),
            Self::Guild(id, hash) => ("icons", id, hash),
            Self::GuildBanner(id, hash) => ("banners", id, hash),
            Self::Default(_) | Self::DemoBanner => return None,
            Self::Attachment(url) | Self::AttachmentPreview(url) => {
                return attachment_url(url).then(|| url.clone());
            }
        };
        // Recheck the private representation at the network boundary too.
        Self::remote(&id.to_string(), hash, kind == "icons" || kind == "banners")?;
        let size = if matches!(self, Self::UserLarge(..) | Self::GuildBanner(..)) {
            256
        } else {
            128
        };
        Some(format!(
            "https://cdn.discordapp.com/{kind}/{id}/{hash}.png?size={size}"
        ))
    }
}

fn attachment_url(raw: &str) -> bool {
    if raw.len() > 4096 || !raw.is_ascii() || raw.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    if !raw.starts_with("https://cdn.discordapp.com/attachments/")
        && !raw.starts_with("https://media.discordapp.net/attachments/")
    {
        return false;
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if url.as_str() != raw
        || url.scheme() != "https"
        || !matches!(
            url.host_str(),
            Some("cdn.discordapp.com" | "media.discordapp.net")
        )
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some_and(|q| q.len() > 2048)
    {
        return false;
    }
    let Some(path) = url.path().strip_prefix("/attachments/") else {
        return false;
    };
    let mut parts = path.split('/');
    if parts.next().and_then(snowflake).is_none() || parts.next().and_then(snowflake).is_none() {
        return false;
    }
    let Some(filename) = parts.next() else {
        return false;
    };
    if parts.next().is_some()
        || filename.is_empty()
        || filename.len() > 768
        || matches!(filename, "." | "..")
    {
        return false;
    }
    // Reject encoded path separators/control bytes and malformed escaping.
    let mut bytes = filename.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let Some(hi) = bytes.next().and_then(|b| (b as char).to_digit(16)) else {
                return false;
            };
            let Some(lo) = bytes.next().and_then(|b| (b as char).to_digit(16)) else {
                return false;
            };
            let byte = (hi * 16 + lo) as u8;
            if byte.is_ascii_control() || matches!(byte, b'/' | b'\\' | b'%') {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_' | b'-') {
            return false;
        }
    }
    true
}

fn attachment_media_url(url: &str, side: u32) -> Option<String> {
    if !attachment_url(url) || !matches!(side, MAX_SIDE | PREVIEW_SIDE) {
        return None;
    }
    // Preserve signed query fields verbatim at the value level, without
    // retaining/logging them outside this in-memory cache.
    let mut thumbnail = url::Url::parse(url).ok()?;
    thumbnail.set_host(Some("media.discordapp.net")).ok()?;
    let pairs: Vec<(String, String)> = thumbnail
        .query_pairs()
        .filter(|(k, _)| !matches!(k.as_ref(), "width" | "height" | "format"))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    thumbnail.set_query(None);
    {
        let mut q = thumbnail.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(&k, &v);
        }
        let dimension = side.to_string();
        q.append_pair("width", &dimension)
            .append_pair("height", &dimension)
            .append_pair("format", "png");
    }
    let thumbnail = thumbnail.to_string();
    attachment_url(&thumbnail).then_some(thumbnail)
}

fn snowflake(id: &str) -> Option<u64> {
    if id.is_empty()
        || id.len() > 20
        || id.starts_with('0')
        || !id.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    id.parse().ok()
}

struct Completion {
    key: Key,
    image: Option<egui::ColorImage>,
    // Keep the single enlarged-image admission until queued pixels are consumed
    // or discarded, not merely until the download finishes.
    _preview_permit: Option<OwnedSemaphorePermit>,
}

struct Fetch {
    key: Key,
    cancelled: watch::Receiver<bool>,
    asset_cancelled: Option<watch::Receiver<bool>>,
    results: sync_mpsc::SyncSender<Completion>,
    ctx: egui::Context,
    _work_permit: OwnedSemaphorePermit,
    preview_permit: Option<OwnedSemaphorePermit>,
}

#[derive(Clone)]
struct Worker {
    tx: mpsc::Sender<Fetch>,
    // Channel capacity alone cannot bound queued + active after concurrency is
    // introduced. Every admitted request owns one slot through completion/send.
    slots: Arc<Semaphore>,
    preview: Arc<Semaphore>,
}

impl Worker {
    fn channel() -> (Self, mpsc::Receiver<Fetch>) {
        let (tx, rx) = mpsc::channel(MAX_PENDING);
        (
            Self {
                tx,
                slots: Arc::new(Semaphore::new(MAX_PENDING)),
                preview: Arc::new(Semaphore::new(1)),
            },
            rx,
        )
    }
}

// One lazily started worker/current-thread runtime per app cache/session.
// Dropping the last Sender on logout closes its receiver and lets the thread,
// client and idle connection pool terminate once cancelled requests exit.
// No per-image, retry, timer or decoder threads.

/// Bounded LRU, including bundled textures and negative results. Failed keys
/// are not retried while retained; eviction or explicit clear permits a retry.
pub struct AvatarCache {
    worker: Option<Worker>,
    window_hidden: bool,
    entries: VecDeque<(Key, Option<egui::TextureHandle>)>,
    retained_bytes: usize,
    pending: HashSet<Key>,
    cancel: watch::Sender<bool>,
    preview_cancel: watch::Sender<bool>,
    attachment_cancel: watch::Sender<bool>,
    results_tx: sync_mpsc::SyncSender<Completion>,
    results_rx: sync_mpsc::Receiver<Completion>,
    // Independent receivers allow dropping queued RGBA immediately on preview
    // dismissal or channel change, even if the UI is idle and never polls.
    attachment_results_tx: sync_mpsc::SyncSender<Completion>,
    attachment_results_rx: sync_mpsc::Receiver<Completion>,
    preview_results_tx: sync_mpsc::SyncSender<Completion>,
    preview_results_rx: sync_mpsc::Receiver<Completion>,
    live_active: bool,
    saved_watch: Option<Key>,
    saved_ready: Option<(String, Option<String>, Vec<u8>)>,
    preview_key: Option<Key>,
}

/// Local, nonpersonal diagnostics. Pixel ceiling is conservative, covering
/// queued, active and completed requests; actual queued bytes may be lower.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CachePressure {
    pub retained_texture_bytes: usize,
    pub retained_entries: usize,
    pub admitted_requests: usize,
    pub max_pending_rgba_bytes: usize,
}

impl Default for AvatarCache {
    fn default() -> Self {
        let (cancel, _) = watch::channel(false);
        let (preview_cancel, _) = watch::channel(false);
        let (attachment_cancel, _) = watch::channel(false);
        let (results_tx, results_rx) = sync_mpsc::sync_channel(MAX_PENDING);
        let (attachment_results_tx, attachment_results_rx) = sync_mpsc::sync_channel(MAX_PENDING);
        let (preview_results_tx, preview_results_rx) = sync_mpsc::sync_channel(1);
        Self {
            worker: None,
            window_hidden: false,
            entries: VecDeque::new(),
            retained_bytes: 0,
            pending: HashSet::new(),
            cancel,
            preview_cancel,
            attachment_cancel,
            results_tx,
            results_rx,
            attachment_results_tx,
            attachment_results_rx,
            preview_results_tx,
            preview_results_rx,
            live_active: false,
            saved_watch: None,
            saved_ready: None,
            preview_key: None,
        }
    }
}

impl AvatarCache {
    /// Hiding the tray window cancels only anonymous image I/O. Network/voice
    /// session workers are owned elsewhere and keep running. Already painted
    /// reusable avatars remain in LRU for instant reuse on restore.
    pub fn set_window_hidden(&mut self, hidden: bool) {
        if self.window_hidden == hidden {
            return;
        }
        self.window_hidden = hidden;
        if hidden {
            self.dismiss_attachment_preview();
            self.retire_downloads();
        }
    }

    fn retire_downloads(&mut self) {
        self.cancel.send_replace(true);
        self.preview_cancel.send_replace(true);
        self.attachment_cancel.send_replace(true);
        let (cancel, _) = watch::channel(false);
        let (preview_cancel, _) = watch::channel(false);
        let (attachment_cancel, _) = watch::channel(false);
        let (results_tx, results_rx) = sync_mpsc::sync_channel(MAX_PENDING);
        let (attachment_results_tx, attachment_results_rx) = sync_mpsc::sync_channel(MAX_PENDING);
        let (preview_results_tx, preview_results_rx) = sync_mpsc::sync_channel(1);
        self.cancel = cancel;
        self.preview_cancel = preview_cancel;
        self.attachment_cancel = attachment_cancel;
        self.results_tx = results_tx;
        self.results_rx = results_rx;
        self.attachment_results_tx = attachment_results_tx;
        self.attachment_results_rx = attachment_results_rx;
        self.preview_results_tx = preview_results_tx;
        self.preview_results_rx = preview_results_rx;
        self.pending.clear();
        self.worker = None;
    }

    pub(crate) fn pressure(&self) -> CachePressure {
        let previews = usize::from(self.pending.iter().any(|k| matches!(k, Key::AttachmentPreview(_))));
        let ordinary = self.pending.len() - previews;
        let pressure = CachePressure {
            retained_texture_bytes: self.retained_bytes,
            retained_entries: self.entries.len(),
            admitted_requests: self.pending.len(),
            max_pending_rgba_bytes: ordinary * MAX_SIDE as usize * MAX_SIDE as usize * 4
                + previews * PREVIEW_SIDE as usize * PREVIEW_SIDE as usize * 4,
        };
        debug_assert!(pressure.max_pending_rgba_bytes <= MAX_QUEUED_RGBA_BYTES);
        pressure
    }

    /// Reuse an image already fetched after authenticated READY. This hook never
    /// starts a fetch and retains at most one40x40 thumbnail for the opted-in self.
    pub fn watch_saved_account(
        &mut self,
        profile: &discord_native_egui::saved_account::SavedAccount,
    ) {
        self.saved_watch = None;
        self.saved_ready = None;
        if profile.thumbnail.is_some() {
            return;
        }
        if let Some(hash) = profile.user.avatar.as_deref() {
            self.saved_watch = Key::remote(&profile.user.id, hash, false);
        } else {
            let index = snowflake(&profile.user.id).map_or(0, |id| ((id >> 22) % 6) as usize);
            if let Some(image) = decode_png(DEFAULT_PNG[index]) {
                self.saved_ready = Some((profile.user.id.clone(), None, thumbnail(&image)));
            }
        }
    }
    pub fn take_saved_account_avatar(&mut self) -> Option<(String, Option<String>, Vec<u8>)> {
        self.saved_ready.take()
    }
    /// Cached custom image or bundled default; schedules anonymous PNG work
    /// only when the caller supplies its explicit manual-auth live gate.
    pub fn user(
        &mut self,
        ctx: &egui::Context,
        user: &User,
        live: bool,
    ) -> Option<egui::TextureHandle> {
        self.user_scaled(ctx, user, live, false)
    }
    pub fn user_large(
        &mut self,
        ctx: &egui::Context,
        user: &User,
        live: bool,
    ) -> Option<egui::TextureHandle> {
        self.user_scaled(ctx, user, live, true)
    }
    fn user_scaled(
        &mut self,
        ctx: &egui::Context,
        user: &User,
        live: bool,
        large: bool,
    ) -> Option<egui::TextureHandle> {
        self.prepare(ctx, live);
        if live
            && let Some(key) = user
                .avatar
                .as_deref()
                .and_then(|h| Key::remote(&user.id, h, false))
            && let Some(texture) = self.remote(
                ctx,
                if large {
                    if let Key::User(id, hash) = key {
                        Key::UserLarge(id, hash)
                    } else {
                        key
                    }
                } else {
                    key
                },
            )
        {
            return Some(texture);
        }
        // Keep the already-loaded portrait while a different resolution is
        // pending, instead of flashing the generic avatar in a profile dialog.
        if live
            && let Some(Key::User(id, hash)) = user
                .avatar
                .as_deref()
                .and_then(|h| Key::remote(&user.id, h, false))
        {
            let fallback = if large {
                Key::User(id, hash)
            } else {
                Key::UserLarge(id, hash)
            };
            if let Some(Some(texture)) = self.lookup(&fallback) {
                return Some(texture);
            }
        }
        // User has no discriminator in this model; use the migrated snowflake
        // convention, not a claimed reconstruction of legacy discriminator colors.
        let index = snowflake(&user.id).map_or(0, |id| ((id >> 22) % 6) as u8);
        let key = Key::Default(index);
        if let Some(texture) = self.lookup(&key) {
            return texture;
        }
        let texture = decode_png(DEFAULT_PNG[index as usize]).map(|image| {
            ctx.load_texture(
                "discord-default-avatar",
                avatar_thumbnail(image),
                egui::TextureOptions::LINEAR,
            )
        });
        self.insert(key, texture.clone());
        texture
    }

    /// Missing, invalid, pending, failed, and offline icons return None so the
    /// UI can paint guild initials. No bundled image is used for guilds.
    pub fn guild(
        &mut self,
        ctx: &egui::Context,
        guild: &Guild,
        live: bool,
    ) -> Option<egui::TextureHandle> {
        self.prepare(ctx, live);
        if !live {
            return None;
        }
        let key = Key::remote(&guild.id, guild.icon.as_deref()?, true)?;
        self.remote(ctx, key)
    }

    /// Static frame of a received server banner, with the same account gate,
    /// CDN policy, request admission, decode bounds and LRU as server icons.
    pub fn guild_banner(&mut self, ctx: &egui::Context, guild: &Guild, live: bool) -> Option<egui::TextureHandle> {
        self.prepare(ctx, live);
        if !live || guild.unavailable {return None;}
        let key=Key::guild_banner(&guild.id, guild.banner.as_deref()?)?;
        self.remote(ctx,key)
    }

    /// Locally authored gradient fixture; only the explicit offline server
    /// reference requests it. The texture lives in the same bounded LRU.
    pub fn demo_banner(&mut self,ctx:&egui::Context)->egui::TextureHandle {
        self.prepare(ctx,false);
        if let Some(Some(texture))=self.lookup(&Key::DemoBanner){return texture;}
        let (width,height)=(256usize,144usize);
        let mut rgba=Vec::with_capacity(width*height*4);
        for y in 0..height {
            for x in 0..width {
                let wave=((x as f32*0.045).sin()+(y as f32*0.073).cos())*9.;
                let t=x as f32/(width-1) as f32;
                rgba.extend_from_slice(&[
                    (25.+45.*t+wave).clamp(0.,255.) as u8,
                    (44.+28.*(1.-t)+wave).clamp(0.,255.) as u8,
                    (78.+46.*t+wave).clamp(0.,255.) as u8,255,
                ]);
            }
        }
        let image=egui::ColorImage::from_rgba_unmultiplied([width,height],&rgba);
        let texture=ctx.load_texture("native-offline-banner",image,egui::TextureOptions::LINEAR);
        self.insert(Key::DemoBanner,Some(texture.clone()));
        texture
    }

    /// Received attachment URL, including its signed query, stays memory-only.
    /// Same 256 KiB/256x256 static PNG bounds as avatars; other formats and
    /// larger images return None. The caller supplies its manual-auth live gate.
    pub fn attachment(
        &mut self,
        ctx: &egui::Context,
        url: &str,
        live: bool,
    ) -> Option<egui::TextureHandle> {
        self.prepare(ctx, live);
        if !live {
            return None;
        }
        let thumbnail = attachment_media_url(url, 256)?;
        self.remote(ctx, Key::Attachment(thumbnail))
    }

    pub fn attachment_preview(
        &mut self,
        ctx: &egui::Context,
        url: &str,
        live: bool,
    ) -> Option<egui::TextureHandle> {
        // A revoked gate must clear personal resources even if this is the only
        // image accessor used on the frame. Do not set preview_key before clear.
        self.prepare(ctx, live);
        if !live {
            return None;
        }
        let thumbnail = attachment_media_url(url, PREVIEW_SIDE)?;
        let key = Key::AttachmentPreview(thumbnail);
        if self.preview_key.as_ref().is_some_and(|previous| previous != &key) {
            self.dismiss_attachment_preview();
        }
        self.preview_key = Some(key.clone());
        self.remote(ctx, key)
    }

    /// The enlarged texture is temporary and never lives past dismissal.
    pub fn dismiss_attachment_preview(&mut self) {
        if self.preview_key.is_none()
            && !self.pending.iter().any(|key| matches!(key, Key::AttachmentPreview(_)))
            && !self.entries.iter().any(|(key, _)| matches!(key, Key::AttachmentPreview(_)))
        {
            return;
        }
        // Cancel queued/active download and release its admission promptly.
        // Old completions remain harmless even if they raced cancellation.
        self.preview_cancel.send_replace(true);
        // Drop the receiver: finished RGBA pixels release now, and delayed
        // senders observe disconnection rather than retaining old results.
        let (tx, rx) = sync_mpsc::sync_channel(1);
        self.preview_results_tx = tx;
        self.preview_results_rx = rx;
        let (preview_cancel, _) = watch::channel(false);
        self.preview_cancel = preview_cancel;
        self.preview_key = None;
        self.pending.retain(|key| !matches!(key, Key::AttachmentPreview(_)));
        let mut freed = 0;
        self.entries.retain(|(key, texture)| {
            if matches!(key, Key::AttachmentPreview(_)) {
                freed += texture_bytes(texture);
                false
            } else {
                true
            }
        });
        self.retained_bytes -= freed;
    }

    /// Switching conversations retires old attachment requests/pixels without
    /// invalidating reusable profile avatars or server icons. An old result
    /// still in the completion channel cannot be inserted after this call.
    pub fn leave_channel(&mut self) {
        self.dismiss_attachment_preview();
        self.attachment_cancel.send_replace(true);
        let (tx, rx) = sync_mpsc::sync_channel(MAX_PENDING);
        self.attachment_results_tx = tx;
        self.attachment_results_rx = rx;
        let (attachment_cancel, _) = watch::channel(false);
        self.attachment_cancel = attachment_cancel;
        self.pending.retain(|key| !matches!(key, Key::Attachment(_)));
        let mut freed = 0;
        self.entries.retain(|(key, texture)| {
            if matches!(key, Key::Attachment(_)) {
                freed += texture_bytes(texture);
                false
            } else {
                true
            }
        });
        self.retained_bytes -= freed;
    }

    /// Cancels the old session without joining or waiting. Replacing the result
    /// channel releases queued pixels immediately and makes stale inserts
    /// impossible, including when clear races a completed fetch.
    pub fn clear(&mut self) {
        self.saved_watch = None;
        self.saved_ready = None;
        self.retire_downloads();
        self.entries.clear();
        self.retained_bytes = 0;
        self.live_active = false;
        self.preview_key = None;
    }

    fn prepare(&mut self, ctx: &egui::Context, live: bool) {
        // `live` is the manual session gate, not per-item visibility/preference.
        // A mixed true/false render would clear/refetch; do not weaken logout
        // isolation to hide such a caller bug. Clear also covers live -> live
        // account changes through the parent's MemoryClosed/LoggedOut events.
        if self.live_active && !live {
            self.clear();
        }
        self.live_active = live;
        // Channel size caps both the work per UI call and retained pixel data.
        for _ in 0..MAX_PENDING {
            let Ok(result) = self.preview_results_rx.try_recv()
                .or_else(|_| self.attachment_results_rx.try_recv())
                .or_else(|_| self.results_rx.try_recv())
            else {
                break;
            };
            if self.pending.remove(&result.key) {
                if matches!(result.key, Key::AttachmentPreview(_))
                    && self.preview_key.as_ref() != Some(&result.key)
                {
                    continue;
                }
                if self.saved_watch.as_ref() == Some(&result.key) {
                    if let (Key::User(id, hash), Some(image)) = (&result.key, result.image.as_ref())
                    {
                        self.saved_ready =
                            Some((id.to_string(), Some(hash.clone()), thumbnail(image)));
                    }
                    self.saved_watch = None;
                }
                let texture = result.image.map(|image| {
                    ctx.load_texture("discord-cdn-image", image, egui::TextureOptions::LINEAR)
                });
                self.insert(result.key, texture);
            }
        }
        if self.worker.as_ref().is_some_and(|worker| worker.tx.is_closed()) {
            self.worker = None;
            let failed: Vec<_> = self.pending.drain().collect();
            for key in failed {
                self.insert(key, None);
            }
        }
    }
    // Outer Option distinguishes a retained negative result from an LRU miss.
    fn lookup(&mut self, key: &Key) -> Option<Option<egui::TextureHandle>> {
        let index = self.entries.iter().position(|(k, _)| k == key)?;
        let entry = self.entries.remove(index)?;
        let texture = entry.1.clone();
        self.entries.push_back(entry);
        Some(texture)
    }

    fn insert(&mut self, key: Key, texture: Option<egui::TextureHandle>) {
        if let Some(index) = self.entries.iter().position(|(k, _)| k == &key) {
            if let Some((_, old)) = self.entries.remove(index) {
                self.retained_bytes -= texture_bytes(&old);
            }
        }
        let bytes = texture_bytes(&texture);
        while self.entries.len() >= MAX_TEXTURES || self.retained_bytes + bytes > TEXTURE_BYTES {
            let Some((_, old)) = self.entries.pop_front() else {
                return;
            };
            self.retained_bytes -= texture_bytes(&old);
        }
        self.retained_bytes += bytes;
        self.entries.push_back((key, texture));
    }

    fn remote(&mut self, ctx: &egui::Context, key: Key) -> Option<egui::TextureHandle> {
        if let Some(texture) = self.lookup(&key) {
            return texture;
        }
        if self.window_hidden {
            return None;
        }
        // Prevent multiple enlarged images from decoding concurrently.
        if matches!(key, Key::AttachmentPreview(_))
            && self
                .pending
                .iter()
                .any(|k| matches!(k, Key::AttachmentPreview(_)))
        {
            return None;
        }
        if self.pending.contains(&key) || self.pending.len() >= MAX_PENDING || cfg!(test) {
            return None;
        }
        if self.worker.is_none() {
            self.worker = start_worker();
        }
        if let Some(worker) = self.worker.clone() {
            self.schedule(ctx, key, &worker);
        }
        None
    }

    fn schedule(&mut self, ctx: &egui::Context, key: Key, worker: &Worker) {
        if !self.live_active || self.pending.len() >= MAX_PENDING || self.pending.contains(&key) {
            return;
        }
        if worker.tx.is_closed() {
            self.insert(key, None);
            return;
        }
        let preview_permit = if matches!(key, Key::AttachmentPreview(_)) {
            if self
                .pending
                .iter()
                .any(|key| matches!(key, Key::AttachmentPreview(_)))
            {
                return;
            }
            let Ok(permit) = worker.preview.clone().try_acquire_owned() else {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            };
            Some(permit)
        } else {
            None
        };
        let Ok(work_permit) = worker.slots.clone().try_acquire_owned() else {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        };
        let request = Fetch {
            key: key.clone(),
            cancelled: self.cancel.subscribe(),
            asset_cancelled: match &key {
                Key::AttachmentPreview(_) => Some(self.preview_cancel.subscribe()),
                Key::Attachment(_) => Some(self.attachment_cancel.subscribe()),
                _ => None,
            },
            results: match &key {
                Key::AttachmentPreview(_) => self.preview_results_tx.clone(),
                Key::Attachment(_) => self.attachment_results_tx.clone(),
                _ => self.results_tx.clone(),
            },
            ctx: ctx.clone(),
            _work_permit: work_permit,
            preview_permit,
        };
        match worker.tx.try_send(request) {
            Ok(()) => {
                self.pending.insert(key);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => self.insert(key, None),
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Other visible items may have filled the shared queue. Retry
                // admission on a later frame, with no timer/task allocation.
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
    }
}

/// Alpha-weighted area resampling in premultiplied space. Done exactly once
/// per decoded thumbnail (never per frame), so transparent outlines do not
/// acquire a dark or coloured fringe during reduction.
fn resample_avatar(image: &egui::ColorImage, target: [usize; 2]) -> egui::ColorImage {
    let [width,height]=image.size;
    let [out_w,out_h]=target;
    if target==image.size {return image.clone();}
    if out_w==0||out_h==0||width==0||height==0 {return image.clone();}
    let mut pixels=Vec::with_capacity(out_w*out_h);
    for y in 0..out_h {
        let top=y as f64 * height as f64 / out_h as f64;
        let bottom=(y+1) as f64 * height as f64 / out_h as f64;
        for x in 0..out_w {
            let left=x as f64 * width as f64 / out_w as f64;
            let right=(x+1) as f64 * width as f64 / out_w as f64;
            let mut alpha_sum=0.0f64;
            let mut premul=[0.0f64;3];
            for sy in top.floor() as usize..(bottom.ceil() as usize).min(height) {
                let cover_y=(bottom.min((sy+1) as f64)-top.max(sy as f64)).max(0.);
                for sx in left.floor() as usize..(right.ceil() as usize).min(width) {
                    let cover_x=(right.min((sx+1) as f64)-left.max(sx as f64)).max(0.);
                    let weight=cover_x*cover_y;
                    let [r,g,b,a]=image.pixels[sy*width+sx].to_srgba_unmultiplied();
                    let weighted_alpha=weight*a as f64;
                    alpha_sum+=weighted_alpha;
                    premul[0]+=r as f64*weighted_alpha;
                    premul[1]+=g as f64*weighted_alpha;
                    premul[2]+=b as f64*weighted_alpha;
                }
            }
            let area=(right-left)*(bottom-top);
            let alpha=(alpha_sum/area).round().clamp(0.,255.) as u8;
            let rgb=if alpha_sum>0. {
                premul.map(|value|(value/alpha_sum).round().clamp(0.,255.) as u8)
            } else {[0,0,0]};
            pixels.push(egui::Color32::from_rgba_unmultiplied(rgb[0],rgb[1],rgb[2],alpha));
        }
    }
    egui::ColorImage {size:target,source_size:egui::vec2(out_w as f32,out_h as f32),pixels}
}

fn avatar_thumbnail(image: egui::ColorImage)->egui::ColorImage {
    let [width,height]=image.size;
    if width<=AVATAR_THUMB_SIDE&&height<=AVATAR_THUMB_SIDE {return image;}
    let ratio=(AVATAR_THUMB_SIDE as f64/width.max(height) as f64).min(1.);
    resample_avatar(&image,[(width as f64*ratio).round().max(1.) as usize,
        (height as f64*ratio).round().max(1.) as usize])
}

fn thumbnail(image: &egui::ColorImage) -> Vec<u8> {
    let side = discord_native_egui::saved_account::AVATAR_SIDE;
    let reduced=resample_avatar(image,[side,side]);
    let mut rgba = Vec::with_capacity(side * side * 4);
    for pixel in reduced.pixels {
        rgba.extend_from_slice(&pixel.to_srgba_unmultiplied());
    }
    rgba
}
fn texture_bytes(texture: &Option<egui::TextureHandle>) -> usize {
    texture.as_ref().map_or(0, |t| {
        let [width, height] = t.size();
        width * height * 4
    })
}

impl Drop for AvatarCache {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        self.preview_cancel.send_replace(true);
        self.attachment_cancel.send_replace(true);
    }
}

fn start_worker() -> Option<Worker> {
    let (worker, rx) = Worker::channel();
    std::thread::Builder::new()
        .name("avatar-cache".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(1)
                .thread_keep_alive(TIMEOUT)
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                // Separate anonymous client: no session client, cookies, token,
                // Authorization, environment proxies, redirects, or referer.
                let Ok(http) = reqwest::Client::builder()
                    .https_only(true)
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .referer(false)
                    // Anonymous connections only, <=1 idle per allowed origin
                    // (two fixed CDN hosts), evicted after a finite interval.
                    .pool_max_idle_per_host(1)
                    .pool_idle_timeout(POOL_IDLE)
                    .connect_timeout(TIMEOUT)
                    .timeout(TIMEOUT)
                    .build()
                else {
                    return;
                };
                run_worker(rx, move |key| {
                    let http = http.clone();
                    async move { fetch_png(&http, &key).await }
                })
                .await;
            });
        })
        .ok()?;
    Some(worker)
}

// Poll bounded request futures directly on the one current-thread runtime. Four
// may fetch; the rest wait for admission while also observing cancellation, so
// a logged-out queue releases slots even if another cache occupies all four.
// No spawned per-image task, decoder thread, extra runtime or unbounded queue.
// Decode remains synchronous and bounded; concurrency overlaps anonymous I/O.
async fn run_worker<F, Fut>(rx: mpsc::Receiver<Fetch>, fetch: F)
where
    F: Fn(Key) -> Fut,
    Fut: Future<Output = Option<egui::ColorImage>>,
{
    run_worker_with_idle_timeout(rx, fetch, POOL_IDLE).await;
}

async fn run_worker_with_idle_timeout<F, Fut>(
    mut rx: mpsc::Receiver<Fetch>, fetch: F, idle: Duration,
)
where
    F: Fn(Key) -> Fut,
    Fut: Future<Output = Option<egui::ColorImage>>,
{
    let fetching = Semaphore::new(MAX_ACTIVE);
    let mut requests = FuturesUnordered::new();
    let mut open = true;
    while open || !requests.is_empty() {
        tokio::select! {
            biased;
            Some(()) = requests.next(), if !requests.is_empty() => {},
            request = rx.recv(), if open && requests.len() < MAX_PENDING => {
                match request {
                    Some(request) => requests.push(run_request(request, &fetching, &fetch)),
                    None => open = false,
                }
            }
            // No images requested for a finite interval. Tear down the idle
            // Tokio runtime and HTTP connection pool; a future request starts
            // a new worker lazily, after prepare observes the closed sender.
            _ = tokio::time::sleep(idle), if open && requests.is_empty() => break,
        }
    }
}

async fn run_request<F, Fut>(mut request: Fetch, fetching: &Semaphore, fetch: &F)
where
    F: Fn(Key) -> Fut,
    Fut: Future<Output = Option<egui::ColorImage>>,
{
    if request_cancelled(&request) {
        return;
    }
    let _active = tokio::select! {
        biased;
        _ = request.cancelled.changed() => return,
        _ = asset_cancelled(&mut request.asset_cancelled) => return,
        permit = fetching.acquire() => match permit {
            Ok(permit) => permit,
            Err(_) => return,
        }
    };
    if request_cancelled(&request) {
        return;
    }
    let image = tokio::select! {
        biased;
        _ = request.cancelled.changed() => return,
        _ = asset_cancelled(&mut request.asset_cancelled) => return,
        image = tokio::time::timeout(TIMEOUT, fetch(request.key.clone())) => {
            image.ok().flatten()
        }
    };
    if request_cancelled(&request) {
        return;
    }
    // Nonblocking delivery: pending counts images even after completion. Clear
    // replaces this channel; a racing old-session result cannot reach the UI.
    if request
        .results
        .try_send(Completion {
            key: request.key,
            image,
            _preview_permit: request.preview_permit,
        })
        .is_ok()
    {
        request.ctx.request_repaint();
    }
}

fn request_cancelled(request: &Fetch) -> bool {
    let stopped = |rx: &watch::Receiver<bool>| *rx.borrow() || rx.has_changed().is_err();
    stopped(&request.cancelled)
        || request.asset_cancelled.as_ref().is_some_and(stopped)
}

async fn asset_cancelled(rx: &mut Option<watch::Receiver<bool>>) {
    if let Some(rx) = rx {
        let _ = rx.changed().await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn fetch_png(http: &reqwest::Client, key: &Key) -> Option<egui::ColorImage> {
    let url = key.url()?;
    let (max_bytes, max_side) = if matches!(key, Key::AttachmentPreview(_)) {
        (PREVIEW_BYTES, PREVIEW_SIDE)
    } else {
        (MAX_BYTES, MAX_SIDE)
    };
    let mut response = http
        .get(url)
        .header(reqwest::header::ACCEPT, "image/png")
        .send()
        .await
        .ok()?;
    if response.status() != reqwest::StatusCode::OK
        || response
            .content_length()
            .is_some_and(|n| n > max_bytes as u64)
    {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > max_bytes - bytes.len() {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    decode_png_limited(&bytes, max_bytes, max_side).map(|image| {
        if matches!(key, Key::User(..)) {avatar_thumbnail(image)} else {image}
    })
}

fn decode_png(bytes: &[u8]) -> Option<egui::ColorImage> {
    decode_png_limited(bytes, MAX_BYTES, MAX_SIDE)
}

fn decode_png_limited(bytes: &[u8], max_bytes: usize, max_side: u32) -> Option<egui::ColorImage> {
    // Check IHDR before asking the decoder to allocate or parse metadata.
    if bytes.len() < 33
        || bytes.len() > max_bytes
        || &bytes[..16] != b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
    {
        return None;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    if !(1..=max_side).contains(&width) || !(1..=max_side).contains(&height) {
        return None;
    }
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_limits(png::Limits {
        bytes: max_side as usize * max_side as usize * 4,
    });
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    // Static first-frame PNGs only, including for Discord's a_ hashes.
    if reader.info().animation_control.is_some() {
        return None;
    }
    let buffer_size = reader.output_buffer_size()?;
    if buffer_size > max_side as usize * max_side as usize * 4 {
        return None;
    }
    let mut decoded = vec![0; buffer_size];
    let info = reader.next_frame(&mut decoded).ok()?;
    if info.width != width || info.height != height || info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    reader.finish().ok()?;
    let pixels = (width as usize).checked_mul(height as usize)?;
    let data = &decoded[..info.buffer_size()];
    // Convert directly from the decoder's buffer into egui's Color32 vector.
    // The old path retained a second full RGBA Vec while ColorImage copied it,
    // adding another 2.25 MiB at the preview size during synchronous decode.
    let mut rgba = Vec::with_capacity(pixels);
    match info.color_type {
        png::ColorType::Rgba => {
            if data.len() != pixels * 4 { return None; }
            for p in data.chunks_exact(4) {
                rgba.push(egui::Color32::from_rgba_unmultiplied(p[0],p[1],p[2],p[3]));
            }
        }
        png::ColorType::Rgb => {
            if data.len() != pixels * 3 { return None; }
            for p in data.chunks_exact(3) {
                rgba.push(egui::Color32::from_rgb(p[0], p[1], p[2]));
            }
        }
        png::ColorType::Grayscale => {
            if data.len() != pixels { return None; }
            for &g in data {
                rgba.push(egui::Color32::from_gray(g));
            }
        }
        png::ColorType::GrayscaleAlpha => {
            if data.len() != pixels * 2 { return None; }
            for p in data.chunks_exact(2) {
                rgba.push(egui::Color32::from_rgba_unmultiplied(p[0], p[0], p[0], p[1]));
            }
        }
        png::ColorType::Indexed => return None,
    }
    if rgba.len() != pixels {
        return None;
    }
    Some(egui::ColorImage::new([width as usize, height as usize], rgba))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn dismissed_preview_and_channel_drop_completed_pixels_even_while_ui_is_idle() {
        let ctx = egui::Context::default();
        let mut cache = AvatarCache::default();
        let preview = Key::AttachmentPreview("preview".into());
        let attachment = Key::Attachment("attachment".into());
        let old_preview = cache.preview_results_tx.clone();
        let old_attachment = cache.attachment_results_tx.clone();
        cache.pending.insert(preview.clone());
        cache.pending.insert(attachment.clone());
        cache.preview_key = Some(preview.clone());
        assert!(old_preview.try_send(Completion {
            key: preview,
            image: Some(egui::ColorImage::filled([PREVIEW_SIDE as usize, PREVIEW_SIDE as usize], egui::Color32::WHITE)),
            _preview_permit: None,
        }).is_ok());
        assert!(old_attachment.try_send(Completion {
            key: attachment,
            image: Some(egui::ColorImage::filled([MAX_SIDE as usize, MAX_SIDE as usize], egui::Color32::WHITE)),
            _preview_permit: None,
        }).is_ok());
        assert_eq!(cache.pressure().admitted_requests, 2);
        cache.dismiss_attachment_preview();
        assert!(old_preview.try_send(Completion {
            key: Key::AttachmentPreview("late".into()), image: None, _preview_permit: None,
        }).is_err());
        assert_eq!(cache.pressure().admitted_requests, 1);
        cache.leave_channel();
        assert!(old_attachment.try_send(Completion {
            key: Key::Attachment("late".into()), image: None, _preview_permit: None,
        }).is_err());
        assert_eq!(cache.pressure().max_pending_rgba_bytes, 0);
        cache.prepare(&ctx, true);
        assert_eq!(cache.pressure().retained_texture_bytes, 0);
        assert_eq!(cache.pressure().retained_entries, 0);
    }

    #[test]
    fn pressure_upper_bound_is_bytes_not_just_entry_count() {
        let mut cache = AvatarCache::default();
        for id in 1..MAX_PENDING {
            cache.pending.insert(Key::Default(id as u8));
        }
        cache.pending.insert(Key::AttachmentPreview("one".into()));
        let stats = cache.pressure();
        assert_eq!(stats.admitted_requests, MAX_PENDING);
        assert_eq!(stats.max_pending_rgba_bytes, MAX_QUEUED_RGBA_BYTES);
        cache.clear();
        assert_eq!(cache.pressure().max_pending_rgba_bytes, 0);
    }

    #[test]
    fn logout_releases_worker_channel_without_reusing_old_session() {
        let mut cache = live_cache();
        let (worker, rx) = Worker::channel();
        cache.worker = Some(worker);
        assert!(!rx.is_closed());
        cache.clear();
        assert!(rx.is_closed(), "logout must let idle worker terminate");
        assert!(cache.worker.is_none());
        assert!(cache.pending.is_empty());
        assert!(!cache.live_active);
    }

    #[test]
    fn hiding_tray_retires_downloads_without_losing_reusable_cached_icons() {
        let ctx = egui::Context::default();
        let mut cache = live_cache();
        let avatar = ctx.load_texture(
            "retain-avatar-on-hide",
            egui::ColorImage::filled([16, 16], egui::Color32::WHITE),
            egui::TextureOptions::LINEAR,
        );
        cache.insert(Key::Default(1), Some(avatar));
        let (worker, rx) = Worker::channel();
        cache.worker = Some(worker);
        let cancelled = cache.cancel.subscribe();
        cache.pending.insert(synthetic_key(42));
        cache.set_window_hidden(true);
        assert!(*cancelled.borrow(), "active work must observe cancellation");
        assert!(rx.is_closed(), "no background worker after hiding");
        assert_eq!(cache.pressure().retained_texture_bytes, 16 * 16 * 4);
        assert!(cache.pending.is_empty());
        cache.set_window_hidden(false);
        assert!(!cache.window_hidden);
        assert!(cache.lookup(&Key::Default(1)).unwrap().is_some());
    }

    #[tokio::test]
    async fn idle_image_worker_exits_and_releases_its_sender_without_logout() {
        let (worker, rx) = Worker::channel();
        let task = tokio::spawn(async move {
            run_worker_with_idle_timeout(rx, |_| async { None }, Duration::from_millis(15)).await;
        });
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("idle image worker did not terminate")
            .expect("idle image worker panicked");
        assert!(worker.tx.is_closed());
        assert_eq!(worker.slots.available_permits(), MAX_PENDING);
    }

    #[test]
    fn opening_a_large_portrait_reuses_the_loaded_small_image_without_a_flash() {
        let ctx = egui::Context::default();
        let mut cache = AvatarCache::default();
        cache.prepare(&ctx, true);
        let user = User {
            id: "123".into(),
            username: "Synthetic".into(),
            avatar: Some("0123456789abcdef0123456789abcdef".into()),
            ..Default::default()
        };
        let texture = ctx.load_texture(
            "synthetic-small",
            egui::ColorImage::filled([2, 2], egui::Color32::WHITE),
            egui::TextureOptions::LINEAR,
        );
        cache.insert(
            Key::remote(&user.id, user.avatar.as_deref().unwrap(), false).unwrap(),
            Some(texture.clone()),
        );
        assert_eq!(
            cache.user_large(&ctx, &user, true).unwrap().id(),
            texture.id()
        );
        assert!(
            cache.pending.is_empty(),
            "unit tests must never start CDN requests"
        );
        cache.clear();
        assert!(!cache.live_active);
        assert!(cache.entries.is_empty());
    }
    #[test]
    fn exact_cdn_paths_and_validated_components_only() {
        assert_eq!(
            Key::remote("42", HASH, false).unwrap().url().unwrap(),
            format!("https://cdn.discordapp.com/avatars/42/{HASH}.png?size=128")
        );
        assert_eq!(
            Key::remote("18446744073709551615", &format!("a_{HASH}"), true)
                .unwrap()
                .url()
                .unwrap(),
            format!("https://cdn.discordapp.com/icons/18446744073709551615/a_{HASH}.png?size=128")
        );
        assert!(Key::Default(0).url().is_none());
        for id in [
            "",
            "0",
            "01",
            "-1",
            "+1",
            " 1",
            "1/2",
            "1?size=1",
            "1#x",
            "١",
            "18446744073709551616",
            "https://evil.test",
        ] {
            assert!(Key::remote(id, HASH, false).is_none(), "invalid id");
        }
        for hash in [
            "",
            "abc",
            "0123456789ABCDEF0123456789ABCDEF",
            "a_",
            "../x",
            "0123456789abcdef0123456789abcdef?x",
            "0123456789abcdef0123456789abcdef.png",
            "https://cdn.discordapp.com/embed/avatars/0.png",
        ] {
            assert!(Key::remote("42", hash, true).is_none(), "invalid hash");
        }
    }

    #[test]
    fn bundled_public_pngs_have_recorded_provenance_and_size() {
        use sha2::{Digest, Sha256};
        for (index, bytes) in DEFAULT_PNG.iter().enumerate() {
            assert_eq!(
                format!("{:x}", Sha256::digest(bytes)),
                DEFAULT_SHA256[index]
            );
            assert_eq!(decode_png(bytes).unwrap().size, [256, 256]);
        }
    }
    #[test]
    fn avatar_minification_is_bounded_and_preserves_alpha_colours() {
        let source=egui::ColorImage {
            size:[2,2],source_size:egui::vec2(2.,2.),
            pixels:vec![
                egui::Color32::WHITE,
                egui::Color32::from_rgba_unmultiplied(255,0,0,0),
                egui::Color32::TRANSPARENT,
                egui::Color32::TRANSPARENT,
            ],
        };
        let sample=resample_avatar(&source,[1,1]);
        assert_eq!(sample.size,[1,1]);
        let [r,g,b,a]=sample.pixels[0].to_srgba_unmultiplied();
        assert_eq!([r,g,b,a],[255,255,255,64],
            "transparent neighbour colours must not bleed into the edge");
        let smooth=avatar_thumbnail(egui::ColorImage::filled(
            [256,256],egui::Color32::from_rgb(40,120,210)));
        assert_eq!(smooth.size,[96,96]);
        assert!(smooth.pixels.iter().all(|pixel|pixel.to_srgba_unmultiplied()==[40,120,210,255]));
        let bytes=thumbnail(&source);
        assert_eq!(bytes.len(),discord_native_egui::saved_account::AVATAR_SIDE.pow(2)*4);
        assert_eq!(bytes[..4],[255,255,255,255]);
    }
    #[test]
    fn bundled_small_avatar_reduces_gpu_allocation_without_changing_sources() {
        let ctx=egui::Context::default();
        let mut cache=AvatarCache::default();
        let user=User {id:"12345".into(),username:"Synthetic".into(),..Default::default()};
        let avatar=cache.user(&ctx,&user,false).expect("bundled avatar");
        assert_eq!(avatar.size(),[AVATAR_THUMB_SIDE,AVATAR_THUMB_SIDE]);
        assert_eq!(cache.retained_bytes,AVATAR_THUMB_SIDE*AVATAR_THUMB_SIDE*4);
        assert_eq!(cache.user(&ctx,&user,false).unwrap().id(),avatar.id());
        assert!(cache.pending.is_empty());
    }

    #[test]
    fn png_limits_reject_before_large_allocations() {
        for (w, h) in [(0, 1), (1, 0), (257, 1), (1, 257), (u32::MAX, u32::MAX)] {
            let mut bytes = DEFAULT_PNG[0].to_vec();
            bytes[16..20].copy_from_slice(&w.to_be_bytes());
            bytes[20..24].copy_from_slice(&h.to_be_bytes());
            assert!(decode_png(&bytes).is_none());
        }
        assert!(decode_png(&vec![0; MAX_BYTES + 1]).is_none());
        assert!(decode_png(&DEFAULT_PNG[0][..32]).is_none());
        let mut corrupt = DEFAULT_PNG[0].to_vec();
        corrupt[29] ^= 1; // IHDR CRC.
        assert!(decode_png(&corrupt).is_none());
    }

    #[test]
    fn offline_fallback_never_schedules_or_retains_remote_images() {
        let ctx = egui::Context::default();
        let mut cache = AvatarCache::default();
        let user = User {
            id: "42".into(),
            avatar: Some(HASH.into()),
            ..Default::default()
        };
        let guild = Guild {
            id: "42".into(),
            icon: Some(HASH.into()),
            ..Default::default()
        };
        let default = cache.user(&ctx, &user, false).unwrap();
        assert_eq!(cache.user(&ctx, &user, false).unwrap().id(), default.id());
        assert!(cache.guild(&ctx, &guild, false).is_none());
        assert!(
            cache
                .attachment(
                    &ctx,
                    "https://cdn.discordapp.com/attachments/1/2/mock.png?ex=synthetic",
                    false
                )
                .is_none()
        );
        assert!(cache.pending.is_empty());
        assert_eq!(cache.cancel.receiver_count(), 0);
        // Turning live off also clears previously cached personal resources.
        cache.live_active = true;
        cache.insert(Key::remote("42", HASH, false).unwrap(), Some(default));
        cache.user(&ctx, &user, false);
        assert!(
            cache
                .entries
                .iter()
                .all(|(key, _)| matches!(key, Key::Default(_)))
        );
    }

    #[test]
    fn pending_is_bounded_deduplicated_and_clear_isolates_old_results() {
        let ctx = egui::Context::default();
        let mut cache = AvatarCache::default();
        cache.live_active = true;
        // Inert channels exercise admission/cancellation without a worker or HTTP.
        let (worker, mut rx) = Worker::channel();
        for id in 1..=MAX_PENDING + 1 {
            let key = Key::remote(&id.to_string(), HASH, false).unwrap();
            cache.schedule(&ctx, key.clone(), &worker);
            cache.schedule(&ctx, key, &worker);
        }
        assert_eq!(cache.pending.len(), MAX_PENDING);
        assert_eq!(rx.len(), MAX_PENDING);
        let old = rx.try_recv().unwrap();
        cache.clear();
        assert!(*old.cancelled.borrow());
        assert!(
            old.results
                .try_send(Completion {
                    key: old.key,
                    image: None,
                    _preview_permit: None,
                })
                .is_err()
        );
        cache.prepare(&ctx, true);
        assert!(cache.entries.is_empty());
        assert!(cache.pending.is_empty());
    }

    #[test]
    fn lru_bounds_successes_and_negative_results() {
        let ctx = egui::Context::default();
        let texture = ctx.load_texture(
            "test",
            egui::ColorImage::from_rgba_unmultiplied([1, 1], &[255, 255, 255, 255]),
            egui::TextureOptions::LINEAR,
        );
        let mut cache = AvatarCache::default();
        for id in 1..=MAX_TEXTURES {
            cache.insert(
                Key::remote(&id.to_string(), HASH, false).unwrap(),
                Some(texture.clone()),
            );
        }
        let first = Key::remote("1", HASH, false).unwrap();
        assert!(cache.lookup(&first).unwrap().is_some());
        cache.insert(Key::remote("129", HASH, false).unwrap(), None);
        assert_eq!(cache.entries.len(), MAX_TEXTURES);
        assert!(
            cache
                .lookup(&Key::remote("2", HASH, false).unwrap())
                .is_none()
        );
        assert!(cache.lookup(&first).is_some());
        assert!(
            cache
                .lookup(&Key::remote("129", HASH, false).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn saved_account_thumbnail_reuses_only_matching_completed_avatar_and_clears_on_exit() {
        let mut cache = AvatarCache::default();
        let ctx = egui::Context::default();
        let profile = discord_native_egui::saved_account::SavedAccount::from_user(&User {
            id: "200".into(),
            username: "Synthetic account".into(),
            avatar: Some(HASH.into()),
            ..Default::default()
        })
        .unwrap();
        cache.watch_saved_account(&profile);
        assert!(
            cache.pending.is_empty() && cache.entries.is_empty(),
            "watch alone must never schedule a network request"
        );
        let key = Key::remote("200", HASH, false).unwrap();
        cache.pending.insert(key.clone());
        cache
            .results_tx
            .try_send(Completion {
                key,
                image: Some(egui::ColorImage::filled(
                    [128, 128],
                    egui::Color32::from_rgb(12, 34, 56),
                )),
                _preview_permit: None,
            })
            .unwrap();
        cache.prepare(&ctx, true);
        let (id, hash, rgba) = cache.take_saved_account_avatar().unwrap();
        assert_eq!(id, "200");
        assert_eq!(hash.as_deref(), Some(HASH));
        assert_eq!(rgba.len(), discord_native_egui::saved_account::AVATAR_BYTES);
        assert!(rgba.chunks_exact(4).all(|p| p == [12, 34, 56, 255]));
        assert!(cache.take_saved_account_avatar().is_none());
        cache.watch_saved_account(&profile);
        cache.clear();
        assert!(cache.saved_watch.is_none() && cache.saved_ready.is_none());
    }
    #[test]
    fn texture_budget_and_queued_pixel_budget_total_at_most_sixteen_mib() {
        let ctx = egui::Context::default();
        let texture = ctx.load_texture(
            "test",
            decode_png(DEFAULT_PNG[0]).unwrap(),
            egui::TextureOptions::LINEAR,
        );
        let mut cache = AvatarCache::default();
        for id in 1..=MAX_TEXTURES {
            cache.insert(
                Key::remote(&id.to_string(), HASH, false).unwrap(),
                Some(texture.clone()),
            );
            assert!(cache.retained_bytes <= TEXTURE_BYTES);
        }
        assert_eq!(cache.retained_bytes, TEXTURE_BYTES);
        assert_eq!(cache.entries.len(), 32);
        let queued_pixels = MAX_PENDING * MAX_SIDE as usize * MAX_SIDE as usize * 4;
        assert!(TEXTURE_BYTES + queued_pixels <= 16 * 1024 * 1024);
        cache.clear();
        assert_eq!(cache.retained_bytes, 0);
    }

    #[test]
    fn attachment_urls_have_exact_origins_paths_and_memory_only_queries() {
        for host in ["cdn.discordapp.com", "media.discordapp.net"] {
            let raw = format!(
                "https://{host}/attachments/1/2/mock%20image.png?ex=synthetic&is=synthetic&hm=synthetic"
            );
            assert!(attachment_url(&raw));
            assert_eq!(
                Key::Attachment(raw.clone()).url().as_deref(),
                Some(raw.as_str())
            );
        }
        for raw in [
            "http://cdn.discordapp.com/attachments/1/2/mock.png",
            "https://cdn.discordapp.com.evil.test/attachments/1/2/mock.png",
            "https://user@cdn.discordapp.com/attachments/1/2/mock.png",
            "https://@cdn.discordapp.com/attachments/1/2/mock.png",
            "https://cdn.discordapp.com:443/attachments/1/2/mock.png",
            "https://cdn.discordapp.com:444/attachments/1/2/mock.png",
            "https://cdn.discordapp.com/avatars/1/mock.png",
            "https://media.discordapp.net/icons/1/mock.png",
            "https://cdn.discordapp.com/attachments/1/2/mock.png#fragment",
            "https://cdn.discordapp.com/attachments/1/2/../mock.png",
            "https://cdn.discordapp.com/attachments/1/2/%2fmock.png",
            "https://cdn.discordapp.com/attachments/1/2/%5cmock.png",
            "https://cdn.discordapp.com/attachments/1/2/%00mock.png",
            "https://cdn.discordapp.com/attachments/1/2/%xx.png",
            "https://cdn.discordapp.com/attachments/1/2/%252f.png",
            "https://cdn.discordapp.com/attachments/1/2/mock.png/extra",
            "https://cdn.discordapp.com/attachments/1/not-an-id/mock.png",
        ] {
            assert!(!attachment_url(raw), "invalid attachment URL");
        }
        assert!(!attachment_url(&format!(
            "https://cdn.discordapp.com/attachments/1/2/mock.png?{}",
            "x".repeat(2049)
        )));
        assert!(decode_png(b"GIF89a").is_none());
        assert!(decode_png(b"\xff\xd8\xff\xe0JPEG").is_none());
    }

    #[test]
    fn enlarged_attachment_is_opt_in_bounded_and_released_when_closed() {
        let source = "https://cdn.discordapp.com/attachments/1/2/demo.png?ex=synthetic";
        let small = attachment_media_url(source, MAX_SIDE).unwrap();
        let large = attachment_media_url(source, PREVIEW_SIDE).unwrap();
        assert!(small.contains("width=256") && small.contains("height=256"));
        assert!(large.contains("width=768") && large.contains("height=768"));
        assert!(large.contains("ex=synthetic"));
        assert!(
            attachment_media_url("https://other.example/attachments/1/2/x.png", PREVIEW_SIDE)
                .is_none()
        );
        assert!(attachment_media_url(source, 4096).is_none());

        let ctx = egui::Context::default();
        let mut cache = AvatarCache::default();
        let key = Key::AttachmentPreview(large);
        let texture = ctx.load_texture(
            "synthetic-preview",
            egui::ColorImage::filled([PREVIEW_SIDE as usize, 128], egui::Color32::WHITE),
            egui::TextureOptions::LINEAR,
        );
        cache.preview_key = Some(key.clone());
        cache.insert(key, Some(texture));
        assert!(cache.retained_bytes > 0);
        cache.dismiss_attachment_preview();
        assert_eq!(cache.retained_bytes, 0);
        assert!(cache.preview_key.is_none() && cache.entries.is_empty());
        assert!(cache.pending.is_empty());
        // Even with a pending avatar queue, only one enlarged preview is accepted.
        let queued = (MAX_PENDING - 1) * MAX_SIDE as usize * MAX_SIDE as usize * 4
            + PREVIEW_SIDE as usize * PREVIEW_SIDE as usize * 4;
        assert!(TEXTURE_BYTES + queued <= 18 * 1024 * 1024);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dismissing_preview_aborts_inflight_fetch_and_frees_global_admission() {
        let ctx = egui::Context::default();
        let mut cache = live_cache();
        let (worker, rx) = Worker::channel();
        let slots = worker.slots.clone();
        let previews = worker.preview.clone();
        let key = Key::AttachmentPreview(
            attachment_media_url(
                "https://cdn.discordapp.com/attachments/1/2/test.png?ex=synthetic",
                PREVIEW_SIDE,
            )
            .unwrap(),
        );
        cache.preview_key = Some(key.clone());
        cache.schedule(&ctx, key.clone(), &worker);
        assert!(cache.pending.contains(&key));
        drop(worker);
        let (started_tx, mut started_rx) = mpsc::channel(1);
        let fetch = move |_key| {
            let started_tx = started_tx.clone();
            async move {
                started_tx.send(()).await.unwrap();
                std::future::pending::<Option<egui::ColorImage>>().await
            }
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(run_worker(rx, fetch), async {
                started_rx.recv().await.expect("preview fetch started");
                cache.dismiss_attachment_preview();
            });
        })
        .await
        .expect("dismissed preview must not wait for network timeout");
        assert_eq!(slots.available_permits(), MAX_PENDING);
        assert_eq!(previews.available_permits(), 1);
        assert!(cache.pending.is_empty());
        assert!(cache.results_rx.try_recv().is_err());
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn channel_switch_retires_image_work_without_evicting_reusable_avatars() {
        let ctx = egui::Context::default();
        let mut cache = live_cache();
        let (worker, mut rx) = Worker::channel();
        let avatar = synthetic_key(5);
        let thumb = Key::Attachment(
            "https://cdn.discordapp.com/attachments/1/2/thumb.png?ex=synthetic".into(),
        );
        let preview = Key::AttachmentPreview(
            "https://cdn.discordapp.com/attachments/1/2/large.png?ex=synthetic".into(),
        );
        let texture = ctx.load_texture(
            "cached-portrait",
            egui::ColorImage::filled([16, 16], egui::Color32::WHITE),
            egui::TextureOptions::LINEAR,
        );
        cache.insert(avatar.clone(), Some(texture.clone()));
        cache.insert(thumb.clone(), Some(texture.clone()));
        cache.insert(preview.clone(), Some(texture));
        cache.preview_key = Some(preview.clone());
        cache.schedule(&ctx, thumb.clone(), &worker);
        cache.schedule(&ctx, preview.clone(), &worker);
        let first = rx.try_recv().unwrap();
        let second = rx.try_recv().unwrap();
        cache.leave_channel();
        for request in [first, second] {
            assert!(*request.asset_cancelled.as_ref().unwrap().borrow());
        }
        assert!(!cache.pending.contains(&thumb) && !cache.pending.contains(&preview));
        assert!(cache.lookup(&thumb).is_none() && cache.lookup(&preview).is_none());
        assert!(cache.lookup(&avatar).unwrap().is_some());
        assert_eq!(cache.retained_bytes, 16 * 16 * 4);
    }

    #[test]
    fn large_decoding_requires_explicit_preview_limits() {
        // Check dimension cap before untrusted PNG bytes can allocate a pixel buffer.
        let mut header = DEFAULT_PNG[0].to_vec();
        header[16..20].copy_from_slice(&512u32.to_be_bytes());
        header[20..24].copy_from_slice(&512u32.to_be_bytes());
        assert!(decode_png(&header).is_none());
        assert!(decode_png_limited(&header, PREVIEW_BYTES, PREVIEW_SIDE).is_none()); // CRC mismatch
        assert!(
            decode_png_limited(&vec![0; PREVIEW_BYTES + 1], PREVIEW_BYTES, PREVIEW_SIDE).is_none()
        );
    }

    #[test]
    fn guild_icon_streaming_is_optional_bounded_and_duplicate_checked() {
        let guild: Guild =
            serde_json::from_str(&format!(r#"{{"id":"42","icon":"{HASH}"}}"#)).unwrap();
        assert_eq!(guild.icon.as_deref(), Some(HASH));
        for json in [r#"{"id":"42"}"#, r#"{"id":"42","icon":null}"#] {
            assert!(serde_json::from_str::<Guild>(json).unwrap().icon.is_none());
        }
        assert!(serde_json::from_str::<Guild>(r#"{"id":"42","icon":null,"icon":null}"#).is_err());
        assert!(
            serde_json::from_str::<Guild>(&format!(
                r#"{{"id":"42","icon":"{}"}}"#,
                "x".repeat(257)
            ))
            .is_err()
        );
    }

    #[test]
    fn guild_banner_only_accepts_received_bounded_hashes_and_fixed_cdn_path() {
        let guild:Guild=serde_json::from_str(&format!(r#"{{"id":"42","banner":"{HASH}"}}"#)).unwrap();
        assert_eq!(guild.banner.as_deref(),Some(HASH));
        assert_eq!(Key::guild_banner(&guild.id,HASH).unwrap().url().unwrap(),
            format!("https://cdn.discordapp.com/banners/42/{HASH}.png?size=256"));
        for value in ["not-a-hash", "a_", "../../bad", "0123456789abcdef0123456789ABCDEF"] {
            assert!(Key::guild_banner("42",value).is_none());
        }
        assert!(Key::guild_banner("bad",HASH).is_none());
        for json in [r#"{"id":"42"}"#,r#"{"id":"42","banner":null}"#] {
            assert!(serde_json::from_str::<Guild>(json).unwrap().banner.is_none());
        }
        assert!(serde_json::from_str::<Guild>(r#"{"id":"42","banner":null,"banner":null}"#).is_err());
        let ctx=egui::Context::default();
        let mut cache=AvatarCache::default();
        assert!(cache.guild_banner(&ctx,&guild,false).is_none());
        assert!(cache.pending.is_empty());
        let local=cache.demo_banner(&ctx);
        assert_eq!(local.size(),[256,144]);
        assert_eq!(cache.demo_banner(&ctx).id(),local.id());
        assert!(cache.retained_bytes<=TEXTURE_BYTES);
    }

    fn synthetic_key(id: usize) -> Key {
        Key::remote(&id.to_string(), HASH, false).unwrap()
    }

    fn live_cache() -> AvatarCache {
        let mut cache = AvatarCache::default();
        cache.live_active = true;
        cache
    }

    async fn unexpected_fetch(_key: Key) -> Option<egui::ColorImage> {
        panic!("cancelled session entered the synthetic fetcher")
    }

    // Only test futures use this guard. Dropping a cancelled fetch must release
    // its in-flight count as well as its production admission permit.
    struct InFlight(std::rc::Rc<std::cell::Cell<usize>>);
    impl Drop for InFlight {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn four_way_scheduler_bypasses_slow_head_without_exceeding_four() {
        use std::{
            cell::{Cell, RefCell},
            rc::Rc,
        };
        use tokio::sync::oneshot;
        let ctx = egui::Context::default();
        let mut cache = live_cache();
        let (worker, rx) = Worker::channel();
        let slots = worker.slots.clone();
        let mut releases = Vec::new();
        let receivers = Rc::new(RefCell::new(Vec::new()));
        for id in 1..=6 {
            let (tx, rx) = oneshot::channel();
            releases.push(Some(tx));
            receivers.borrow_mut().push(Some(rx));
            cache.schedule(&ctx, synthetic_key(id), &worker);
        }
        drop(worker); // Drain admitted jobs, then let the synthetic worker exit.
        let active = Rc::new(Cell::new(0_usize));
        let peak = Rc::new(Cell::new(0_usize));
        let (started, mut starts) = mpsc::channel(MAX_PENDING);
        let fetch = |key| {
            let Key::User(id, _) = key else {
                panic!("synthetic user expected")
            };
            let release = receivers.borrow_mut()[id as usize - 1].take().unwrap();
            let active = active.clone();
            let peak = peak.clone();
            let started = started.clone();
            async move {
                active.set(active.get() + 1);
                peak.set(peak.get().max(active.get()));
                let _in_flight = InFlight(active);
                started.try_send(id).unwrap();
                let _ = release.await;
                Some(egui::ColorImage::filled([1, 1], egui::Color32::WHITE))
            }
        };
        let drive = async {
            let mut first = Vec::new();
            for _ in 0..MAX_ACTIVE {
                first.push(starts.recv().await.unwrap());
            }
            first.sort_unstable();
            assert_eq!(first, vec![1, 2, 3, 4]);
            assert!(
                starts.try_recv().is_err(),
                "fifth fetch must wait for capacity"
            );
            // The head stays blocked while a later completion admits more work.
            releases[1].take().unwrap().send(()).unwrap();
            assert_eq!(starts.recv().await.unwrap(), 5);
            assert!(matches!(
                cache.results_rx.try_recv().unwrap().key,
                Key::User(2, _)
            ));
            releases[2].take().unwrap().send(()).unwrap();
            assert_eq!(starts.recv().await.unwrap(), 6);
            assert!(matches!(
                cache.results_rx.try_recv().unwrap().key,
                Key::User(3, _)
            ));
            for release in releases.iter_mut().filter_map(Option::take) {
                release.send(()).unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(run_worker(rx, fetch), drive);
        })
        .await
        .expect("synthetic scheduler stalled");
        assert_eq!(peak.get(), MAX_ACTIVE);
        assert_eq!(active.get(), 0);
        assert_eq!(slots.available_permits(), MAX_PENDING);
    }

    #[test]
    fn global_admission_counts_queue_and_active_across_caches() {
        let ctx = egui::Context::default();
        let (worker, mut rx) = Worker::channel();
        let mut first = live_cache();
        let mut second = live_cache();
        for id in 1..=MAX_PENDING / 2 {
            first.schedule(&ctx, synthetic_key(id), &worker);
            second.schedule(&ctx, synthetic_key(id + MAX_PENDING), &worker);
        }
        let mut active = Vec::new();
        for _ in 0..MAX_ACTIVE {
            active.push(rx.try_recv().unwrap());
        }
        assert_eq!(rx.len(), MAX_PENDING - MAX_ACTIVE);
        assert_eq!(worker.slots.available_permits(), 0);
        second.schedule(&ctx, synthetic_key(900), &worker);
        assert_eq!(second.pending.len(), MAX_PENDING / 2);
        // Freeing a channel slot alone was insufficient; dropping an active
        // request returns its global admission and permits exactly one more.
        drop(active.pop());
        second.schedule(&ctx, synthetic_key(900), &worker);
        assert_eq!(second.pending.len(), MAX_PENDING / 2 + 1);
        assert_eq!(worker.slots.available_permits(), 0);
        drop(active);
        drop(rx);
        assert_eq!(worker.slots.available_permits(), MAX_PENDING);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn completed_images_still_count_against_each_cache_pending_limit() {
        let ctx = egui::Context::default();
        let mut cache = live_cache();
        let (worker, rx) = Worker::channel();
        let slots = worker.slots.clone();
        for id in 1..=MAX_PENDING {
            cache.schedule(&ctx, synthetic_key(id), &worker);
        }
        drop(worker);
        run_worker(rx, |_| async {
            Some(egui::ColorImage::filled([1, 1], egui::Color32::WHITE))
        })
        .await;
        assert_eq!(slots.available_permits(), MAX_PENDING);
        assert_eq!(cache.pending.len(), MAX_PENDING);
        let (next_worker, next_rx) = Worker::channel();
        cache.schedule(&ctx, synthetic_key(900), &next_worker);
        assert!(
            next_rx.is_empty(),
            "undrained completions must block admission"
        );
        cache.prepare(&ctx, true);
        assert!(cache.pending.is_empty());
        assert_eq!(cache.entries.len(), MAX_PENDING);
        cache.schedule(&ctx, synthetic_key(900), &next_worker);
        assert_eq!(next_rx.len(), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn one_preview_permit_covers_queue_active_and_undrained_completion() {
        let ctx = egui::Context::default();
        let (worker, mut rx) = Worker::channel();
        let mut first = live_cache();
        let mut second = live_cache();
        let preview = Key::AttachmentPreview("synthetic-preview-a".into());
        let other = Key::AttachmentPreview("synthetic-preview-b".into());
        first.preview_key = Some(preview.clone());
        first.schedule(&ctx, preview, &worker);
        first.schedule(&ctx, other.clone(), &worker);
        second.schedule(&ctx, other.clone(), &worker);
        assert_eq!(rx.len(), 1);
        let request = rx.try_recv().unwrap();
        second.schedule(&ctx, other.clone(), &worker);
        assert!(
            rx.is_empty(),
            "active preview must hold the global preview admission"
        );
        run_request(request, &Semaphore::new(MAX_ACTIVE), &|_| async {
            Some(egui::ColorImage::filled(
                [PREVIEW_SIDE as usize, PREVIEW_SIDE as usize],
                egui::Color32::WHITE,
            ))
        })
        .await;
        second.schedule(&ctx, other.clone(), &worker);
        assert!(rx.is_empty(), "queued preview pixels must retain admission");
        assert_eq!(worker.preview.available_permits(), 0);
        first.prepare(&ctx, true);
        assert_eq!(worker.preview.available_permits(), 1);
        assert!(first.retained_bytes <= TEXTURE_BYTES);
        second.schedule(&ctx, other, &worker);
        assert_eq!(rx.len(), 1);
        second.clear();
        run_request(
            rx.try_recv().unwrap(),
            &Semaphore::new(MAX_ACTIVE),
            &unexpected_fetch,
        )
        .await;
        assert_eq!(worker.preview.available_permits(), 1);
        first.dismiss_attachment_preview();
        assert_eq!(first.retained_bytes, 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn clear_cancels_four_active_jobs_skips_old_queue_and_releases_all_slots() {
        use std::{cell::Cell, rc::Rc};
        let ctx = egui::Context::default();
        let mut cache = live_cache();
        let (worker, rx) = Worker::channel();
        let slots = worker.slots.clone();
        let old_results = cache.results_tx.clone();
        for id in 1..=MAX_PENDING {
            cache.schedule(&ctx, synthetic_key(id), &worker);
        }
        drop(worker);
        let active = Rc::new(Cell::new(0_usize));
        let entered = Rc::new(Cell::new(0_usize));
        let (started, mut starts) = mpsc::channel(MAX_PENDING);
        let fetch = |_| {
            let active = active.clone();
            let entered = entered.clone();
            let started = started.clone();
            async move {
                active.set(active.get() + 1);
                entered.set(entered.get() + 1);
                let _in_flight = InFlight(active);
                started.try_send(()).unwrap();
                std::future::pending::<Option<egui::ColorImage>>().await
            }
        };
        let drive = async {
            for _ in 0..MAX_ACTIVE {
                starts.recv().await.unwrap();
            }
            cache.clear();
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(run_worker(rx, fetch), drive);
        })
        .await
        .expect("cancelled worker retained active work");
        assert_eq!(
            entered.get(),
            MAX_ACTIVE,
            "cancelled queue must never start fetching"
        );
        assert_eq!(active.get(), 0);
        assert_eq!(slots.available_permits(), MAX_PENDING);
        assert!(
            old_results
                .try_send(Completion {
                    key: synthetic_key(1),
                    image: None,
                    _preview_permit: None,
                })
                .is_err()
        );
        cache.prepare(&ctx, true);
        assert!(cache.pending.is_empty() && cache.entries.is_empty());
        // A new session may request the same identity, without an old completion
        // reaching its fresh result channel or reusing a former texture.
        let (fresh_worker, fresh_rx) = Worker::channel();
        cache.schedule(&ctx, synthetic_key(1), &fresh_worker);
        assert_eq!(fresh_rx.len(), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelling_queued_cache_releases_slots_while_another_cache_keeps_fetching() {
        use std::{cell::Cell, rc::Rc};
        let ctx = egui::Context::default();
        let (worker, rx) = Worker::channel();
        let slots = worker.slots.clone();
        let mut active_cache = live_cache();
        let mut queued_cache = live_cache();
        for id in 1..=MAX_ACTIVE {
            active_cache.schedule(&ctx, synthetic_key(id), &worker);
        }
        for id in MAX_ACTIVE + 1..=MAX_PENDING {
            queued_cache.schedule(&ctx, synthetic_key(id), &worker);
        }
        drop(worker);
        let entered = Rc::new(Cell::new(0_usize));
        let (started, mut starts) = mpsc::channel(MAX_PENDING);
        let fetch = |_| {
            let entered = entered.clone();
            let started = started.clone();
            async move {
                entered.set(entered.get() + 1);
                started.try_send(()).unwrap();
                std::future::pending::<Option<egui::ColorImage>>().await
            }
        };
        let drive = async {
            for _ in 0..MAX_ACTIVE {
                starts.recv().await.unwrap();
            }
            queued_cache.clear();
            // Cancellation must not wait for an unrelated five-second HTTP
            // timeout or completion to free the discarded cache's admissions.
            while slots.available_permits() < MAX_PENDING - MAX_ACTIVE {
                tokio::task::yield_now().await;
            }
            assert_eq!(slots.available_permits(), MAX_PENDING - MAX_ACTIVE);
            assert_eq!(entered.get(), MAX_ACTIVE);
            active_cache.clear();
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(run_worker(rx, fetch), drive);
        })
        .await
        .expect("queued cancellation waited for an unrelated active fetch");
        assert_eq!(slots.available_permits(), MAX_PENDING);
        assert_eq!(entered.get(), MAX_ACTIVE);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dropped_cache_never_starts_queued_jobs() {
        let ctx = egui::Context::default();
        let (worker, rx) = Worker::channel();
        let slots = worker.slots.clone();
        let mut cache = live_cache();
        for id in 1..=MAX_PENDING {
            cache.schedule(&ctx, synthetic_key(id), &worker);
        }
        drop(cache);
        drop(worker);
        run_worker(rx, unexpected_fetch).await;
        assert_eq!(slots.available_permits(), MAX_PENDING);
    }

    #[test]
    fn revoked_gate_clears_personal_images_and_old_results_in_all_accessor_families() {
        let ctx = egui::Context::default();
        for accessor in 0..4 {
            let mut cache = live_cache();
            let (worker, mut rx) = Worker::channel();
            let key = synthetic_key(42);
            let texture = ctx.load_texture(
                "synthetic-personal-avatar",
                egui::ColorImage::filled([1, 1], egui::Color32::WHITE),
                egui::TextureOptions::LINEAR,
            );
            cache.insert(key.clone(), Some(texture));
            cache.schedule(&ctx, synthetic_key(43), &worker);
            let request = rx.try_recv().unwrap();
            let source = "https://cdn.discordapp.com/attachments/1/2/synthetic.png";
            match accessor {
                0 => {
                    cache.user(
                        &ctx,
                        &User {
                            id: "42".into(),
                            avatar: Some(HASH.into()),
                            ..Default::default()
                        },
                        false,
                    );
                }
                1 => {
                    cache.guild(
                        &ctx,
                        &Guild {
                            id: "42".into(),
                            icon: Some(HASH.into()),
                            ..Default::default()
                        },
                        false,
                    );
                }
                2 => {
                    cache.attachment(&ctx, source, false);
                }
                _ => {
                    cache.attachment_preview(&ctx, source, false);
                }
            }
            assert!(!cache.live_active);
            assert!(cache.lookup(&key).is_none());
            assert!(cache.pending.is_empty());
            assert!(*request.cancelled.borrow());
            assert!(
                request
                    .results
                    .try_send(Completion {
                        key,
                        image: None,
                        _preview_permit: None,
                    })
                    .is_err()
            );
            cache.prepare(&ctx, true);
            assert!(
                cache
                    .entries
                    .iter()
                    .all(|(key, _)| matches!(key, Key::Default(_)))
            );
        }
    }
}
