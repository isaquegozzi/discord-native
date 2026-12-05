//! Shared implementation contract. No sockets, devices, credentials or authority.
pub type PeerId=[u8;32];
pub type RoomId=[u8;16];
pub type CallId=[u8;16];
pub const MAX_WIDTH:u32=1920;
pub const MAX_HEIGHT:u32=1080;
pub const MAX_ENCODED_BYTES:usize=4*1024*1024;
pub const MAX_RGBA_BYTES:usize=1920*1080*4;
pub const MAX_STREAMS:usize=8;
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord,Hash)]
pub enum TrackKind{Microphone,SystemAudio,ScreenVideo,CameraVideo}
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord,Hash)]
pub struct MediaKey{pub room:RoomId,pub call:CallId,pub generation:u64,pub sender:PeerId,pub epoch:u64,pub track:TrackKind}
impl MediaKey{pub fn valid(&self)->bool{self.room!=[0;16]&&self.call!=[0;16]&&self.sender!=[0;32]&&self.generation!=0&&self.epoch!=0}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Stamp{pub sequence:u64,pub pts_us:u64,pub duration_us:u32}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct VideoFormat{pub width:u32,pub height:u32}
impl VideoFormat{
 pub fn pixels(&self)->Result<usize,MediaError>{
  if self.width==0||self.height==0||self.width%2!=0||self.height%2!=0||self.width>MAX_WIDTH||self.height>MAX_HEIGHT{return Err(MediaError::InvalidFrame);}
  (self.width as usize).checked_mul(self.height as usize).ok_or(MediaError::Budget)
 }
 pub fn i420_len(&self)->Result<usize,MediaError>{self.pixels()?.checked_mul(3).map(|n|n/2).ok_or(MediaError::Budget)}
 pub fn rgba_len(&self)->Result<usize,MediaError>{self.pixels()?.checked_mul(4).ok_or(MediaError::Budget)}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum MediaError{InvalidFrame,Budget,Codec,Transport,Disconnected,Unauthenticated,Stale,Replay,InvalidState,Cancelled,Unavailable}
impl std::fmt::Display for MediaError{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"{self:?}")}}
impl std::error::Error for MediaError{}
pub type MediaResult<T>=Result<T,MediaError>;
#[derive(Clone,Debug)]
pub struct I420Frame{pub key:MediaKey,pub stamp:Stamp,pub format:VideoFormat,pub data:Vec<u8>}
impl I420Frame{pub fn validate(&self)->MediaResult<()>{if self.key.valid()&&matches!(self.key.track,TrackKind::ScreenVideo|TrackKind::CameraVideo)&&self.data.len()==self.format.i420_len()?{Ok(())}else{Err(MediaError::InvalidFrame)}}}
#[derive(Clone,Debug)]
pub struct EncodedVideo{pub key:MediaKey,pub stamp:Stamp,pub format:VideoFormat,pub keyframe:bool,pub data:Vec<u8>}
impl EncodedVideo{pub fn validate(&self)->MediaResult<()>{self.format.pixels()?;if self.key.valid()&&!self.data.is_empty()&&self.data.len()<=MAX_ENCODED_BYTES&&matches!(self.key.track,TrackKind::ScreenVideo|TrackKind::CameraVideo){Ok(())}else{Err(MediaError::InvalidFrame)}}}
#[derive(Clone,Debug)]
pub struct DecodedVideo{pub key:MediaKey,pub stamp:Stamp,pub format:VideoFormat,pub rgba:Vec<u8>}
impl DecodedVideo{pub fn validate(&self)->MediaResult<()>{if self.key.valid()&&self.rgba.len()==self.format.rgba_len()?{Ok(())}else{Err(MediaError::InvalidFrame)}}}
#[derive(Clone,Debug)]
pub struct AudioPcm{pub key:MediaKey,pub stamp:Stamp,pub channels:u8,pub samples:Vec<i16>}
impl AudioPcm{pub fn validate(&self)->MediaResult<()>{if self.key.valid()&&matches!(self.key.track,TrackKind::Microphone|TrackKind::SystemAudio)&&(1..=2).contains(&self.channels)&&self.samples.len()==960*self.channels as usize&&self.stamp.duration_us==20000{Ok(())}else{Err(MediaError::InvalidFrame)}}}
/// The crypto owner alone constructs this after actual identity/tag verification.
/// Receiver-domain tests may construct a synthetic proof ONLY under cfg(test).
#[derive(Debug)]
pub struct AuthenticatedVideo{frame:EncodedVideo}
impl AuthenticatedVideo{
 pub fn frame(&self)->&EncodedVideo{&self.frame}
 pub fn into_frame(self)->EncodedVideo{self.frame}
 pub(crate) fn from_verified_crypto(frame:EncodedVideo)->Self{Self{frame}}
 #[cfg(test)]pub(crate) fn synthetic_for_domain_test(frame:EncodedVideo)->Self{Self{frame}}
}
/// Authenticated PCM is only constructible by the verified Native audio path;
/// structural validation of AudioPcm alone is not proof of a sender's identity.
#[derive(Debug)]
pub struct AuthenticatedAudio { frame: AudioPcm }
impl AuthenticatedAudio {
 pub fn frame(&self)->&AudioPcm { &self.frame }
 pub fn into_frame(self)->AudioPcm { self.frame }
 pub(crate) fn from_verified_crypto(frame:AudioPcm)->Self { Self{frame} }
 #[cfg(test)]pub(crate) fn synthetic_for_domain_test(frame:AudioPcm)->Self { Self{frame} }
}
