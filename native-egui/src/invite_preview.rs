//! Anonymous, bounded Get Invite transport. No authenticated client is accepted.
//! Contract: https://docs.discord.com/developers/resources/invite#get-invite
use crate::{invite_model::{InviteCode, Preview, PreviewError}, net_policy::NetworkPolicy};
use serde_json::Value;
use std::time::Duration;

pub const MAX_PREVIEW_BODY: usize = 16 * 1024;

pub fn parse_preview(code: &InviteCode, body: &[u8]) -> Result<Preview, PreviewError> {
    if body.is_empty() || body.len() > MAX_PREVIEW_BODY { return Err(PreviewError::Unsupported); }
    let v: Value = serde_json::from_slice(body).map_err(|_| PreviewError::Unsupported)?;
    if v.get("type").and_then(Value::as_u64) != Some(0)
        || v.get("code").and_then(Value::as_str) != Some(code.as_str()) {
        return Err(PreviewError::Unsupported);
    }
    let guild = v.get("guild").ok_or(PreviewError::Unsupported)?;
    let id = guild.get("id").and_then(Value::as_str).ok_or(PreviewError::Unsupported)?;
    if id.is_empty() || id.len() > 20 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PreviewError::Unsupported);
    }
    let guild_id = id.parse::<u64>().ok().filter(|n| *n != 0).ok_or(PreviewError::Unsupported)?;
    let name = guild.get("name").and_then(Value::as_str).ok_or(PreviewError::Unsupported)?;
    if !crate::invite_model::valid_guild_name(name) {
        return Err(PreviewError::Unsupported);
    }
    let approximate_members = match v.get("approximate_member_count") {
        None | Some(Value::Null) => None,
        Some(n) => Some(n.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or(PreviewError::Unsupported)?),
    };
    Ok(Preview { code: code.clone(), guild_id, guild_name: name.into(), approximate_members, guild_invite: true })
}

pub fn status_error(status: u16) -> PreviewError {
    match status {
        400 | 404 | 410 => PreviewError::InvalidOrExpired,
        401 | 403 => PreviewError::NotPermitted,
        429 => PreviewError::RateLimited,
        500..=599 => PreviewError::Network,
        _ => PreviewError::Unsupported,
    }
}

/// Only the typed local code can form a path; NetworkPolicy fixes the origin.
/// A fresh client carries no session, default headers, cookie jar or proxy.
/// The timeout covers both headers and all streamed chunks. No automatic retry.
pub async fn fetch(policy: NetworkPolicy, code: InviteCode) -> Result<Preview, PreviewError> {
    tokio::time::timeout(Duration::from_secs(6), async move {
        let mut base = policy.rest_base();
        if base.query().is_some(){return Err(PreviewError::NotPermitted);}
        if !base.path().ends_with('/') {base.set_path(&format!("{}/",base.path()));}
        let url = base.join(&format!("invites/{}?with_counts=true", code.as_str()))
            .map_err(|_| PreviewError::Unsupported)?;
        policy.validate_rest_url(&url).map_err(|_| PreviewError::NotPermitted)?;
        let client = reqwest::Client::builder().no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(6)).build().map_err(|_| PreviewError::Network)?;
        let mut response = client.get(url).send().await.map_err(|_| PreviewError::Network)?;
        if response.status().as_u16() != 200 { return Err(status_error(response.status().as_u16())); }
        if response.content_length().is_some_and(|n| n > MAX_PREVIEW_BODY as u64) {
            return Err(PreviewError::Unsupported);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| PreviewError::Network)? {
            if body.len().saturating_add(chunk.len()) > MAX_PREVIEW_BODY { return Err(PreviewError::Unsupported); }
            body.extend_from_slice(&chunk);
        }
        parse_preview(&code, &body)
    }).await.unwrap_or(Err(PreviewError::Network))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::invite_model::parse_invite;
    #[test]
    fn parser_rejects_mismatched_identity_type_and_unbounded_metadata() {
        let code = parse_invite("Ab_12").unwrap();
        let valid = serde_json::json!({"type":0,"code":"Ab_12","guild":{"id":"99","name":"界".repeat(100)},"approximate_member_count":0});
        assert_eq!(parse_preview(&code,&serde_json::to_vec(&valid).unwrap()).unwrap().approximate_members,Some(0));
        for patch in [serde_json::json!({"code":"other"}),serde_json::json!({"type":1}),
            serde_json::json!({"approximate_member_count":-1}),serde_json::json!({"approximate_member_count":"1"}),
            serde_json::json!({"guild":{"id":"0","name":"Name"}}),serde_json::json!({"guild":{"id":"99","name":"a\nb"}}),
            serde_json::json!({"guild":{"id":"99","name":"界".repeat(101)}}),
            serde_json::json!({"guild":{"id":"99","name":"safe\u{202e}unsafe"}})] {
            let mut v=valid.clone();for (k,vv) in patch.as_object().unwrap(){v[k]=vv.clone();}
            assert_eq!(parse_preview(&code,&serde_json::to_vec(&v).unwrap()),Err(PreviewError::Unsupported));
        }
        assert!(parse_preview(&code,&vec![b' ';MAX_PREVIEW_BODY+1]).is_err());
    }
    async fn fixture(status: &str, extra: &str, body: Vec<u8>) -> (NetworkPolicy,tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let policy=NetworkPolicy::loopback(&format!("http://{}/api/v10/",listener.local_addr().unwrap())).unwrap();
        let head=format!("HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",body.len());
        let task=tokio::spawn(async move {
            let (mut stream,_)=listener.accept().await.unwrap();let mut req=Vec::new();
            while !req.ends_with(b"\r\n\r\n") {let mut b=[0];stream.read_exact(&mut b).await.unwrap();req.push(b[0]);assert!(req.len()<8192);}
            stream.write_all(head.as_bytes()).await.unwrap();let _=stream.write_all(&body).await;
            String::from_utf8(req).unwrap()
        });(policy,task)
    }
    #[tokio::test]
    async fn explicit_public_get_has_exact_path_and_no_auth_or_cookies() {
        let body=br#"{"type":0,"code":"Ab_12","guild":{"id":"99","name":"Fixture"}}"#.to_vec();
        let (policy,task)=fixture("200 OK","",body).await;
        // Match RestClient's normalization when the explicit loopback base lacks a slash.
        let policy=NetworkPolicy::loopback(policy.rest_base().as_str().trim_end_matches('/')).unwrap();
        let preview=fetch(policy,parse_invite("Ab_12").unwrap()).await.unwrap();
        assert_eq!(preview.approximate_members,None);
        let request=task.await.unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get /api/v10/invites/ab_12?with_counts=true http/1.1\r\n"));
        assert!(!request.contains("authorization:")&&!request.contains("cookie:")&&!request.contains("referer:"));
    }
    #[tokio::test]
    async fn failures_and_redirects_are_not_followed_or_retried() {
        for (status,error) in [("302 Found",PreviewError::Unsupported),("404 Not Found",PreviewError::InvalidOrExpired),
            ("403 Forbidden",PreviewError::NotPermitted),("429 Too Many Requests",PreviewError::RateLimited),("503 Unavailable",PreviewError::Network)] {
            let (policy,task)=fixture(status,"Location: http://127.0.0.1:1/leak\r\n",b"not logged".to_vec()).await;
            assert_eq!(fetch(policy,parse_invite("Ab_12").unwrap()).await,Err(error));task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn oversized_response_is_rejected_before_parsing() {
        let (policy,task)=fixture("200 OK","",vec![b'x';MAX_PREVIEW_BODY+1]).await;
        assert_eq!(fetch(policy,parse_invite("Ab_12").unwrap()).await,Err(PreviewError::Unsupported));task.await.unwrap();
    }
}
