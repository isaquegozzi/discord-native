//! Standalone issuer/relay process. The service owns its separate OAuth app
//! credentials and authority key; no Native user's Discord session is read.
//! Start only behind a real HTTPS reverse proxy, binding loopback here.

use std::{
    env,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use discord_native_egui::identity_service::{
    IdentityService, IdentityServiceConfig, ProviderEndpoints,
};
use tokio::net::TcpListener;

fn required(name: &str) -> Result<String, String> {
    let value = env::var(name).map_err(|_| format!("missing {name}"))?;
    if value.is_empty() { return Err(format!("empty {name}")); }
    Ok(value)
}

fn config() -> Result<(IdentityServiceConfig, SocketAddr), String> {
    let bind: SocketAddr = required("SERVICE_BIND_ADDR")?
        .parse().map_err(|_| "invalid SERVICE_BIND_ADDR".to_owned())?;
    if !matches!(bind.ip(), IpAddr::V4(ip) if ip.is_loopback())
        && !matches!(bind.ip(), IpAddr::V6(ip) if ip.is_loopback())
    {
        return Err("SERVICE_BIND_ADDR must be loopback; terminate public HTTPS at a reverse proxy".into());
    }
    let path = PathBuf::from(required("SERVICE_SIGNING_PKCS8_FILE")?);
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path)
        .map_err(|_| "failed to open SERVICE_SIGNING_PKCS8_FILE".to_owned())?;
    let metadata = file.metadata()
        .map_err(|_| "failed to stat SERVICE_SIGNING_PKCS8_FILE".to_owned())?;
    if !metadata.file_type().is_file() || metadata.len() > 4096 {
        return Err("signing key must be a regular file no larger than 4096 bytes".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("signing key must be a regular file with permissions 0600 or stricter".into());
        }
    }
    // Read through the same opened file descriptor that was validated above.
    // The cap also applies if the file grows during the read.
    let mut authority_signing_pkcs8 = Vec::new();
    file.take(4097).read_to_end(&mut authority_signing_pkcs8)
        .map_err(|_| "failed to read SERVICE_SIGNING_PKCS8_FILE".to_owned())?;
    if authority_signing_pkcs8.len() > 4096 {
        return Err("authority key file too large".into());
    }
    let config = IdentityServiceConfig {
        oauth_client_id: required("SERVICE_OAUTH_CLIENT_ID")?,
        oauth_client_secret: required("SERVICE_OAUTH_CLIENT_SECRET")?,
        callback_uri: required("SERVICE_CALLBACK_URL")?,
        base_url: required("SERVICE_BASE_URL")?,
        authority_signing_pkcs8,
        provider: ProviderEndpoints::discord(),
    };
    Ok((config, bind))
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("native_signalling: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let (config, bind) = config()?;
    let service = IdentityService::new(config)
        .map_err(|_| "invalid issuer settings or signing key".to_owned())?;
    // Operator distributes this public pin to Native clients separately.
    let issuer_pin: String = service.authority_public_key().iter()
        .map(|byte| format!("{byte:02x}")).collect();
    eprintln!("native_signalling: issuer_public_key={issuer_pin}");
    let listener = TcpListener::bind(bind).await
        .map_err(|_| "failed to bind SERVICE_BIND_ADDR".to_owned())?;
    // Operational metadata only; no client secret, signing key, OAuth token,
    // account identifiers, session cookies or message body is logged.
    eprintln!("native_signalling: listening on loopback {}", listener.local_addr()
        .map_err(|_| "failed to read listen address".to_owned())?);
    service.serve(listener, async {
        let _ = tokio::signal::ctrl_c().await;
    }).await.map_err(|_| "server I/O error".to_owned())
}
