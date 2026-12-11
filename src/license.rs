//! Optional license enforcement for paid builds.

use anyhow::{Context, Result, bail};

pub fn check() -> Result<()> {
    if std::env::var("DEVTOOLS_ENFORCE").ok().as_deref() != Some("1") {
        return Ok(());
    }
    let key = std::env::var("DEVTOOLS_LICENSE_KEY")
        .context("DEVTOOLS_ENFORCE=1 but DEVTOOLS_LICENSE_KEY is not set")?;
    let server = std::env::var("LICENSE_SERVER")
        .unwrap_or_else(|_| "https://licenses.example.com".to_string());
    let url = format!(
        "{}/license/validate?key={}&product=pqc-guard",
        server.trim_end_matches('/'),
        key
    );
    let resp = reqwest::blocking::get(&url)
        .context("license server unreachable")?
        .json::<serde_json::Value>()
        .context("invalid license server response")?;
    if resp.get("valid").and_then(|v| v.as_bool()) != Some(true) {
        bail!("invalid or expired license key");
    }
    Ok(())
}
