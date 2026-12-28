use async_trait::async_trait;
use std::collections::HashSet;

pub fn clean_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_lowercase()
}

#[async_trait]
pub trait SubdomainSource: Send + Sync {
    fn name(&self) -> &'static str;
    async fn enumerate(&self, domain: &str) -> anyhow::Result<HashSet<String>>;
}

// --- crt.sh Source ---
pub struct CrtSh;

#[async_trait]
impl SubdomainSource for CrtSh {
    fn name(&self) -> &'static str {
        "crtsh"
    }

    async fn enumerate(&self, domain: &str) -> anyhow::Result<HashSet<String>> {
        let url = format!("https://crt.sh/?q=%25.{}&output=json", domain);
        let client = reqwest::Client::builder()
            .user_agent("subfinder-rs/0.1.0")
            .build()?;

        let resp = client.get(&url).send().await?.text().await?;

        #[derive(serde::Deserialize)]
        struct CrtShEntry {
            name_value: String,
        }

        let mut subdomains = HashSet::new();
        
        // Try parsing as JSON first
        if let Ok(entries) = serde_json::from_str::<Vec<CrtShEntry>>(&resp) {
            for entry in entries {
                for name in entry.name_value.split('\n') {
                    let name = clean_domain(name);
                    if name == domain || name.ends_with(&format!(".{}", domain)) {
                        subdomains.insert(name);
                    }
                }
            }
        } else {
            // Fallback to regex if crt.sh returns an HTML error page or malformed JSON
            let re = regex::Regex::new(r#""name_value"\s*:\s*"([^"]+)""#).unwrap();
            for cap in re.captures_iter(&resp) {
                if let Some(m) = cap.get(1) {
                    for name in m.as_str().split("\\n") {
                        let name = clean_domain(name);
                        if name == domain || name.ends_with(&format!(".{}", domain)) {
                            subdomains.insert(name);
                        }
                    }
                }
            }
        }
        Ok(subdomains)
    }
}

// --- Wayback Machine Source ---
pub struct Wayback;

#[async_trait]
impl SubdomainSource for Wayback {
    fn name(&self) -> &'static str {
        "wayback"
    }

    async fn enumerate(&self, domain: &str) -> anyhow::Result<HashSet<String>> {
        let url = format!(
            "http://web.archive.org/cdx/search/cdx?url=*.{}/*&output=json&fl=original&collapse=urlkey",
            domain
        );
        let client = reqwest::Client::builder()
            .user_agent("subfinder-rs/0.1.0")
            .build()?;

        let resp = client.get(&url).send().await?.text().await?;

        let mut subdomains = HashSet::new();
        if let Ok(entries) = serde_json::from_str::<Vec<Vec<String>>>(&resp) {
            for row in entries.into_iter().skip(1) {
                // Skip header row
                if let Some(url_str) = row.get(0) {
                    if let Ok(parsed) = url::Url::parse(url_str) {
                        if let Some(host) = parsed.host_str() {
                            let host = clean_domain(host);
                            if host == domain || host.ends_with(&format!(".{}", domain)) {
                                subdomains.insert(host);
                            }
                        }
                    }
                }
            }
        }
        Ok(subdomains)
    }
}

// --- AlienVault OTX Source ---
pub struct AlienVault;

#[async_trait]
impl SubdomainSource for AlienVault {
    fn name(&self) -> &'static str {
        "alienvault"
    }

    async fn enumerate(&self, domain: &str) -> anyhow::Result<HashSet<String>> {
        let url = format!(
            "https://otx.alienvault.com/api/v1/indicators/domain/{}/passive_dns",
            domain
        );
        let client = reqwest::Client::builder()
            .user_agent("subfinder-rs/0.1.0")
            .build()?;

        let resp = client.get(&url).send().await?.text().await?;

        #[derive(serde::Deserialize)]
        struct PassiveDnsEntry {
            hostname: String,
        }

        #[derive(serde::Deserialize)]
        struct AlienVaultResponse {
            passive_dns: Option<Vec<PassiveDnsEntry>>,
        }

        let mut subdomains = HashSet::new();
        if let Ok(data) = serde_json::from_str::<AlienVaultResponse>(&resp) {
            if let Some(entries) = data.passive_dns {
                for entry in entries {
                    let hostname = clean_domain(&entry.hostname);
                    if hostname == domain || hostname.ends_with(&format!(".{}", domain)) {
                        subdomains.insert(hostname);
                    }
                }
            }
        }
        Ok(subdomains)
    }
}