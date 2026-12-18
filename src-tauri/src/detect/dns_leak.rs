//! DNS 泄露检测：访问随机子域名触发解析，再向权威 DNS 记录方查询"是哪些解析器来问的"。
//! 解析器在国内 → 说明 DNS 走了直连（泄露）。
//! 先用首选服务（可自建，见 server/README.md），取不到记录再用备用服务（默认 ip.net.coffee）。
use crate::config::{AppConfig, AppProfile};
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Default)]
pub struct DnsServer {
    pub ip: String,
    pub country_code: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DnsLeak {
    pub servers: Vec<DnsServer>,
    /// 实际取到结果的检测域名（首选或备用）
    pub source: String,
}

pub async fn detect(client: &reqwest::Client, cfg: &AppConfig, app: &AppProfile) -> anyhow::Result<DnsLeak> {
    let ep = &cfg.network.endpoints;
    // system = 走操作系统 DNS 客户端（与 Claude 桌面版/Chromium 一致，能发现 Windows 多网卡并发查询导致的泄露）
    // http   = 只发 HTTPS 请求（与网页检测站一致）
    // both   = 两者都做（默认，最严格）
    let method = app.checks.get("dns_leak").map(|r| r.str("method", "both")).unwrap_or_else(|| "both".into());

    let mut ips = probe(client, &ep.dns_leak_base, &ep.dns_leak_result, &method).await;
    let mut source = ep.dns_leak_base.clone();
    if ips.is_empty() && has_backup(&ep.dns_leak_base, &ep.dns_leak_base_backup, &ep.dns_leak_result_backup) {
        log::warn!("[{}] DNS 泄露检测：{} 未返回解析器记录，改用备用 {}", app.id, ep.dns_leak_base, ep.dns_leak_base_backup);
        ips = probe(client, &ep.dns_leak_base_backup, &ep.dns_leak_result_backup, &method).await;
        source = ep.dns_leak_base_backup.clone();
    }
    if ips.is_empty() {
        anyhow::bail!("未取得 DNS 解析器记录");
    }
    let countries = futures::future::join_all(ips.iter().map(|ip| crate::detect::iprisk::country_of(client, cfg, ip))).await;
    Ok(DnsLeak {
        servers: ips
            .into_iter()
            .zip(countries)
            .map(|(ip, cc)| DnsServer { ip, country_code: cc.unwrap_or_default() })
            .collect(),
        source,
    })
}

fn has_backup(base: &str, backup_base: &str, backup_result: &str) -> bool {
    let b = backup_base.trim();
    !b.is_empty() && !backup_result.trim().is_empty() && !b.eq_ignore_ascii_case(base.trim())
}

/// 用一组检测服务跑一次：触发解析 → 取回解析器 IP。取不到返回空列表。
async fn probe(client: &reqwest::Client, base: &str, result: &str, method: &str) -> Vec<String> {
    if base.trim().is_empty() || result.trim().is_empty() {
        return vec![];
    }
    let token: String = {
        use rand::Rng;
        let mut r = rand::thread_rng();
        (0..20).map(|_| char::from(b"abcdefghijklmnopqrstuvwxyz0123456789"[r.gen_range(0..36)])).collect()
    };
    for i in 1..=2 {
        let host = format!("{token}-{i}.{}", base.trim());
        if method != "http" {
            let _ = tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host(format!("{host}:443"))).await;
        }
        if method != "system" {
            let _ = client.get(format!("https://{host}/pixel.gif")).timeout(Duration::from_secs(2)).send().await;
        }
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let url = result.trim().replace("{token}", &token);
    for _ in 0..2 {
        if let Ok(r) = client.get(&url).send().await {
            if let Ok(v) = r.json::<Value>().await {
                let ips = parse_servers(&v);
                if !ips.is_empty() {
                    return ips;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    vec![]
}

fn parse_servers(v: &Value) -> Vec<String> {
    v.get("dns_servers")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_only_when_configured_and_different() {
        assert!(has_backup("d.example.com", "d.ip.net.coffee", "https://ip.net.coffee/api/dns/result/{token}"));
        assert!(!has_backup("d.ip.net.coffee", "D.ip.net.coffee", "https://ip.net.coffee/api/dns/result/{token}"));
        assert!(!has_backup("d.example.com", "", "x"));
        assert!(!has_backup("d.example.com", "d.ip.net.coffee", " "));
    }

    #[test]
    fn parses_self_hosted_result() {
        let v: Value = serde_json::from_str(r#"{"dns_servers":["8.8.8.8","1.1.1.1"],"client_subnets":[]}"#).unwrap();
        assert_eq!(parse_servers(&v), vec!["8.8.8.8", "1.1.1.1"]);
        assert!(parse_servers(&serde_json::json!({"dns_servers": []})).is_empty());
    }
}
