//! 独立 HTTP 客户端：无 Cookie 存储、不携带任何 Claude 登录态。
use crate::config::Network;
use std::time::Duration;

pub fn client(net: &Network) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_millis(net.timeout_ms))
        .user_agent(net.user_agent.clone())
        .redirect(reqwest::redirect::Policy::limited(3));
    if !net.proxy.trim().is_empty() {
        b = b.proxy(reqwest::Proxy::all(net.proxy.trim())?);
    }
    Ok(b.build()?)
}

/// 从任意文本中提取第一个 IPv4
pub fn first_ipv4(s: &str) -> Option<String> {
    let re = regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").ok()?;
    re.find(s).map(|m| m.as_str().to_string())
}

/// 与 client() 相同的设置，但把 host 固定解析到指定地址（用于强制走 IPv6 访问某域名）
pub fn client_resolving(net: &Network, host: &str, addr: std::net::SocketAddr) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_millis(net.timeout_ms))
        .user_agent(net.user_agent.clone())
        .redirect(reqwest::redirect::Policy::limited(3))
        .resolve(host, addr);
    if !net.proxy.trim().is_empty() {
        b = b.proxy(reqwest::Proxy::all(net.proxy.trim())?);
    }
    Ok(b.build()?)
}

/// 把错误连同底层原因一起展开（reqwest 的 Display 只有「error sending request for url」，看不出是超时、连接被拒还是 TLS）
pub fn err_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let m = c.to_string();
        if !s.contains(&m) {
            s.push_str(": ");
            s.push_str(&m);
        }
        cur = c.source();
    }
    s
}
