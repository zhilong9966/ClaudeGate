//! 网络异常自动终止（运行期守护）
//!
//! PureGate 运行期间（含最小化到托盘）常驻一个监控任务，对每个已启用、且正在运行的受保护应用：
//! - 快速复检（每 interval_sec 秒）：出口 IP 能否获取、是否变化、是否落在受限地区；
//! - 完整复检（每 full_check_minutes 分钟）：按该应用的硬性条件重新检测一遍；
//! - 不是通过 PureGate 启动的应用（monitor_external_launch）：一发现就立即做一次完整检测。
//! 任一项判定为异常，立即结束该应用的全部进程，并发系统通知。
use crate::config::{AppProfile, Guard as GuardCfg};
use crate::state::AppState;
use serde::Serialize;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};

#[derive(Debug, Clone, Serialize)]
pub struct GuardEvent {
    pub app_id: String,
    /// watching（开始守护）| ok（复检正常）| killed（已终止）| stopped（应用已退出）
    pub kind: String,
    pub message: String,
    /// killed 时：导致终止的检测项 id（首页据此把对应的核心状态标红）
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
    /// 本轮做了完整复检时附上最新报告，首页核心状态随之刷新
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<crate::rules::Report>,
}

/// 终止决定：原因 + 触发的检测项 id
#[derive(Debug, Clone, PartialEq)]
pub struct Kill {
    pub reason: String,
    pub checks: Vec<String>,
}

fn kill(reason: String, check: &str) -> Option<Kill> {
    Some(Kill { reason, checks: vec![check.into()] })
}

/// 单个应用的守护状态
#[derive(Debug, Clone, Default)]
pub struct AppGuard {
    /// 基准出口 IP：通过 PureGate 启动时取检测报告里的 IP；外部启动时取首次观察到的 IP
    pub baseline: Option<String>,
    /// 出口 IP 连续获取失败次数
    pub fails: u32,
    /// 上次完整复检时间；None = 尚未做过（外部启动的应用会立即做一次）
    pub last_full: Option<Instant>,
    /// 是否是 PureGate 以外启动的
    pub external: bool,
}

impl AppGuard {
    /// 通过 PureGate 检测并启动后调用
    pub fn launched(baseline: String) -> Self {
        Self { baseline: Some(baseline), fails: 0, last_full: Some(Instant::now()), external: false }
    }
}

/// 运行期守护里，哪些检测项未通过会导致终止。
/// 可用性（网速慢 / 暂时连不上）和官方服务状态不会暴露身份，只提醒不终止；
/// 它们在启动前检测里照样是硬性条件。
pub fn is_safety_check(id: &str) -> bool {
    !(id.starts_with("avail:") || id == "service_status")
}

/// 把完整复检里未通过的硬性项分成三类：(安全问题 → 终止, 网速 / 可达性 → 提醒, 无数据 → 提醒)。
/// 「无数据」= 检测服务超时或没响应，并没有检测出问题，终止只会造成误杀。
pub fn classify(checks: &[crate::rules::CheckResult], kill_on_slow: bool) -> (Vec<&crate::rules::CheckResult>, Vec<&crate::rules::CheckResult>, Vec<&crate::rules::CheckResult>) {
    let (mut safety, mut quality, mut nodata) = (vec![], vec![], vec![]);
    for c in checks.iter().filter(|c| c.required && c.status != crate::rules::Status::Pass) {
        if c.no_data {
            nodata.push(c);
        } else if is_safety_check(&c.id) || kill_on_slow {
            safety.push(c);
        } else {
            quality.push(c);
        }
    }
    (safety, quality, nodata)
}

/// 出口 IP 所在地区是否违反该应用的「支持地区」规则
pub fn region_violation(app: &AppProfile, country: &str) -> Option<String> {
    let rule = app.rule("region")?;
    let cc = country.to_uppercase();
    if cc.is_empty() {
        return None;
    }
    let blocked: Vec<String> = rule.list("blocked_countries").iter().map(|s| s.to_uppercase()).collect();
    let allowed: Vec<String> = rule.list("allowed_countries").iter().map(|s| s.to_uppercase()).collect();
    if blocked.contains(&cc) {
        return Some(format!("出口位于受限地区 {cc}"));
    }
    if !allowed.is_empty() && !allowed.contains(&cc) {
        return Some(format!("出口地区 {cc} 不在允许列表"));
    }
    None
}

/// 快速复检的判定（纯函数，便于测试）。返回 Some(原因) 表示应终止。
/// obs = Ok((出口 IP, 国家码)) 或 Err(错误信息)
pub fn decide_quick(g: &mut AppGuard, cfg: &GuardCfg, app: &AppProfile, obs: Result<(String, String), String>) -> Option<Kill> {
    match obs {
        Err(e) => {
            g.fails += 1;
            let threshold = cfg.fail_threshold.max(1);
            if cfg.kill_on_fail && g.fails >= threshold {
                kill(format!("出口 IP 连续 {} 次获取失败（{e}）", g.fails), "egress_ip")
            } else {
                log::warn!("[{}] 出口 IP 获取失败 {}/{threshold}：{e}", app.id, g.fails);
                None
            }
        }
        Ok((ip, country)) => {
            g.fails = 0;
            if let Some(r) = region_violation(app, &country) {
                return kill(format!("{r}（{ip}）"), "region");
            }
            if crate::allowlist::check(app, &ip) == Some(false) {
                if app.rule(crate::allowlist::CHECK_ID).map(|r| r.required).unwrap_or(false) {
                    return kill(format!("出口 {ip} 不在固定 IP 白名单内"), crate::allowlist::CHECK_ID);
                }
                log::warn!("[{}] 出口 {ip} 不在白名单内（非硬性，仅提醒）", app.id);
            }
            match &g.baseline {
                None => {
                    g.baseline = Some(ip);
                    None
                }
                Some(b) if *b != ip && cfg.kill_on_ip_change => kill(format!("出口 IP 变化：{b} → {ip}"), "egress_ip"),
                _ => None,
            }
        }
    }
}

fn emit(app: &AppHandle, app_id: &str, kind: &str, message: String) {
    emit_full(app, app_id, kind, message, vec![], None);
}

fn emit_full(app: &AppHandle, app_id: &str, kind: &str, message: String, failed: Vec<String>, report: Option<crate::rules::Report>) {
    let _ = app.emit("guard", GuardEvent { app_id: app_id.into(), kind: kind.into(), message, failed, report });
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    if let Err(e) = app.notification().builder().title(title).body(body).show() {
        log::warn!("系统通知发送失败: {e}");
    }
}

/// 防火墙断网保护：按当前运行时状态计算期望规则，与上次下发的不同就同步一次（阻塞等待结果）。
/// 未启用 / 未授权时不做任何事。返回是否已下发成功。
pub async fn fw_sync(handle: &AppHandle) -> bool {
    let st = handle.state::<AppState>();
    let cfg = st.config();
    if !crate::firewall::supported() {
        return false;
    }
    let desired = {
        let fw = st.fw.lock().unwrap();
        let ids: Vec<String> = cfg.apps.iter().filter(|a| a.enabled).map(|a| a.id.clone()).collect();
        let mut d = fw.desired(&ids, cfg.general.firewall.block_until_checked);
        if !cfg.general.firewall.enabled {
            d.values_mut().for_each(|a| a.block = false);
        }
        if d == fw.applied {
            return true;
        }
        d
    };
    let installed = tauri::async_runtime::spawn_blocking(crate::firewall::installed).await.unwrap_or(false);
    if !installed {
        return false;
    }
    let to_apply = desired.clone();
    match tauri::async_runtime::spawn_blocking(move || crate::firewall::apply(&to_apply)).await {
        Ok(Ok(r)) => {
            let blocked: Vec<&String> = desired.iter().filter(|(_, a)| a.block).map(|(id, _)| id).collect();
            if r.ok {
                log::info!("防火墙规则已同步，当前阻断：{blocked:?}（{}）", r.message);
            } else {
                log::warn!("防火墙规则同步部分失败：{}", r.message);
            }
            st.fw.lock().unwrap().applied = desired;
            r.ok
        }
        Ok(Err(e)) => {
            log::error!("防火墙规则同步失败：{e}");
            false
        }
        Err(e) => {
            log::error!("防火墙同步任务异常：{e}");
            false
        }
    }
}

/// 记录应用当前运行的可执行文件路径（防火墙规则需要精确路径）
fn remember_paths(st: &AppState, sys: &sysinfo::System, profile: &AppProfile) {
    let procs = crate::process::list_in(sys, &profile.process);
    let mut fw = st.fw.lock().unwrap();
    let set = fw.known_paths.entry(profile.id.clone()).or_default();
    for p in procs.into_iter().filter(|p| !p.path.is_empty()) {
        set.insert(p.path);
    }
}

/// 启动常驻监控任务（setup 时调用一次）
pub fn spawn_monitor(handle: AppHandle) {
    let _ = crate::netwatch::start();
    tauri::async_runtime::spawn(async move {
        // 启动时先按配置同步一次防火墙（开启「未通过检测前禁止联网」时立即生效）
        fw_sync(&handle).await;
        let mut snap = crate::netwatch::snapshot();
        let mut last_tick = Instant::now();
        loop {
            let g = handle.state::<AppState>().config().general.guard;
            let changed = tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(g.interval_sec.max(5))) => false,
                _ = crate::netwatch::notifier().notified() => true,
            };
            if changed {
                if !g.recheck_on_network_change {
                    continue;
                }
                // 等路由稳定，并把这段时间内的连续变化合并成一次
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let _ = tokio::time::timeout(Duration::from_millis(1), crate::netwatch::notifier().notified()).await;
                let now = crate::netwatch::snapshot();
                let what = crate::netwatch::diff(&snap, &now);
                snap = now;
                let guarding = !handle.state::<AppState>().guards.lock().unwrap().is_empty();
                // 刚复检过（3 秒内）就不重复
                if last_tick.elapsed() < Duration::from_secs(3) {
                    continue;
                }
                if guarding {
                    log::info!("检测到网络变化：{what}，立即复检");
                } else {
                    log::debug!("检测到网络变化：{what}");
                }
            }
            last_tick = Instant::now();
            tick(&handle).await;
        }
    });
}

async fn tick(handle: &AppHandle) {
    let st = handle.state::<AppState>();
    let cfg = st.config();
    let g = cfg.general.guard.clone();
    if !g.enabled {
        st.guards.lock().unwrap().clear();
        return;
    }
    let Ok(client) = crate::http::client(&cfg.network) else { return };
    // IPv6 出口每轮只探测一次，所有应用共用
    let mut v6_cache: Option<crate::detect::ipv6::Ipv6Facts> = None;

    // 每轮只拍一次进程快照，所有应用共用（放到阻塞线程，避免占用异步运行时）
    let Ok(sys) = tauri::async_runtime::spawn_blocking(crate::process::snapshot).await else { return };

    for profile in cfg.apps.iter().filter(|a| a.enabled) {
        let id = profile.id.clone();
        let running = crate::process::is_running_in(&sys, &profile.process);
        // 先在锁内取状态，锁释放后再做异步操作
        let existing: Result<Option<AppGuard>, bool> = {
            let mut guards = st.guards.lock().unwrap();
            if running { Ok(guards.get(&id).cloned()) } else { Err(guards.remove(&id).is_some()) }
        };
        let existing = match existing {
            Ok(e) => e,
            Err(was_guarded) => {
                if was_guarded {
                    log::info!("[{id}] {} 已退出，守护结束", profile.name);
                    emit(handle, &id, "stopped", format!("{} 已退出", profile.name));
                }
                // 应用退出后收回联网授权（开启「未通过检测前禁止联网」时会重新阻断）
                let deauth = st.fw.lock().unwrap().authorized.remove(&id);
                if deauth {
                    fw_sync(handle).await;
                }
                continue;
            }
        };
        remember_paths(&st, &sys, profile);
        let mut ag = match existing {
            Some(a) => a,
            None if g.monitor_external_launch => {
                log::warn!("[{id}] 发现 {} 正在运行但未经 PureGate 检测启动，开始守护并立即完整检测", profile.name);
                emit(handle, &id, "watching", format!("发现 {} 在运行（非 PureGate 启动），正在检测…", profile.name));
                AppGuard { external: true, ..Default::default() }
            }
            None => continue,
        };

        // 快速复检
        let cf = if profile.egress.mode == "google_ecs" {
            crate::detect::trace::fetch(&client, &cfg.network.endpoints.cf_trace).await.ok()
        } else {
            None
        };
        let obs = match crate::detect::egress::fetch(&client, &profile.egress, cf.as_ref()).await {
            Ok(e) => {
                let cc = crate::detect::iprisk::country_of(&client, &cfg, &e.ip).await.unwrap_or_else(|| e.loc.clone());
                Ok((e.ip, cc))
            }
            Err(e) => Err(format!("{e:#}")),
        };
        let mut reason = decide_quick(&mut ag, &g, profile, obs);

        // IPv6 泄露快速复检（VPN 掉线后 IPv6 直连是最隐蔽的泄露）
        if let (None, Some(rule)) = (&reason, profile.rule("ipv6_leak")) {
            if v6_cache.is_none() {
                v6_cache = Some(crate::detect::ipv6::detect(&client, &cfg, profile).await);
            }
            let (ok, msg) = crate::detect::ipv6::judge(v6_cache.as_ref().unwrap(), &rule.list("blocked_countries"), rule.bool("fail_on_any_ipv6", false));
            if !ok && rule.required {
                reason = kill(msg, "ipv6_leak");
            }
        }

        // 完整复检：外部启动的应用首次必做；之后按间隔
        let due = match ag.last_full {
            None => true,
            Some(t) => g.full_check_minutes > 0 && t.elapsed() >= Duration::from_secs(g.full_check_minutes * 60),
        };
        let mut full_report = None;
        if reason.is_none() && due {
            let facts = crate::detect::collect(&cfg, profile).await;
            let rep = crate::rules::evaluate(profile, facts);
            ag.last_full = Some(Instant::now());
            let (safety, quality, nodata) = classify(&rep.checks, g.kill_on_slow);
            let fmt = |v: &[&crate::rules::CheckResult]| v.iter().map(|c| format!("{}（{}）", c.title, c.message)).collect::<Vec<_>>().join("；");
            if !nodata.is_empty() {
                let q = fmt(&nodata);
                log::warn!("[{id}] 完整复检：{q} —— 检测服务没返回数据，不代表有问题，不终止（出口 IP 仍由快速复检持续确认）");
                emit(handle, &id, "warn", format!("部分检测暂时没取到数据：{q}（未终止）"));
            }
            if !quality.is_empty() {
                let q = fmt(&quality);
                log::warn!("[{id}] 完整复检：{q} —— 属于网速 / 可达性问题，不影响安全，不终止");
                emit(handle, &id, "warn", format!("网络较慢：{q}（不影响安全，未终止）"));
            }
            if safety.is_empty() {
                log::info!("[{id}] 完整复检通过（安全相关项全部通过）");
                // 连出口 IP 都没取到时不授权联网，等下一次复检确认后再放行
                let egress_known = !nodata.iter().any(|c| c.id == "egress_ip");
                let newly = egress_known && st.fw.lock().unwrap().authorized.insert(id.clone());
                if newly {
                    fw_sync(handle).await;
                }
                if ag.baseline.is_none() {
                    ag.baseline = rep.facts.egress.as_ref().map(|e| e.ip.clone());
                }
            } else {
                reason = Some(Kill { reason: format!("完整复检未通过：{}", fmt(&safety)), checks: safety.iter().map(|c| c.id.clone()).collect() });
            }
            st.reports.lock().unwrap().insert(id.clone(), rep.clone());
            full_report = Some(rep);
        }

        match reason {
            Some(Kill { reason: r, checks }) => {
                let r = if ag.external { format!("{r}（该应用未经 PureGate 检测启动）") } else { r };
                log::warn!("[{id}] 网络异常，自动终止 {}：{r}", profile.name);
                // 先用防火墙切断网络，再结束进程
                {
                    let mut fw = st.fw.lock().unwrap();
                    fw.authorized.remove(&id);
                    if cfg.general.firewall.block_before_kill {
                        fw.killed.insert(id.clone());
                    }
                }
                if cfg.general.firewall.enabled && cfg.general.firewall.block_before_kill && fw_sync(handle).await {
                    log::warn!("[{id}] 已用防火墙切断 {} 的网络", profile.name);
                }
                let k = crate::process::kill_all(&profile.process).await;
                let msg = format!("{r}。已结束 {} 个进程{}", k.killed.len(), if k.remaining.is_empty() { String::new() } else { format!("，残留 {} 个", k.remaining.len()) });
                if g.notify {
                    notify(handle, &format!("PureGate 已终止 {}", profile.name), &msg);
                }
                emit_full(handle, &id, "killed", msg, checks, full_report);
                st.guards.lock().unwrap().remove(&id);
                st.reports.lock().unwrap().remove(&id);
            }
            None => {
                let ip = ag.baseline.clone().unwrap_or_default();
                log::debug!("[{id}] 守护复检正常，出口 {ip}");
                emit_full(handle, &id, "ok", ip, vec![], full_report);
                st.guards.lock().unwrap().insert(id, ag);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{claude_profile, Guard};

    fn ok(ip: &str, cc: &str) -> Result<(String, String), String> {
        Ok((ip.into(), cc.into()))
    }

    #[test]
    fn baseline_then_change_kills() {
        let (cfg, app) = (Guard::default(), claude_profile());
        let mut g = AppGuard::default();
        assert_eq!(decide_quick(&mut g, &cfg, &app, ok("1.1.1.1", "US")), None);
        assert_eq!(g.baseline.as_deref(), Some("1.1.1.1"));
        assert_eq!(decide_quick(&mut g, &cfg, &app, ok("1.1.1.1", "US")), None);
        let k = decide_quick(&mut g, &cfg, &app, ok("2.2.2.2", "US")).unwrap();
        assert!(k.reason.contains("变化"));
        assert_eq!(k.checks, ["egress_ip"]);
    }

    #[test]
    fn blocked_region_kills_even_without_change() {
        let (cfg, app) = (Guard::default(), claude_profile());
        let mut g = AppGuard::launched("3.3.3.3".into());
        let k = decide_quick(&mut g, &cfg, &app, ok("3.3.3.3", "CN")).unwrap();
        assert!(k.reason.contains("受限地区"));
        assert_eq!(k.checks, ["region"]);
    }

    #[test]
    fn failures_respect_threshold() {
        let (cfg, app) = (Guard::default(), claude_profile()); // 默认连续 3 次
        let mut g = AppGuard::launched("1.1.1.1".into());
        assert_eq!(decide_quick(&mut g, &cfg, &app, Err("timeout".into())), None);
        assert_eq!(decide_quick(&mut g, &cfg, &app, Err("timeout".into())), None);
        assert!(decide_quick(&mut g, &cfg, &app, Err("timeout".into())).is_some());
        // 中间成功一次会清零
        let mut g = AppGuard::launched("1.1.1.1".into());
        decide_quick(&mut g, &cfg, &app, Err("timeout".into()));
        decide_quick(&mut g, &cfg, &app, ok("1.1.1.1", "US"));
        assert_eq!(decide_quick(&mut g, &cfg, &app, Err("timeout".into())), None);
    }

    #[test]
    fn safety_classification() {
        for id in ["egress_ip", "region", "trust_score", "dns_leak", "ipv6_leak", "egress_allowlist", "tor", "abuser"] {
            assert!(is_safety_check(id), "{id} 应属于安全项");
        }
        for id in ["avail:claude.ai", "avail:anthropic.com", "service_status"] {
            assert!(!is_safety_check(id), "{id} 不应导致终止");
        }
    }

    fn chk(id: &str, status: crate::rules::Status, no_data: bool) -> crate::rules::CheckResult {
        crate::rules::CheckResult { id: id.into(), title: id.into(), status, required: true, message: String::new(), no_data }
    }

    #[test]
    fn no_data_never_kills() {
        use crate::rules::Status::*;
        let checks = vec![
            chk("dns_leak", Warn, true),
            chk("egress_ip", Fail, true),
            chk("region", Fail, true),
            chk("avail:claude.ai", Fail, false),
            chk("ipv6_leak", Pass, false),
        ];
        let (safety, quality, nodata) = classify(&checks, false);
        assert!(safety.is_empty(), "无数据不应算安全问题");
        assert_eq!(quality.len(), 1);
        assert_eq!(nodata.len(), 3);
        // 慢也终止只影响网速项，不影响无数据
        let (safety, _, nodata) = classify(&checks, true);
        assert_eq!(safety.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["avail:claude.ai"]);
        assert_eq!(nodata.len(), 3);
    }

    #[test]
    fn real_leak_still_kills() {
        use crate::rules::Status::*;
        let checks = vec![chk("dns_leak", Fail, false), chk("udp_leak", Warn, true)];
        let (safety, _, nodata) = classify(&checks, false);
        assert_eq!(safety.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["dns_leak"]);
        assert_eq!(nodata.len(), 1);
    }

    #[test]
    fn empty_facts_are_no_data() {
        let rep = crate::rules::evaluate(&claude_profile(), crate::detect::Facts::default());
        for id in ["egress_ip", "dns_leak"] {
            if let Some(c) = rep.checks.iter().find(|c| c.id == id) {
                assert!(c.no_data, "{id} 没取到数据时应标记 no_data");
            }
        }
        assert!(!rep.can_launch, "启动前检测仍应拦住出口未知的情况");
        let (safety, _, _) = classify(&rep.checks, false);
        assert!(safety.is_empty(), "什么都没取到时守护不应终止：{:?}", safety.iter().map(|c| &c.id).collect::<Vec<_>>());
    }

    #[test]
    fn switches_off() {
        let cfg = Guard { kill_on_ip_change: false, kill_on_fail: false, ..Guard::default() };
        let app = claude_profile();
        let mut g = AppGuard::launched("1.1.1.1".into());
        assert_eq!(decide_quick(&mut g, &cfg, &app, ok("2.2.2.2", "US")), None);
        assert_eq!(decide_quick(&mut g, &cfg, &app, Err("x".into())), None);
        assert_eq!(decide_quick(&mut g, &cfg, &app, Err("x".into())), None);
    }
}
