import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "../api";
import type { CheckResult, Report, Status } from "../types";

const TAG: Record<Status, string> = { pass: "tag ok", warn: "tag warn", fail: "tag bad" };
const TAG_TEXT: Record<Status, string> = { pass: "通过", warn: "警告", fail: "未通过" };
const ICON: Record<string, string> = { claude: "✳", codex: "◎", antigravity: "▲" };

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="row">
      <span className="label">{label}</span>
      <span className="value">{children}</span>
    </div>
  );
}

/** 首页核心状态：每块对应一组检测项 */
type Level = "ok" | "warn" | "bad" | "idle" | "killed";
const CORE: { key: string; title: string; ids: string[] }[] = [
  { key: "egress", title: "出口 IP", ids: ["egress_ip", "region", "ip_consistent"] },
  { key: "static", title: "静态住宅 IP", ids: ["egress_allowlist", "ip_type"] },
  { key: "clean", title: "IP 纯净度", ids: ["trust_score", "vpn", "proxy", "tor", "abuser", "crawler"] },
  { key: "dns", title: "DNS", ids: ["dns_leak"] },
  { key: "ipv6", title: "IPv6", ids: ["ipv6_leak"] },
  { key: "udp", title: "WebRTC / UDP", ids: ["udp_leak"] },
];
const LEVEL_TEXT: Record<Level, string> = { ok: "正常", warn: "注意", bad: "异常", idle: "无数据", killed: "导致终止" };

function levelOf(checks: CheckResult[], killed: string[]): Level {
  if (checks.some((c) => killed.includes(c.id))) return "killed";
  if (!checks.length) return "idle";
  if (checks.some((c) => c.status === "fail")) return "bad";
  if (checks.some((c) => c.status === "warn" && !c.no_data)) return "warn";
  if (checks.some((c) => c.no_data)) return "idle";
  return "ok";
}

function CoreTile({ title, level, value, sub, children }: { title: string; level: Level; value: React.ReactNode; sub?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <div className={`core ${level}`}>
      <div className="core-head"><span className="core-title">{title}</span><span className="core-badge">{LEVEL_TEXT[level]}</span></div>
      <div className="core-value">{value}</div>
      {sub && <div className="core-sub">{sub}</div>}
      {children}
    </div>
  );
}

function Flag({ v }: { v?: boolean }) {
  if (v === undefined || v === null) return <span className="tag muted">无数据</span>;
  return v ? <span className="tag bad">检测到</span> : <span className="tag ok">未检测到</span>;
}

export default function Home({ appId, appName, active }: { appId: string; appName: string; active: boolean }) {
  const [report, setReport] = useState<Report | null>(null);
  const [checking, setChecking] = useState(false);
  const [msg, setMsg] = useState("");
  const [guard, setGuard] = useState("");
  // 应用是否在运行：null = 还没查到
  const [running, setRunning] = useState<boolean | null>(null);
  const [launching, setLaunching] = useState(false);
  const [killing, setKilling] = useState(false);
  // 守护终止应用时：导致终止的检测项 id（对应核心状态标红）；终止后需重新检测才能启动
  const [killed, setKilled] = useState<string[]>([]);
  const [killMsg, setKillMsg] = useState("");
  const [killReason, setKillReason] = useState("");

  const refreshRunning = () => api.appRunning(appId).then(setRunning).catch(() => {});

  // 当前标签显示时每 3 秒刷新一次运行状态
  useEffect(() => {
    if (!active) return;
    refreshRunning();
    const t = setInterval(refreshRunning, 3000);
    return () => clearInterval(t);
  }, [active, appId]);

  useEffect(() => {
    const un = listen<{ app_id: string; kind: string; message: string; failed?: string[]; report?: Report }>("guard", (e) => {
      if (e.payload.app_id !== appId) return;
      refreshRunning();
      const time = new Date().toLocaleTimeString();
      if (e.payload.report) setReport(e.payload.report);
      if (e.payload.kind === "killed") {
        setGuard("");
        setKilled(e.payload.failed ?? []);
        setKillMsg(`${time} 已自动终止 ${appName}：${e.payload.message}`);
        // 去掉「。已结束 N 个进程」等后缀，只留原因，显示在标红的那块里
        setKillReason(e.payload.message.split("。")[0].replace(/^完整复检未通过：/, ""));
      } else if (e.payload.kind === "ok") {
        setGuard(`🛡 守护中 · ${appName} 出口 ${e.payload.message} 正常（${time} 复检）`);
      } else if (e.payload.kind === "warn") {
        setGuard(`⚠ ${time} ${e.payload.message}`);
      } else if (e.payload.kind === "stopped") {
        setGuard(e.payload.message ? `${appName} 已退出，守护结束` : "");
      } else setGuard(`🛡 ${e.payload.message}`);
    });
    return () => { un.then((f) => f()); };
  }, [appId, appName]);

  // 打开应用时自动检测：只对当前显示的标签执行一次
  useEffect(() => {
    if (!active || report || checking) return;
    api.getConfig().then((c) => { if (c.general.auto_check_on_open) start(); });
  }, [active]);

  async function start() {
    setChecking(true);
    setMsg("");
    setReport(null);
    setKilled([]);
    setKillMsg("");
    setKillReason("");
    try {
      const r = await api.runChecks(appId);
      setReport(r);
      const cfg = await api.getConfig();
      if (r.can_launch && cfg.general.auto_launch_when_pass) await launch();
    } catch (e) {
      setMsg(String(e));
    } finally {
      setChecking(false);
    }
  }

  async function addAllow(ip: string) {
    try {
      await api.addToAllowlist(appId, ip, "");
      setMsg(`已加入 ${appName} 的固定出口白名单：${ip}。以后出口不在名单内将禁止启动 / 自动终止。可在「系统配置 → ${appName} → 检测项」里加备注或增删。`);
      await start();
    } catch (e) { setMsg("加入白名单失败：" + e); }
  }

  async function launch() {
    setLaunching(true);
    try {
      setMsg(await api.launch(appId));
      // 应用启动需要一点时间，稍后多查几次
      for (const ms of [800, 2000, 4000]) setTimeout(refreshRunning, ms);
    } catch (e) { setMsg("启动失败：" + e); }
    setLaunching(false);
  }

  async function kill() {
    setKilling(true);
    try {
      const r = await api.kill(appId);
      setMsg(`已结束 ${r.killed.length} 个进程` + (r.remaining.length ? `，残留 ${r.remaining.length} 个：${r.remaining.map((p) => p.name + "#" + p.pid).join(", ")}` : "，无残留"));
      setGuard("");
    } catch (e) { setMsg("关闭失败：" + e); }
    setKilling(false);
    refreshRunning();
  }

  // 启动按钮可用：未运行、检测通过、不在启动中
  const canStart = running === false && !!report?.can_launch && !launching && !killMsg;
  const f = report?.facts;
  const failed = report?.checks.filter((c) => c.required && c.status !== "pass") ?? [];
  const byId = (id: string): CheckResult | undefined => report?.checks.find((c) => c.id === id);
  const group = (ids: string[]) => report?.checks.filter((c) => ids.includes(c.id)) ?? [];
  // 某块异常时，副标题显示第一条出问题的检测说明
  const problem = (ids: string[]) =>
    ids.some((id) => killed.includes(id)) && killReason
      ? killReason
      : group(ids).find((c) => c.status !== "pass")?.message;
  const tiles = CORE.map((t) => ({ ...t, level: levelOf(group(t.ids), killed) }));
  const bad = tiles.filter((t) => t.level === "bad" || t.level === "killed");
  const detected = f?.risk
    ? ([["VPN", f.risk.is_vpn], ["代理", f.risk.is_proxy], ["Tor", f.risk.is_tor], ["滥用", f.risk.is_abuser]] as [string, boolean | undefined][]).filter(([, v]) => v).map(([n]) => n)
    : [];
  const dnsCountries = [...new Set(f?.dns?.servers.map((x) => x.country_code) ?? [])];

  return (
    <div className="home">
      <section className="actions">
        <button className="btn primary" disabled={checking} onClick={start}>
          {checking ? "检测中…" : report ? "重新检测" : "开始检测"}
        </button>
        <button
          className={`btn launch ${canStart ? "on" : "off"}`}
          disabled={!canStart}
          onClick={launch}
          title={running ? `${appName} 已在运行` : !report ? "请先完成检测" : !report.can_launch ? "硬性条件未通过" : "所有硬性条件已通过"}
        >
          <span className="launch-icon">{ICON[appId] ?? "●"}</span>
          {running ? `${appName} 运行中` : launching ? "启动中…" : !report ? `启动 ${appName}（请先检测）` : `启动 ${appName}`}
        </button>
        <button className={`btn stop ${running ? "on" : "off"}`} disabled={!running || killing} onClick={kill}
          title={running ? "结束该应用的全部进程" : `${appName} 未在运行`}>
          {killing ? "关闭中…" : `关闭 ${appName}（结束全部进程）`}
        </button>
        <span className={running ? "run-state on" : "run-state"}>{running === null ? "" : running ? "● 运行中" : "○ 未运行"}</span>
      </section>
      {msg && <div className="notice">{msg}</div>}
      {killMsg && <div className="notice bad">⚠ {killMsg}。标红的是导致终止的项，请排查后重新检测再启动。</div>}
      {guard && <div className="notice guard">{guard}</div>}

      {(report || killed.length > 0) && (
        <section className="core-wrap">
          <div className={`core-summary ${killMsg ? "killed" : bad.length ? "bad" : "ok"}`}>
            {killMsg ? `已终止 · ${tiles.filter((t) => t.level === "killed").map((t) => t.title).join("、") || "网络异常"}`
              : bad.length ? `${bad.length} 项核心状态异常：${bad.map((t) => t.title).join("、")}`
              : `核心状态全部正常${running ? "（守护中）" : ""}`}
          </div>
          <div className="core-grid">
            {tiles.map((t) => {
              const p = t.level === "ok" ? undefined : problem(t.ids);
              switch (t.key) {
                case "egress":
                  return <CoreTile key={t.key} title={t.title} level={t.level} value={f?.egress?.ip ?? "—"}
                    sub={p ?? [f?.risk?.country || f?.egress?.loc, f?.risk?.city].filter(Boolean).join(" · ")} />;
                case "static": {
                  const inList = byId("egress_allowlist")?.status === "pass";
                  return <CoreTile key={t.key} title={t.title} level={t.level}
                    value={f?.risk ? (f.risk.is_residential ? "住宅 IP" : "机房 / 非住宅") : "—"}
                    sub={p ?? (inList ? "在固定 IP 白名单内" : byId("egress_allowlist") ? "不在白名单内" : f?.risk?.as_org)}>
                    {f?.egress && !inList && <button className="btn small" onClick={() => addAllow(f.egress!.ip)}>设为固定出口</button>}
                  </CoreTile>;
                }
                case "clean":
                  return <CoreTile key={t.key} title={t.title} level={t.level}
                    value={f?.risk?.trust_score !== undefined ? `${f.risk.trust_score} 分` : "—"}
                    sub={p ?? (detected.length ? `检测到：${detected.join("、")}` : f?.risk ? "无 VPN / 代理 / Tor / 滥用记录" : undefined)} />;
                case "dns":
                  return <CoreTile key={t.key} title={t.title} level={t.level}
                    value={t.level === "ok" ? "未泄露" : t.level === "idle" ? "未取到" : "泄露"}
                    sub={p ?? (dnsCountries.length ? `解析器位于 ${dnsCountries.join("、")}` : undefined)} />;
                case "ipv6":
                  return <CoreTile key={t.key} title={t.title} level={t.level}
                    value={f?.ipv6 ? (f.ipv6.egress ? f.ipv6.egress_country || "已出站" : "已关闭") : "—"}
                    sub={p ?? (f?.ipv6 && !f.ipv6.egress ? "IPv6 出站不通，无泄露风险" : undefined)} />;
                default:
                  return <CoreTile key={t.key} title={t.title} level={t.level} value={f?.udp?.ip ?? (t.level === "idle" ? "不通" : "—")}
                    sub={p ?? (f?.udp ? f.udp.country_code : undefined)} />;
              }
            })}
          </div>
        </section>
      )}
      {report && !report.can_launch && (
        <div className="notice bad">未通过的硬性条件：{failed.map((c) => `${c.title}（${c.message}）`).join("；")}</div>
      )}
      {!report && !checking && <div className="empty">点击「开始检测」检查 {appName} 的网络环境，硬性条件全部通过后才会出现启动按钮。</div>}

      {f && (
        <details className="details">
          <summary>详细检测数据</summary>
          <div className="grid">
            <div className="card"><div className="card-title">国内出口 IPv4</div>
              <div className="big-ip">{f.cn_ip?.ip ?? "—"}</div><div className="sub">{f.cn_ip?.raw}</div></div>
            <div className="card"><div className="card-title">Cloudflare 出口 IP</div>
              <div className="big-ip">{f.cf?.ip ?? "—"}</div><div className="sub">{f.cf?.loc} · {f.cf?.colo}</div></div>
            <div className="card"><div className="card-title">{appName} 出口 IP</div>
              <div className="big-ip">{f.egress?.ip ?? "—"}</div>
              <div className="sub">
                {f.egress ? `${f.risk?.country ?? f.egress.loc} ${f.risk?.as_org ?? ""}` : f.egress_error}
                {f.egress?.vendor_subnet && <><br />厂商侧看到的网段：{f.egress.vendor_subnet}</>}
              </div>
              {f.egress && (byId("egress_allowlist")?.status === "pass"
                ? <div className="sub"><span className="tag ok">在固定 IP 白名单内</span></div>
                : <button className="btn small" style={{ marginTop: 8 }} onClick={() => addAllow(f.egress!.ip)}>把当前出口加入白名单</button>)}
            </div>

            <div className="card"><div className="card-title">信任评分 (Trust Score)</div>
              <div className="score" style={{ color: scoreColor(f.risk?.trust_score) }}>{f.risk?.trust_score ?? "—"}</div>
              <div className="gauge"><div className="pointer" style={{ left: `${f.risk?.trust_score ?? 0}%` }} /></div>
              <Row label={`${appName} 支持地区`}><StatusTag c={byId("region")} /></Row></div>
            <div className="card"><div className="card-title">{appName} 出口 IP 属性</div>
              <Row label="地区">{f.risk?.country || "—"}</Row>
              <Row label="IP 属性">{f.risk?.is_residential ? <span className="tag ok">家庭住宅 IP</span> : <span className="tag warn">机房/其他</span>} ({f.risk?.company_type})</Row>
              <Row label="ASN">AS{f.risk?.asn ?? "—"}</Row>
              <Row label="运营商">{f.risk?.as_org || "—"}</Row>
              <Row label="数据源">{f.risk?.provider || "—"}</Row></div>
            <div className="card"><div className="card-title">{appName} 出口 IP 安全检测</div>
              <Row label="VPN"><Flag v={f.risk?.is_vpn} /></Row>
              <Row label="代理 (Proxy)"><Flag v={f.risk?.is_proxy} /></Row>
              <Row label="Tor"><Flag v={f.risk?.is_tor} /></Row>
              <Row label="机器人 (Crawler)"><Flag v={f.risk?.is_crawler} /></Row>
              <Row label="滥用记录"><Flag v={f.risk?.is_abuser} /></Row></div>

            <div className="card"><div className="card-title">{appName} 可用性检测</div>
              {f.avail.map((a) => (
                <Row key={a.name} label={a.name}>{a.ok ? <><span className={a.latency_ms > 1000 ? "tag warn" : "tag ok"}>{a.latency_ms > 1000 ? "较慢" : "正常"}</span> {a.latency_ms}ms</> : <span className="tag bad">不可访问</span>}</Row>
              ))}
              <Row label={`${appName} 服务状态`}>{f.status ? <span className={f.status.indicator === "none" ? "tag ok" : "tag warn"}>{f.status.description}</span> : <span className="tag muted">无状态页</span>}</Row></div>
            <div className="card"><div className="card-title">DNS 泄露检测</div>
              <Row label="状态"><StatusTag c={byId("dns_leak")} /></Row>
              {f.dns?.servers.map((s) => <Row key={s.ip} label="DNS 出口">{s.ip} ({s.country_code})</Row>)}</div>
            <div className="card"><div className="card-title">WebRTC UDP 泄露检测</div>
              <Row label="状态"><StatusTag c={byId("udp_leak")} /></Row>
              <Row label="UDP 出口">{f.udp?.ip ?? "—"}</Row>
              <Row label="归属地">{f.udp?.country_code ?? "—"}</Row></div>
            <div className="card"><div className="card-title">IPv6 泄露检测</div>
              <Row label="状态"><StatusTag c={byId("ipv6_leak")} /></Row>
              <Row label="IPv6 出口">{f.ipv6 ? (f.ipv6.egress ? `${f.ipv6.egress} (${f.ipv6.egress_country || "?"})` : "出站不通") : "—"}</Row>
              <Row label="本机公网 IPv6">{f.ipv6 ? (f.ipv6.local_addrs.length ? `${f.ipv6.local_addrs.length} 个` : "无") : "—"}</Row>
              <Row label={`${f.ipv6?.app_domain || appName} AAAA`}>{f.ipv6 ? (f.ipv6.app_aaaa.length ? f.ipv6.app_aaaa[0] : "无") : "—"}</Row></div>
          </div>

          <div className="card wide"><div className="card-title">本机环境</div>
            <Row label="时区"><StatusTag c={byId("timezone")} /> {f.device.timezone}</Row>
            <Row label="语言">{f.device.locales.join(", ")}</Row>
            <Row label="系统">{f.device.os} / {f.device.arch}</Row></div>

          {f.custom.length > 0 && (
            <div className="card wide"><div className="card-title">自定义站点 出口 / 入口</div>
              {f.custom.map((s) => (
                <Row key={s.domain} label={s.name || s.domain}>
                  出口 {s.egress_ip || s.egress_error || "—"} {s.egress_country} · 入口 {s.ingress_ips.join(", ") || s.ingress_error || "—"} {s.ingress_country}
                </Row>
              ))}</div>
          )}

          <div className="card wide"><div className="card-title">判定明细</div>
            {report!.checks.map((c) => (
              <Row key={c.id} label={(c.required ? "★ " : "") + c.title}><span className={TAG[c.status]}>{TAG_TEXT[c.status]}</span> {c.message}</Row>
            ))}
            <div className="sub">★ = 硬性条件（必须通过才能启动），可在「系统配置 → {appName}」中调整</div></div>
        </details>
      )}
    </div>
  );
}

function StatusTag({ c }: { c?: CheckResult }) {
  if (!c) return <span className="tag muted">未启用</span>;
  return <span className={TAG[c.status]}>{TAG_TEXT[c.status]}</span>;
}

function scoreColor(s?: number) {
  if (s === undefined) return "#9ca3af";
  return s >= 95 ? "#22c55e" : s >= 80 ? "#16a34a" : s >= 50 ? "#84cc16" : s >= 25 ? "#eab308" : "#ef4444";
}
