import { useState, useEffect, useRef } from "react";
import {
  LineChart, Line, AreaChart, Area, BarChart, Bar,
  PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid,
  Tooltip, ResponsiveContainer, RadarChart, Radar,
  PolarGrid, PolarAngleAxis
} from "recharts";

// ── Simulated AI analysis engine ──────────────────────────────────────────
const THREAT_TYPES = ["Brute Force", "Port Scan", "Suspicious IP", "Abnormal Login", "Malware Activity"];
const SOURCES = ["Firewall", "Server", "Router", "Auth System", "Web App"];
const SEVERITIES = ["Low", "Medium", "High", "Critical"];

function generateLog(id) {
  const failed = Math.random() > 0.4;
  const hour = Math.floor(Math.random() * 24);
  const isAbnormal = hour < 6 || hour > 22;
  const failCount = failed ? Math.floor(Math.random() * 12) + 1 : 0;
  const score = Math.min(0.99, (failCount / 12) * 0.6 + (isAbnormal ? 0.25 : 0) + Math.random() * 0.15);
  const severity = score > 0.75 ? "Critical" : score > 0.5 ? "High" : score > 0.25 ? "Medium" : "Low";
  return {
    log_id: id,
    log_source: SOURCES[Math.floor(Math.random() * SOURCES.length)],
    log_type: failed ? "Login Attempt" : "Data Transfer",
    ip_address: `${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}`,
    user: ["admin","root","jdoe","sysop","guest"][Math.floor(Math.random()*5)],
    status: failed ? "failed" : "success",
    timestamp: new Date(Date.now() - Math.random() * 86400000).toISOString(),
    hour,
    threat_score: score,
    threat_detected: score > 0.4,
    threat_type: score > 0.4 ? THREAT_TYPES[Math.floor(Math.random() * THREAT_TYPES.length)] : "None",
    severity,
    confidence: Math.round(score * 100),
    failed_logins: failCount,
  };
}

const INITIAL_LOGS = Array.from({ length: 40 }, (_, i) => generateLog(1000 + i));

// ── Color system ───────────────────────────────────────────────────────────
const C = {
  bg: "#060a0f",
  panel: "#0c1219",
  border: "#1a2535",
  accent: "#00d4ff",
  green: "#00ff88",
  red: "#ff3355",
  orange: "#ff8c00",
  yellow: "#ffd700",
  muted: "#3d5168",
  text: "#c8dde8",
  dim: "#4a6580",
  critical: "#ff3355",
  high: "#ff8c00",
  medium: "#ffd700",
  low: "#00ff88",
};

const sevColor = (s) => ({ Critical: C.critical, High: C.high, Medium: C.medium, Low: C.low }[s] || C.muted);

// ── Subcomponents ──────────────────────────────────────────────────────────
function GlowDot({ active, color = C.accent }) {
  return (
    <span style={{
      display: "inline-block", width: 8, height: 8, borderRadius: "50%",
      background: active ? color : C.muted,
      boxShadow: active ? `0 0 8px ${color}` : "none",
      flexShrink: 0,
    }} />
  );
}

function StatCard({ label, value, sub, color = C.accent, icon }) {
  return (
    <div style={{
      background: C.panel, border: `1px solid ${C.border}`, borderRadius: 8,
      padding: "18px 22px", position: "relative", overflow: "hidden",
      flex: 1, minWidth: 140,
    }}>
      <div style={{
        position: "absolute", top: 0, left: 0, right: 0, height: 2,
        background: `linear-gradient(90deg, transparent, ${color}, transparent)`,
      }} />
      <div style={{ fontSize: 20, marginBottom: 6 }}>{icon}</div>
      <div style={{ fontSize: 28, fontWeight: 800, color, fontFamily: "'Courier New', monospace", letterSpacing: -1 }}>{value}</div>
      <div style={{ fontSize: 11, color: C.dim, marginTop: 2, textTransform: "uppercase", letterSpacing: 1 }}>{label}</div>
      {sub && <div style={{ fontSize: 10, color: C.muted, marginTop: 4 }}>{sub}</div>}
    </div>
  );
}

function SeverityBadge({ s }) {
  return (
    <span style={{
      fontSize: 10, fontWeight: 700, padding: "2px 8px", borderRadius: 3,
      border: `1px solid ${sevColor(s)}`, color: sevColor(s),
      textTransform: "uppercase", letterSpacing: 1,
      boxShadow: `0 0 6px ${sevColor(s)}44`,
    }}>{s}</span>
  );
}

function ScoreBar({ score }) {
  const pct = Math.round(score * 100);
  const color = score > 0.75 ? C.critical : score > 0.5 ? C.high : score > 0.25 ? C.medium : C.low;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
      <div style={{ flex: 1, height: 4, background: C.border, borderRadius: 2, overflow: "hidden" }}>
        <div style={{ width: `${pct}%`, height: "100%", background: color, borderRadius: 2,
          boxShadow: `0 0 6px ${color}`, transition: "width 0.6s ease" }} />
      </div>
      <span style={{ fontSize: 11, color, fontFamily: "monospace", minWidth: 28 }}>{pct}%</span>
    </div>
  );
}

function Panel({ title, children, style = {} }) {
  return (
    <div style={{
      background: C.panel, border: `1px solid ${C.border}`, borderRadius: 8,
      overflow: "hidden", ...style,
    }}>
      <div style={{
        padding: "12px 18px", borderBottom: `1px solid ${C.border}`,
        display: "flex", alignItems: "center", gap: 8,
      }}>
        <div style={{ width: 3, height: 14, background: C.accent, borderRadius: 2, boxShadow: `0 0 6px ${C.accent}` }} />
        <span style={{ fontSize: 11, fontWeight: 700, color: C.text, textTransform: "uppercase", letterSpacing: 2 }}>{title}</span>
      </div>
      <div style={{ padding: 18 }}>{children}</div>
    </div>
  );
}

// ── Custom Tooltip ─────────────────────────────────────────────────────────
function ChartTip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div style={{ background: "#0a1520", border: `1px solid ${C.border}`, borderRadius: 6, padding: "8px 12px" }}>
      <div style={{ fontSize: 10, color: C.dim, marginBottom: 4 }}>{label}</div>
      {payload.map((p, i) => (
        <div key={i} style={{ fontSize: 12, color: p.color || C.accent }}>{p.name}: <b>{p.value}</b></div>
      ))}
    </div>
  );
}

// ── Main Dashboard ─────────────────────────────────────────────────────────
export default function CyberDashboard() {
  const [logs, setLogs] = useState(INITIAL_LOGS);
  const [selected, setSelected] = useState(null);
  const [filter, setFilter] = useState("All");
  const [scanning, setScanning] = useState(false);
  const [scanPct, setScanPct] = useState(0);
  const [newAlerts, setNewAlerts] = useState([]);
  const [tab, setTab] = useState("logs");
  const idRef = useRef(1040);
  const intervalRef = useRef(null);

  // Live feed
  useEffect(() => {
    const t = setInterval(() => {
      const newLog = generateLog(idRef.current++);
      setLogs(prev => [newLog, ...prev.slice(0, 59)]);
      if (newLog.threat_detected) setNewAlerts(a => [newLog, ...a.slice(0, 4)]);
    }, 3500);
    return () => clearInterval(t);
  }, []);

  // Scan animation
  const runScan = () => {
    setScanning(true); setScanPct(0);
    let p = 0;
    intervalRef.current = setInterval(() => {
      p += Math.random() * 12 + 3;
      if (p >= 100) { p = 100; clearInterval(intervalRef.current); setTimeout(() => setScanning(false), 600); }
      setScanPct(Math.min(100, Math.round(p)));
    }, 120);
  };

  const threats = logs.filter(l => l.threat_detected);
  const critical = logs.filter(l => l.severity === "Critical").length;
  const high = logs.filter(l => l.severity === "High").length;
  const filteredLogs = filter === "All" ? logs : logs.filter(l => l.severity === filter || l.threat_type === filter);

  // Chart data
  const hourDist = Array.from({ length: 24 }, (_, h) => ({
    h: `${h}:00`, count: logs.filter(l => l.hour === h).length,
    threats: logs.filter(l => l.hour === h && l.threat_detected).length,
  }));
  const typeDist = THREAT_TYPES.map(t => ({ name: t, value: threats.filter(l => l.threat_type === t).length }));
  const sevDist = SEVERITIES.map(s => ({ name: s, value: logs.filter(l => l.severity === s).length }));
  const PIE_COLORS = [C.critical, C.high, C.medium, C.low, C.accent];

  const radarData = [
    { axis: "Brute Force", val: threats.filter(l => l.threat_type === "Brute Force").length },
    { axis: "Port Scan", val: threats.filter(l => l.threat_type === "Port Scan").length },
    { axis: "Suspicious IP", val: threats.filter(l => l.threat_type === "Suspicious IP").length },
    { axis: "Abnormal Login", val: threats.filter(l => l.threat_type === "Abnormal Login").length },
    { axis: "Malware", val: threats.filter(l => l.threat_type === "Malware Activity").length },
  ];

  return (
    <div style={{
      background: C.bg, minHeight: "100vh", fontFamily: "'JetBrains Mono', 'Courier New', monospace",
      color: C.text, padding: 0, fontSize: 13,
    }}>
      {/* Header */}
      <div style={{
        background: C.panel, borderBottom: `1px solid ${C.border}`,
        padding: "0 28px", display: "flex", alignItems: "center",
        justifyContent: "space-between", height: 58,
        position: "sticky", top: 0, zIndex: 100,
        boxShadow: `0 2px 20px #00000088`,
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
          <div style={{
            width: 32, height: 32, borderRadius: 6,
            background: `linear-gradient(135deg, ${C.accent}33, ${C.accent}11)`,
            border: `1px solid ${C.accent}55`,
            display: "flex", alignItems: "center", justifyContent: "center",
            fontSize: 16,
          }}>🛡</div>
          <div>
            <div style={{ fontSize: 14, fontWeight: 800, color: "#fff", letterSpacing: 1 }}>CYBERWATCH</div>
            <div style={{ fontSize: 9, color: C.dim, letterSpacing: 3, textTransform: "uppercase" }}>Threat Analysis Platform v2.4</div>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
          {newAlerts.length > 0 && (
            <div style={{
              display: "flex", alignItems: "center", gap: 8,
              background: `${C.critical}18`, border: `1px solid ${C.critical}44`,
              borderRadius: 6, padding: "6px 12px", animation: "pulse 2s infinite",
            }}>
              <GlowDot active color={C.critical} />
              <span style={{ fontSize: 11, color: C.critical }}>
                {newAlerts.length} NEW ALERT{newAlerts.length > 1 ? "S" : ""}
              </span>
            </div>
          )}
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <GlowDot active color={C.green} />
            <span style={{ fontSize: 10, color: C.green }}>LIVE</span>
          </div>
          <button onClick={runScan} disabled={scanning} style={{
            background: scanning ? C.muted : `linear-gradient(135deg, ${C.accent}22, ${C.accent}11)`,
            border: `1px solid ${scanning ? C.muted : C.accent}`,
            color: scanning ? C.dim : C.accent, borderRadius: 6, padding: "7px 16px",
            fontSize: 11, cursor: scanning ? "not-allowed" : "pointer", fontFamily: "inherit",
            letterSpacing: 1, fontWeight: 700, transition: "all 0.2s",
          }}>
            {scanning ? `SCANNING ${scanPct}%` : "▶ RUN AI SCAN"}
          </button>
        </div>
      </div>

      {/* Scan bar */}
      {scanning && (
        <div style={{ height: 3, background: C.border }}>
          <div style={{ height: "100%", width: `${scanPct}%`, background: `linear-gradient(90deg, ${C.accent}, ${C.green})`,
            boxShadow: `0 0 12px ${C.accent}`, transition: "width 0.15s ease" }} />
        </div>
      )}

      <div style={{ padding: "22px 28px", maxWidth: 1400, margin: "0 auto" }}>

        {/* Stats row */}
        <div style={{ display: "flex", gap: 14, marginBottom: 22, flexWrap: "wrap" }}>
          <StatCard label="Total Logs" value={logs.length} icon="📋" color={C.accent} sub="Last 60 entries" />
          <StatCard label="Threats Detected" value={threats.length} icon="⚠️" color={C.orange}
            sub={`${Math.round(threats.length / logs.length * 100)}% of traffic`} />
          <StatCard label="Critical Alerts" value={critical} icon="🔴" color={C.critical} sub="Immediate action required" />
          <StatCard label="High Risk" value={high} icon="🟠" color={C.high} sub="Monitor closely" />
          <StatCard label="Avg Threat Score" icon="🎯"
            value={`${Math.round(logs.reduce((a, l) => a + l.threat_score, 0) / logs.length * 100)}%`}
            color={C.yellow} sub="AI confidence" />
        </div>

        {/* Charts row */}
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 320px", gap: 14, marginBottom: 22 }}>
          <Panel title="Threat Activity Timeline">
            <ResponsiveContainer width="100%" height={180}>
              <AreaChart data={hourDist}>
                <defs>
                  <linearGradient id="g1" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={C.accent} stopOpacity={0.3} />
                    <stop offset="95%" stopColor={C.accent} stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="g2" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={C.critical} stopOpacity={0.4} />
                    <stop offset="95%" stopColor={C.critical} stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={C.border} />
                <XAxis dataKey="h" tick={{ fill: C.dim, fontSize: 9 }} interval={3} />
                <YAxis tick={{ fill: C.dim, fontSize: 9 }} />
                <Tooltip content={<ChartTip />} />
                <Area type="monotone" dataKey="count" name="All Logs" stroke={C.accent} fill="url(#g1)" strokeWidth={1.5} dot={false} />
                <Area type="monotone" dataKey="threats" name="Threats" stroke={C.critical} fill="url(#g2)" strokeWidth={1.5} dot={false} />
              </AreaChart>
            </ResponsiveContainer>
          </Panel>

          <Panel title="Attack Vector Radar">
            <ResponsiveContainer width="100%" height={180}>
              <RadarChart data={radarData}>
                <PolarGrid stroke={C.border} />
                <PolarAngleAxis dataKey="axis" tick={{ fill: C.dim, fontSize: 9 }} />
                <Radar name="Threats" dataKey="val" stroke={C.accent} fill={C.accent} fillOpacity={0.2} />
              </RadarChart>
            </ResponsiveContainer>
          </Panel>

          <Panel title="Severity Distribution">
            <ResponsiveContainer width="100%" height={180}>
              <PieChart>
                <Pie data={sevDist} cx="50%" cy="50%" innerRadius={45} outerRadius={75}
                  dataKey="value" nameKey="name" paddingAngle={3}>
                  {sevDist.map((e, i) => (
                    <Cell key={i} fill={[C.critical, C.high, C.medium, C.low][i]} />
                  ))}
                </Pie>
                <Tooltip content={<ChartTip />} />
              </PieChart>
            </ResponsiveContainer>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "4px 12px", justifyContent: "center" }}>
              {sevDist.map((s, i) => (
                <div key={i} style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 10 }}>
                  <div style={{ width: 8, height: 8, borderRadius: 2, background: [C.critical, C.high, C.medium, C.low][i] }} />
                  <span style={{ color: C.dim }}>{s.name}: {s.value}</span>
                </div>
              ))}
            </div>
          </Panel>
        </div>

        {/* Threat type bar */}
        <Panel title="Threat Type Distribution" style={{ marginBottom: 22 }}>
          <ResponsiveContainer width="100%" height={130}>
            <BarChart data={typeDist} layout="vertical" margin={{ left: 10 }}>
              <CartesianGrid strokeDasharray="3 3" stroke={C.border} horizontal={false} />
              <XAxis type="number" tick={{ fill: C.dim, fontSize: 9 }} />
              <YAxis type="category" dataKey="name" tick={{ fill: C.text, fontSize: 10 }} width={120} />
              <Tooltip content={<ChartTip />} />
              <Bar dataKey="value" name="Count" radius={[0, 4, 4, 0]}>
                {typeDist.map((_, i) => <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </Panel>

        {/* Tabs + Log table */}
        <div style={{ marginBottom: 16, display: "flex", alignItems: "center", gap: 4, borderBottom: `1px solid ${C.border}`, paddingBottom: 0 }}>
          {["logs", "threats", "reports"].map(t => (
            <button key={t} onClick={() => setTab(t)} style={{
              background: tab === t ? `${C.accent}18` : "transparent",
              border: "none", borderBottom: tab === t ? `2px solid ${C.accent}` : "2px solid transparent",
              color: tab === t ? C.accent : C.dim, padding: "8px 18px", cursor: "pointer",
              fontFamily: "inherit", fontSize: 11, fontWeight: 700, letterSpacing: 1,
              textTransform: "uppercase", transition: "all 0.2s",
            }}>{t}</button>
          ))}
          <div style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
            {["All", "Critical", "High", "Medium", "Low"].map(f => (
              <button key={f} onClick={() => setFilter(f)} style={{
                background: filter === f ? `${sevColor(f)}22` : "transparent",
                border: `1px solid ${filter === f ? sevColor(f) : C.border}`,
                color: filter === f ? sevColor(f) : C.dim,
                borderRadius: 4, padding: "4px 10px", cursor: "pointer",
                fontFamily: "inherit", fontSize: 10, fontWeight: 700,
                transition: "all 0.2s",
              }}>{f}</button>
            ))}
          </div>
        </div>

        {tab === "logs" && (
          <div style={{ background: C.panel, border: `1px solid ${C.border}`, borderRadius: 8, overflow: "hidden" }}>
            <div style={{
              display: "grid", gridTemplateColumns: "60px 120px 110px 140px 90px 80px 1fr 100px 90px",
              padding: "10px 16px", borderBottom: `1px solid ${C.border}`,
              fontSize: 9, color: C.dim, fontWeight: 700, letterSpacing: 2, textTransform: "uppercase",
            }}>
              <div>ID</div><div>Timestamp</div><div>Source</div><div>IP Address</div>
              <div>User</div><div>Status</div><div>Threat Type</div><div>Score</div><div>Severity</div>
            </div>
            <div style={{ maxHeight: 340, overflowY: "auto" }}>
              {filteredLogs.slice(0, 30).map(log => (
                <div key={log.log_id} onClick={() => setSelected(log === selected ? null : log)}
                  style={{
                    display: "grid", gridTemplateColumns: "60px 120px 110px 140px 90px 80px 1fr 100px 90px",
                    padding: "10px 16px", borderBottom: `1px solid ${C.border}`,
                    cursor: "pointer", alignItems: "center",
                    background: selected?.log_id === log.log_id ? `${C.accent}0d` : log.threat_detected ? `${sevColor(log.severity)}08` : "transparent",
                    transition: "background 0.15s",
                    borderLeft: log.threat_detected ? `2px solid ${sevColor(log.severity)}` : "2px solid transparent",
                  }}>
                  <div style={{ color: C.dim, fontSize: 11 }}>#{log.log_id}</div>
                  <div style={{ color: C.dim, fontSize: 10 }}>{new Date(log.timestamp).toLocaleTimeString()}</div>
                  <div style={{ color: C.text, fontSize: 11 }}>{log.log_source}</div>
                  <div style={{ color: C.accent, fontSize: 11, fontFamily: "monospace" }}>{log.ip_address}</div>
                  <div style={{ color: C.text, fontSize: 11 }}>{log.user}</div>
                  <div>
                    <span style={{
                      fontSize: 10, color: log.status === "failed" ? C.critical : C.green,
                      background: log.status === "failed" ? `${C.critical}18` : `${C.green}18`,
                      padding: "2px 6px", borderRadius: 3,
                    }}>{log.status}</span>
                  </div>
                  <div style={{ color: log.threat_detected ? sevColor(log.severity) : C.dim, fontSize: 11 }}>
                    {log.threat_detected ? log.threat_type : "—"}
                  </div>
                  <div><ScoreBar score={log.threat_score} /></div>
                  <div><SeverityBadge s={log.severity} /></div>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "threats" && (
          <div style={{ background: C.panel, border: `1px solid ${C.border}`, borderRadius: 8, overflow: "hidden" }}>
            {threats.slice(0, 20).map(log => (
              <div key={log.log_id} style={{
                padding: "14px 20px", borderBottom: `1px solid ${C.border}`,
                borderLeft: `3px solid ${sevColor(log.severity)}`,
                display: "flex", alignItems: "center", gap: 16,
              }}>
                <GlowDot active color={sevColor(log.severity)} />
                <div style={{ flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
                    <span style={{ fontWeight: 700, color: sevColor(log.severity), fontSize: 13 }}>{log.threat_type}</span>
                    <SeverityBadge s={log.severity} />
                  </div>
                  <div style={{ fontSize: 11, color: C.dim }}>
                    IP: <span style={{ color: C.accent }}>{log.ip_address}</span> &nbsp;·&nbsp;
                    User: {log.user} &nbsp;·&nbsp; Source: {log.log_source} &nbsp;·&nbsp;
                    Failed logins: {log.failed_logins}
                  </div>
                </div>
                <div style={{ textAlign: "right" }}>
                  <div style={{ fontSize: 22, fontWeight: 800, color: sevColor(log.severity), fontFamily: "monospace" }}>{log.confidence}%</div>
                  <div style={{ fontSize: 9, color: C.dim }}>confidence</div>
                </div>
              </div>
            ))}
          </div>
        )}

        {tab === "reports" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
            {["Brute Force", "Port Scan", "Suspicious IP", "Abnormal Login", "Malware Activity"].map(type => {
              const matching = threats.filter(t => t.threat_type === type);
              const avgConf = matching.length ? Math.round(matching.reduce((a, t) => a + t.confidence, 0) / matching.length) : 0;
              return (
                <div key={type} style={{
                  background: C.panel, border: `1px solid ${C.border}`, borderRadius: 8, padding: "18px 20px",
                }}>
                  <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 12 }}>
                    <span style={{ fontWeight: 700, color: C.text, fontSize: 13 }}>{type}</span>
                    <span style={{ fontSize: 22, fontWeight: 800, color: C.accent, fontFamily: "monospace" }}>{matching.length}</span>
                  </div>
                  <div style={{ fontSize: 11, color: C.dim, marginBottom: 8 }}>
                    Avg Confidence: <span style={{ color: C.yellow }}>{avgConf}%</span>
                  </div>
                  <div style={{ fontSize: 10, color: C.muted, padding: "8px", background: "#ffffff06", borderRadius: 4, lineHeight: 1.6 }}>
                    {type === "Brute Force" && "🔒 Recommend: Block IP after 5 failed attempts. Enable 2FA."}
                    {type === "Port Scan" && "🔌 Recommend: Enable IDS rules. Review firewall port policy."}
                    {type === "Suspicious IP" && "🌐 Recommend: Geo-block flagged regions. Review allowlist."}
                    {type === "Abnormal Login" && "🕐 Recommend: Enable time-based access controls. Alert user."}
                    {type === "Malware Activity" && "🦠 Recommend: Quarantine host. Run forensic scan immediately."}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Detail panel */}
        {selected && (
          <div style={{
            marginTop: 16, background: C.panel, border: `1px solid ${C.accent}44`,
            borderRadius: 8, padding: "20px 24px",
            boxShadow: `0 0 30px ${C.accent}11`,
          }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
              <div style={{ fontSize: 13, fontWeight: 700, color: C.accent }}>▸ AI THREAT REPORT — LOG #{selected.log_id}</div>
              <button onClick={() => setSelected(null)} style={{
                background: "transparent", border: "none", color: C.dim, cursor: "pointer", fontSize: 18,
              }}>✕</button>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 16 }}>
              {[
                ["Threat Detected", selected.threat_detected ? "YES" : "NO", selected.threat_detected ? C.critical : C.green],
                ["Threat Type", selected.threat_type || "None", C.accent],
                ["Severity", selected.severity, sevColor(selected.severity)],
                ["Confidence Score", `${selected.confidence}%`, C.yellow],
                ["IP Address", selected.ip_address, C.accent],
                ["User", selected.user, C.text],
                ["Source", selected.log_source, C.text],
                ["Status", selected.status, selected.status === "failed" ? C.critical : C.green],
              ].map(([label, val, color]) => (
                <div key={label} style={{ background: "#ffffff06", borderRadius: 6, padding: "12px 14px" }}>
                  <div style={{ fontSize: 9, color: C.dim, letterSpacing: 2, textTransform: "uppercase", marginBottom: 6 }}>{label}</div>
                  <div style={{ fontSize: 14, fontWeight: 700, color, fontFamily: "monospace" }}>{val}</div>
                </div>
              ))}
            </div>
            {selected.threat_detected && (
              <div style={{
                marginTop: 14, padding: "12px 16px",
                background: `${sevColor(selected.severity)}11`, border: `1px solid ${sevColor(selected.severity)}33`,
                borderRadius: 6, fontSize: 11, color: sevColor(selected.severity),
              }}>
                ⚡ RECOMMENDATION: {
                  selected.severity === "Critical" ? "Immediately block IP, revoke session, trigger incident response protocol." :
                  selected.severity === "High" ? "Block IP address and notify security team for investigation." :
                  selected.severity === "Medium" ? "Monitor activity and set up alerts for further suspicious behavior." :
                  "Log for review. No immediate action required."
                }
              </div>
            )}
          </div>
        )}

      </div>

      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700;800&display=swap');
        * { box-sizing: border-box; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: #1a2535; border-radius: 4px; }
        @keyframes pulse { 0%,100% { opacity:1 } 50% { opacity:0.6 } }
      `}</style>
    </div>
  );
}
