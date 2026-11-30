import { useEffect, useState } from "react";
import {
  Activity, AlertTriangle, Bot, Boxes, ChevronDown, Crosshair,
  Database, FileSearch, Fingerprint, Gauge, LayoutDashboard,
  Network as NetworkIcon, Radio, Settings, Shield, ShieldAlert,
  Skull, Terminal, Users,
} from "lucide-react";
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import type { DashboardData, Decoy, Device, IncidentDetail, NetworkSummary, TrendApi, TrendPoint } from "./types";
import { api, AuthError, getToken, login, setToken } from "./api";
import { parseUtc } from "./time";
import NetworksPage from "./pages/Networks";
import DevicesPage from "./pages/Devices";
import ThreatsPage from "./pages/Threats";
import HoneypotsPage from "./pages/Honeypots";
import AnomalyPage from "./pages/Anomaly";
import LateralPage from "./pages/Lateral";
import RoguePage from "./pages/Rogue";

const emptyDashboard: DashboardData = {
  totals: { networks: 0, devices: 0, active_incidents: 0, decoys: 0 },
  risk_distribution: { critical: 0, high: 0, medium: 0, low: 0 },
  recent_incidents: [],
  global_risk: 0,
  global_risk_label: "NO DATA",
  events_24h: 0,
};

const navItems = [
  { label: "Overview", icon: LayoutDashboard },
  { label: "Networks", icon: NetworkIcon },
  { label: "Devices", icon: Radio },
  { label: "Live Threats", icon: AlertTriangle },
  { label: "Anomaly AI", icon: Activity },
  { label: "Honeypots", icon: Crosshair },
  { label: "Anti-Honeypot", icon: Skull },
  { label: "Lateral Movement", icon: Boxes },
  { label: "Threat Intelligence", icon: Database },
  { label: "Risk Assessment", icon: Gauge },
  { label: "Zero Trust", icon: Fingerprint },
  { label: "Response", icon: Shield },
  { label: "Forensics", icon: FileSearch },
  { label: "Digital Twin", icon: Terminal },
  { label: "AI Assistant", icon: Bot },
];

function StatCard({ label, value, detail, tone = "cyan", icon: Icon }: {
  label: string; value: number; detail: string; tone?: string; icon: typeof Shield;
}) {
  return (
    <article className="stat-card">
      <div className={`stat-icon ${tone}`}><Icon size={19} /></div>
      <div>
        <p>{label}</p>
        <strong>{value.toString().padStart(2, "0")}</strong>
        <span>{detail}</span>
      </div>
    </article>
  );
}

function Login({ onDone }: { onDone: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await login(username, password);
      onDone();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-card" onKeyDown={(e) => { if (e.key === "Enter") submit(); }}>
        <div className="brand-mark"><ShieldAlert size={22} /></div>
        <h1>CYBER SENTINEL</h1>
        <p>Sign in to the security operations console</p>
        <input placeholder="Username" value={username} autoFocus onChange={(e) => setUsername(e.target.value)} />
        <input placeholder="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        {error && <span className="login-error">{error}</span>}
        <button disabled={busy || !username || !password} onClick={submit}>{busy ? "Signing in..." : "Sign in"}</button>
      </div>
    </div>
  );
}

function App() {
  const [active, setActive] = useState("Overview");
  const [dashboard, setDashboard] = useState<DashboardData>(emptyDashboard);
  const [devices, setDevices] = useState<Device[]>([]);
  const [incidents, setIncidents] = useState<IncidentDetail[]>([]);
  const [trend, setTrend] = useState<TrendPoint[]>([]);
  const [networks, setNetworks] = useState<NetworkSummary[]>([]);
  const [decoys, setDecoys] = useState<Decoy[]>([]);
  const [refreshKey, setRefreshKey] = useState(0);
  const [authed, setAuthed] = useState(!!getToken());
  const [error, setError] = useState<string | null>(null);
  const connected = error === null;

  useEffect(() => {
    if (!authed) return;
    let cancelled = false;
    const load = async () => {
      try {
        const [summary, deviceData, incidentData, trendData, networkData, decoyData] = await Promise.all([
          api<DashboardData>("/api/dashboard"),
          api<Device[]>("/api/devices"),
          api<IncidentDetail[]>("/api/incidents"),
          api<TrendApi[]>("/api/events/trend?hours=24"),
        api<NetworkSummary[]>("/api/networks/summary"),
        api<Decoy[]>("/api/decoys"),
        ]);
        if (cancelled) return;
        setDashboard(summary);
        setDevices(deviceData);
        setIncidents(incidentData);
        setNetworks(networkData);
        setDecoys(decoyData);
        setTrend(trendData.map((p) => ({
          time: new Date(p.hour).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
          events: p.events,
          threats: p.threats,
        })));
        setError(null);
      } catch (e) {
        if (cancelled) return;
        if (e instanceof AuthError) { setAuthed(false); return; }
        setError(e instanceof Error ? e.message : "API unreachable");
      }
    };
    load();
    const timer = setInterval(load, 10000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [authed, refreshKey]);

  const refresh = () => setRefreshKey((k) => k + 1);
  const logout = () => { setToken(null); setAuthed(false); };

  if (!authed) return <Login onDone={() => setAuthed(true)} />;

  const topDevices = [...devices].sort((a, b) => b.risk_score - a.risk_score).slice(0, 5);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><ShieldAlert size={22} /></div>
          <div><strong>CYBER SENTINEL</strong><span>AI DEFENSE PLATFORM</span></div>
        </div>
        <nav>
          {navItems.map(({ label, icon: Icon }) => (
            <button key={label} className={active === label ? "active" : ""} onClick={() => setActive(label)}>
              <Icon size={17} /><span>{label}</span>
            </button>
          ))}
        </nav>
        <button className="settings"><Settings size={17} /><span>System Settings</span></button>
      </aside>

      <main>
        <header className="topbar">
          <div>
            <p>SECURITY OPERATIONS CENTER</p>
            <h1>{active}</h1>
          </div>
          <div className="top-actions">
            <div className={`status ${connected ? "" : "offline"}`}><i /> {connected ? "SYSTEM ONLINE" : "API ERROR"}</div>
            <button className="profile" title="Sign out" onClick={logout}><div>AD</div><span>Admin<br /><small>Security Operator</small></span><ChevronDown size={14} /></button>
          </div>
        </header>

        {active === "Overview" ? (
          <div className="content">
            <section className="stats-grid">
              <StatCard label="TOTAL NETWORKS" value={dashboard.totals.networks} detail="All registered" icon={NetworkIcon} />
              <StatCard label="CONNECTED DEVICES" value={dashboard.totals.devices} detail={`Across ${dashboard.totals.networks} networks`} tone="violet" icon={Radio} />
              <StatCard label="ACTIVE THREATS" value={dashboard.totals.active_incidents} detail="Requires attention" tone="red" icon={AlertTriangle} />
              <StatCard label="DECOY ASSETS" value={dashboard.totals.decoys} detail="Synthetic & isolated" tone="amber" icon={Crosshair} />
            </section>

            <section className="primary-grid">
              <article className="panel threat-chart">
                <div className="panel-head"><div><p>SECURITY ACTIVITY</p><h2>Threat detection trend</h2></div><span className={`live ${connected ? "" : "offline"}`}><i /> {connected ? "LIVE" : "OFFLINE"}</span></div>
                <div className="chart">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={trend}>
                      <defs>
                        <linearGradient id="threat" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#20b8cd" stopOpacity={0.35}/><stop offset="100%" stopColor="#20b8cd" stopOpacity={0}/></linearGradient>
                      </defs>
                      <CartesianGrid stroke="#1b2630" vertical={false}/>
                      <XAxis dataKey="time" stroke="#71808e" fontSize={11}/>
                      <YAxis stroke="#71808e" fontSize={11}/>
                      <Tooltip contentStyle={{background:"#111923",border:"1px solid #263440"}}/>
                      <Area type="monotone" dataKey="threats" stroke="#20b8cd" fill="url(#threat)" strokeWidth={2}/>
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </article>

              <article className="panel risk-panel">
                <div className="panel-head"><div><p>RISK POSTURE</p><h2>Global threat score</h2></div></div>
                <div className="score-ring">
                  <div className="ring"><strong>{dashboard.global_risk}</strong><span>/100</span></div>
                  <span className="score-label">{dashboard.global_risk_label}</span>
                </div>
                <div className="risk-bars">
                  {(["critical","high","medium","low"] as const).map((level) => (
                    <div key={level}><span className={`dot ${level}`} /><p>{level}</p><strong>{dashboard.risk_distribution[level]}</strong></div>
                  ))}
                </div>
              </article>
            </section>

            <section className="bottom-grid">
              <article className="panel incidents">
                <div className="panel-head"><div><p>REAL-TIME EVENTS</p><h2>Recent security incidents</h2></div><button onClick={() => setActive("Live Threats")}>View all</button></div>
                <div className="incident-list">
                  {(incidents.length ? incidents : dashboard.recent_incidents).slice(0, 5).map((incident) => (
                    <div className="incident" key={incident.id}>
                      <div className={`severity ${incident.severity}`}><ShieldAlert size={17}/></div>
                      <div><strong>{incident.title}</strong><span>{incident.category} · {incident.created_at ? parseUtc(incident.created_at).toLocaleTimeString([], {hour:"2-digit", minute:"2-digit"}) : "Just now"}</span></div>
                      <b className={incident.severity}>{incident.risk_score}</b>
                    </div>
                  ))}
                  {!incidents.length && !dashboard.recent_incidents.length && (
                    <div className="incident"><div className="severity high"><ShieldAlert size={17}/></div><div><strong>No recent incidents</strong><span>System is monitoring</span></div></div>
                  )}
                </div>
              </article>

              <article className="panel devices">
                <div className="panel-head"><div><p>ASSET MONITORING</p><h2>Highest risk devices</h2></div></div>
                <div className="device-list">
                  {topDevices.slice(0, 4).map((device) => (
                    <div key={device.id}><div className="device-icon"><Radio size={16}/></div><div><strong>{device.name}</strong><span>{device.ip_address} · {device.device_type}</span></div><div className="device-risk"><span style={{width:`${device.risk_score}%`}}/><b>{device.risk_score}</b></div></div>
                  ))}
                  {!topDevices.length && (
                    <div><div className="device-icon"><Radio size={16}/></div><div><strong>No devices registered</strong><span>Run the collector or POST /api/devices</span></div></div>
                  )}
                </div>
              </article>
            </section>
          </div>
        ) : active === "Networks" ? (
          <NetworksPage networks={networks} onChanged={refresh} />
        ) : active === "Devices" ? (
          <DevicesPage devices={devices} networks={networks} onChanged={refresh} />
        ) : active === "Live Threats" ? (
          <ThreatsPage incidents={incidents} onChanged={refresh} />
        ) : active === "Anomaly AI" ? (
          <AnomalyPage onChanged={refresh} />
        ) : active === "Lateral Movement" ? (
          <LateralPage onChanged={refresh} />
        ) : active === "Anti-Honeypot" ? (
          <RoguePage onChanged={refresh} />
        ) : active === "Honeypots" ? (
          <HoneypotsPage decoys={decoys} networks={networks} incidents={incidents} onChanged={refresh} />
        ) : (
          <div className="content module-content">
            <article className="panel module-panel">
              <div className="module-hero">
                <div className="module-icon">{(() => { const item = navItems.find(n => n.label === active)!; const Icon = item.icon; return <Icon size={30}/>; })()}</div>
                <div><p>CYBER SENTINEL MODULE</p><h2>{active}</h2><span>Not built yet. This page will show real data once the module is implemented.</span></div>
              </div>
              <div className="module-metrics">
                <div><p>API STATUS</p><strong className={connected ? "good" : ""}>{connected ? "CONNECTED" : "ERROR"}</strong></div>
                <div><p>EVENTS (24H)</p><strong>{dashboard.events_24h}</strong></div>
                <div><p>ACTIVE INCIDENTS</p><strong>{dashboard.totals.active_incidents}</strong></div>
                <div><p>DEVICES</p><strong>{dashboard.totals.devices}</strong></div>
              </div>
            </article>
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
