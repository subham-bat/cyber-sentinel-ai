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
import type { DashboardData, Device, Incident } from "./types";

const fallback: DashboardData = {
  totals: { networks: 5, devices: 20, active_incidents: 3, decoys: 3 },
  risk_distribution: { critical: 1, high: 2, medium: 1, low: 0 },
  recent_incidents: [],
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

const trend = [
  { time: "00:00", threats: 12, prevented: 8 },
  { time: "04:00", threats: 18, prevented: 14 },
  { time: "08:00", threats: 11, prevented: 9 },
  { time: "12:00", threats: 31, prevented: 24 },
  { time: "16:00", threats: 22, prevented: 19 },
  { time: "20:00", threats: 35, prevented: 31 },
  { time: "Now", threats: 26, prevented: 23 },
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

function App() {
  const [active, setActive] = useState("Overview");
  const [dashboard, setDashboard] = useState<DashboardData>(fallback);
  const [devices, setDevices] = useState<Device[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    Promise.all([
      fetch("/api/dashboard").then((r) => r.ok ? r.json() : fallback),
      fetch("/api/devices").then((r) => r.ok ? r.json() : []),
      fetch("/api/incidents").then((r) => r.ok ? r.json() : []),
    ]).then(([summary, deviceData, incidentData]) => {
      setDashboard(summary);
      setDevices(deviceData);
      setIncidents(incidentData);
      setConnected(true);
    }).catch(() => setConnected(false));
  }, []);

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
            <div className={`status ${connected ? "" : "offline"}`}><i /> {connected ? "SYSTEM ONLINE" : "DEMO MODE"}</div>
            <button className="profile"><div>AD</div><span>Admin<br /><small>Security Operator</small></span><ChevronDown size={14} /></button>
          </div>
        </header>

        {active === "Overview" ? (
          <div className="content">
            <section className="stats-grid">
              <StatCard label="TOTAL NETWORKS" value={dashboard.totals.networks} detail="All registered" icon={NetworkIcon} />
              <StatCard label="CONNECTED DEVICES" value={dashboard.totals.devices} detail="Across 5 networks" tone="violet" icon={Radio} />
              <StatCard label="ACTIVE THREATs" value={dashboard.totals.active_incidents} detail="Requires attention" tone="red" icon={AlertTriangle} />
              <StatCard label="DECOY ASSETS" value={dashboard.totals.decoys} detail="Synthetic & isolated" tone="amber" icon={Crosshair} />
            </section>

            <section className="primary-grid">
              <article className="panel threat-chart">
                <div className="panel-head"><div><p>SECURITY ACTIVITY</p><h2>Threat detection trend</h2></div><span className="live"><i /> LIVE</span></div>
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
                  <div className="ring"><strong>72</strong><span>/100</span></div>
                  <span className="score-label">ELEVATED</span>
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
                      <div><strong>{incident.title}</strong><span>{incident.category} · {incident.created_at ? new Date(incident.created_at).toLocaleTimeString([], {hour:"2-digit", minute:"2-digit"}) : "Just now"}</span></div>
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
                  {!topDevices.length && ["LAB-LAPTOP-04","EDGE-SERVER-12","IOT-CAMERA-08","PROD-PC-21"].map((name, i) => (
                    <div key={name}><div className="device-icon"><Radio size={16}/></div><div><strong>{name}</strong><span>10.20.0.{10+i} · {i === 2 ? "IoT Device" : "Endpoint"}</span></div><div className="device-risk"><span style={{width:`${92-i*14}%`}}/><b>{92-i*14}</b></div></div>
                  ))}
                </div>
              </article>
            </section>
          </div>
        ) : (
          <div className="content module-content">
            <article className="panel module-panel">
              <div className="module-hero">
                <div className="module-icon">{(() => { const item = navItems.find(n => n.label === active)!; const Icon = item.icon; return <Icon size={30}/>; })()}</div>
                <div><p>CYBER SENTINEL MODULE</p><h2>{active}</h2><span>Operational console and policy controls</span></div>
                <button>Configure module</button>
              </div>
              <div className="module-metrics">
                <div><p>STATUS</p><strong className="good">OPERATIONAL</strong></div>
                <div><p>EVENTS TODAY</p><strong>{Math.max(12, dashboard.totals.active_incidents * 7)}</strong></div>
                <div><p>POLICY MODE</p><strong>MONITOR</strong></div>
                <div><p>LAST CHECK</p><strong>NOW</strong></div>
              </div>
            </article>
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
