import { useState } from "react";
import { apiSend } from "../api";
import type { NetworkSummary } from "../types";
import { timeAgo } from "../time";

const ENVIRONMENTS = ["office", "home", "enterprise", "laboratory", "iot"];

export default function NetworksPage({ networks, onChanged }: { networks: NetworkSummary[]; onChanged: () => void }) {
  const [name, setName] = useState("");
  const [cidr, setCidr] = useState("");
  const [environment, setEnvironment] = useState("office");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const add = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiSend("POST", "/api/networks", { name: name.trim(), cidr: cidr.trim(), environment });
      setName("");
      setCidr("");
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not add network");
    } finally {
      setBusy(false);
    }
  };

  const totalDevices = networks.reduce((n, x) => n + x.device_count, 0);
  const totalOnline = networks.reduce((n, x) => n + x.online_devices, 0);

  return (
    <div className="content">
      <section className="page-summary">
        <div><p>NETWORKS</p><strong>{networks.length}</strong></div>
        <div><p>DEVICES</p><strong>{totalDevices}</strong></div>
        <div><p>ONLINE NOW</p><strong>{totalOnline}</strong></div>
        <div><p>NEED ATTENTION</p><strong>{networks.filter((n) => n.status !== "healthy").length}</strong></div>
      </section>

      <section className="network-grid">
        {networks.map((n) => (
          <article className={`panel network-card ${n.status}`} key={n.id}>
            <header>
              <div><h2>{n.name}</h2><span>{n.cidr} · {n.environment}</span></div>
              <b className={`pill ${n.status}`}>{n.status.toUpperCase()}</b>
            </header>
            <dl>
              <div><dt>Devices</dt><dd>{n.device_count}</dd></div>
              <div><dt>Online</dt><dd>{n.online_devices}</dd></div>
              <div><dt>Untrusted</dt><dd className={n.untrusted_devices ? "warn" : ""}>{n.untrusted_devices}</dd></div>
              <div><dt>Active threats</dt><dd className={n.active_incidents ? "bad" : ""}>{n.active_incidents}</dd></div>
              <div><dt>Highest risk</dt><dd>{n.max_risk}</dd></div>
              <div><dt>Last seen</dt><dd>{timeAgo(n.last_seen)}</dd></div>
            </dl>
          </article>
        ))}
        {!networks.length && (
          <article className="panel empty-note">
            <strong>No networks registered</strong>
            <span>Start the collector or add a network below.</span>
          </article>
        )}
      </section>

      <article className="panel form-panel">
        <div className="panel-head"><div><p>REGISTER</p><h2>Add a network</h2></div></div>
        <div className="form-row" onKeyDown={(e) => { if (e.key === "Enter" && name && cidr) add(); }}>
          <input placeholder="Name (e.g. Office)" value={name} onChange={(e) => setName(e.target.value)} />
          <input placeholder="CIDR (e.g. 192.168.1.0/24)" value={cidr} onChange={(e) => setCidr(e.target.value)} />
          <select value={environment} onChange={(e) => setEnvironment(e.target.value)}>
            {ENVIRONMENTS.map((env) => <option key={env}>{env}</option>)}
          </select>
          <button disabled={busy || name.trim().length < 2 || !cidr.trim()} onClick={add}>{busy ? "Adding..." : "Add network"}</button>
        </div>
        {error && <span className="login-error">{error}</span>}
      </article>
    </div>
  );
}
