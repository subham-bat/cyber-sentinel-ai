import { useMemo, useState } from "react";
import { apiSend } from "../api";
import type { Device, NetworkSummary } from "../types";
import { timeAgo } from "../time";

const TYPES = ["Laptop", "Desktop", "Server", "Mobile", "IoT Device", "Router", "Collector host", "LAN device", "Unknown"];

export default function DevicesPage({ devices, networks, onChanged }: {
  devices: Device[]; networks: NetworkSummary[]; onChanged: () => void;
}) {
  const [networkId, setNetworkId] = useState("all");
  const [query, setQuery] = useState("");
  const [untrustedOnly, setUntrustedOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const networkName = useMemo(() => Object.fromEntries(networks.map((n) => [n.id, n.name])), [networks]);

  const rows = devices.filter((d) => {
    if (networkId !== "all" && d.network_id !== networkId) return false;
    if (untrustedOnly && d.is_trusted) return false;
    const q = query.trim().toLowerCase();
    return !q || [d.name, d.ip_address, d.mac_address, d.device_type].some((v) => v.toLowerCase().includes(q));
  });

  const patch = async (device: Device, body: Record<string, unknown>) => {
    setError(null);
    try {
      await apiSend("PATCH", `/api/devices/${device.id}`, body);
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Update failed");
    }
  };

  const rename = (device: Device) => {
    const next = window.prompt("New device name", device.name);
    if (next && next.trim() && next.trim() !== device.name) patch(device, { name: next.trim() });
  };

  return (
    <div className="content">
      <section className="page-summary">
        <div><p>DEVICES</p><strong>{devices.length}</strong></div>
        <div><p>ONLINE NOW</p><strong>{devices.filter((d) => d.online).length}</strong></div>
        <div><p>UNTRUSTED</p><strong>{devices.filter((d) => !d.is_trusted).length}</strong></div>
        <div><p>SUSPICIOUS / QUARANTINED</p><strong>{devices.filter((d) => d.status === "suspicious" || d.status === "quarantined").length}</strong></div>
      </section>

      <article className="panel table-panel">
        <div className="filters">
          <select value={networkId} onChange={(e) => setNetworkId(e.target.value)}>
            <option value="all">All networks</option>
            {networks.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
          </select>
          <input placeholder="Search name, IP, MAC or type" value={query} onChange={(e) => setQuery(e.target.value)} />
          <label><input type="checkbox" checked={untrustedOnly} onChange={(e) => setUntrustedOnly(e.target.checked)} /> Untrusted only</label>
        </div>
        {error && <span className="login-error">{error}</span>}
        <div className="table-scroll">
          <table>
            <thead>
              <tr><th></th><th>Name</th><th>IP</th><th>MAC</th><th>Type</th><th>Network</th><th>Status</th><th>Risk</th><th>Last seen</th><th></th></tr>
            </thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.id}>
                  <td><i className={`presence ${d.online ? "on" : ""}`} title={d.online ? "Online" : "Offline"} /></td>
                  <td><strong>{d.name}</strong></td>
                  <td className="mono">{d.ip_address}</td>
                  <td className="mono">{d.mac_address}</td>
                  <td>
                    <select value={TYPES.includes(d.device_type) ? d.device_type : "Unknown"} onChange={(e) => patch(d, { device_type: e.target.value })}>
                      {TYPES.map((t) => <option key={t}>{t}</option>)}
                    </select>
                  </td>
                  <td>{networkName[d.network_id] ?? "?"}</td>
                  <td>
                    <b className={`pill ${d.status}`}>{d.status}</b>
                    {!d.is_trusted && <b className="pill untrusted">untrusted</b>}
                  </td>
                  <td><b className={`risk-num ${d.risk_score >= 65 ? "bad" : d.risk_score >= 40 ? "warn" : ""}`}>{d.risk_score}</b></td>
                  <td>{timeAgo(d.last_seen)}</td>
                  <td className="actions">
                    {!d.is_trusted && <button onClick={() => patch(d, { is_trusted: true })}>Trust</button>}
                    <button onClick={() => rename(d)}>Rename</button>
                  </td>
                </tr>
              ))}
              {!rows.length && (
                <tr><td colSpan={10} className="empty-cell">{devices.length ? "No devices match the filters." : "No devices yet. Start the collector to discover them."}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </article>
    </div>
  );
}
