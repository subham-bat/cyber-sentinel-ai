import { useState } from "react";
import { apiSend } from "../api";
import type { Decoy, IncidentDetail, NetworkSummary } from "../types";
import { timeAgo } from "../time";

const ASSET_TYPES = ["Fake file", "Fake database", "Fake credentials", "Fake API keys", "Fake login portal", "Fake network service"];
const KIND_LABEL = { read: "opened", modified: "modified", deleted: "deleted" } as const;

export default function HoneypotsPage({ decoys, networks, incidents, onChanged }: {
  decoys: Decoy[]; networks: NetworkSummary[]; incidents: IncidentDetail[]; onChanged: () => void;
}) {
  const [name, setName] = useState("");
  const [assetType, setAssetType] = useState(ASSET_TYPES[0]);
  const [networkId, setNetworkId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    } finally {
      setBusy(false);
    }
  };

  const add = () => run(async () => {
    await apiSend("POST", "/api/decoys", { network_id: networkId || networks[0]?.id, name: name.trim(), asset_type: assetType });
    setName("");
  });
  const rearm = (d: Decoy) => run(() => apiSend("POST", `/api/decoys/${d.id}/rearm`, {}));
  const remove = (d: Decoy) => {
    if (!window.confirm(`Remove the decoy record "${d.name}"?\n\nIts past incidents are kept.`)) return;
    return run(() => apiSend("DELETE", `/api/decoys/${d.id}`));
  };
  const testTrigger = (d: Decoy) => {
    if (!window.confirm(`Send a simulated trigger for ${d.name}?\n\nThis creates a real critical incident marked "simulated".`)) return;
    return run(() => apiSend("POST", `/api/decoys/${d.id}/access`, { kind: "read", user: "operator", process: "dashboard test", simulated: true }));
  };

  const triggered = decoys.filter((d) => d.status !== "active");
  const activity = incidents.filter((i) => i.category === "Deception").slice(0, 8);

  return (
    <div className="content">
      <section className="page-summary">
        <div><p>DECOY ASSETS</p><strong>{decoys.length}</strong></div>
        <div><p>ARMED</p><strong>{decoys.length - triggered.length}</strong></div>
        <div><p>TRIGGERED / TAMPERED</p><strong className={triggered.length ? "bad" : ""}>{triggered.length}</strong></div>
        <div><p>TOTAL TOUCHES</p><strong>{decoys.reduce((n, d) => n + d.access_count, 0)}</strong></div>
      </section>

      <article className="panel notice">
        <strong>How decoys work.</strong> The collector plants synthetic bait files and watches them. Nothing in them is real, and no
        legitimate user has a reason to open them, so any touch is suspicious. Opening a file needs the collector to run as
        Administrator (it reads the Windows audit log, which also shows <em>which program and which account</em>). Changes and
        deletions are caught either way, and a clean copy is restored automatically.
      </article>

      <article className="panel table-panel">
        {error && <span className="login-error">{error}</span>}
        <div className="table-scroll">
          <table>
            <thead>
              <tr><th>Decoy</th><th>Type</th><th>Where</th><th>Status</th><th>Touches</th><th>Last touched</th><th></th></tr>
            </thead>
            <tbody>
              {decoys.map((d) => (
                <tr key={d.id}>
                  <td><strong>{d.name}</strong></td>
                  <td>{d.asset_type}</td>
                  <td>
                    <span>{d.network_name ?? "?"}{d.device_name ? ` · ${d.device_name}` : ""}</span>
                    {d.location && <small className="mono path" title={d.location}>{d.location}</small>}
                  </td>
                  <td><b className={`pill ${d.status === "active" ? "healthy" : "critical"}`}>{d.status}</b></td>
                  <td className="mono">{d.access_count}</td>
                  <td>
                    {d.last_accessed_at ? (
                      <span>{d.last_access_kind ? KIND_LABEL[d.last_access_kind] : "touched"} {timeAgo(d.last_accessed_at)}
                        {d.last_accessed_by && <small className="mono path">{d.last_accessed_by}</small>}</span>
                    ) : <span className="muted">never</span>}
                  </td>
                  <td className="actions">
                    {d.status !== "active" && <button disabled={busy} onClick={() => rearm(d)}>Rearm</button>}
                    <button disabled={busy} onClick={() => testTrigger(d)}>Test trigger</button>
                    {!d.location && <button disabled={busy} onClick={() => remove(d)}>Remove</button>}
                  </td>
                </tr>
              ))}
              {!decoys.length && (
                <tr><td colSpan={7} className="empty-cell">No decoys yet. Start the collector to plant the bait files, or add one below.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </article>

      <div className="two-col">
        <article className="panel form-panel">
          <div className="panel-head"><div><p>MANUAL</p><h2>Add a decoy record</h2></div></div>
          <div className="form-row" onKeyDown={(e) => { if (e.key === "Enter" && name.trim()) add(); }}>
            <input placeholder="Name (e.g. Finance_Portal)" value={name} onChange={(e) => setName(e.target.value)} />
            <select value={assetType} onChange={(e) => setAssetType(e.target.value)}>
              {ASSET_TYPES.map((t) => <option key={t}>{t}</option>)}
            </select>
            <select value={networkId} onChange={(e) => setNetworkId(e.target.value)}>
              {networks.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
            </select>
            <button disabled={busy || !name.trim() || !networks.length} onClick={add}>Add decoy</button>
          </div>
          <p className="muted fine">Manual decoys are records only (for example a planned fake portal). They fire through the API or the Test trigger button.</p>
        </article>

        <article className="panel table-panel">
          <div className="panel-head pad"><div><p>RECENT ACTIVITY</p><h2>Decoy touches</h2></div></div>
          <div className="activity">
            {activity.map((i) => {
              const ev = i.evidence as { count?: number; processes?: string[]; users?: string[]; simulated?: boolean };
              return (
                <div key={i.id} className="activity-row">
                  <span className={`sev-bar ${i.severity}`} />
                  <span className="threat-main">
                    <strong>{i.title}</strong>
                    <small>
                      {(ev.processes?.[0] ?? "unknown process").split("\\").pop()}{ev.users?.[0] ? ` · ${ev.users[0]}` : ""}
                      {ev.count && ev.count > 1 ? ` · ${ev.count} touches` : ""} · {timeAgo(i.created_at)}
                    </small>
                  </span>
                  {ev.simulated && <b className="pill untrusted">simulated</b>}
                  <b className="risk-num bad">{i.risk_score}</b>
                </div>
              );
            })}
            {!activity.length && <div className="empty-cell">No decoy has been touched.</div>}
          </div>
        </article>
      </div>
    </div>
  );
}
