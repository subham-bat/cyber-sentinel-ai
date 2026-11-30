import { useEffect, useState } from "react";
import { apiSend } from "../api";
import type { IncidentDetail, IncidentStatus } from "../types";
import { parseUtc, timeAgo } from "../time";

type Filter = "active" | "contained" | "closed" | "all";

const FILTERS: { key: Filter; label: string }[] = [
  { key: "active", label: "Active" },
  { key: "contained", label: "Contained" },
  { key: "closed", label: "Closed" },
  { key: "all", label: "All" },
];

const matches = (i: IncidentDetail, f: Filter) =>
  f === "all" || (f === "active" ? i.status === "open" || i.status === "investigating" : i.status === f);

const APPROVABLE = ["Anomaly", "Lateral Movement", "Rogue Infrastructure"];
const HIDDEN_EVIDENCE = new Set(["flow_ids", "service_id"]);

const flowsText = (v: unknown) =>
  (v as { peer: string; port: number; service: string; direction: string }[])
    .map((f) => `${f.direction === "inbound" ? "from" : "to"} ${f.peer}:${f.port} (${f.service})`)
    .join("\n");

const evidenceText = (k: string, v: unknown) =>
  k === "features" ? featureText(v) : k === "flows" ? flowsText(v) : k === "signals" && Array.isArray(v) ? v.join("\n")
    : typeof v === "object" ? JSON.stringify(v) : String(v);

const featureText = (v: unknown) =>
  Object.entries(v as Record<string, { value: number; typical: number; normal_max: number; ratio: number }>)
    .map(([name, f]) => `${name}: ${f.value} (normal peak ${f.normal_max}, ${f.ratio}x)`)
    .join("\n");

export default function ThreatsPage({ incidents, onChanged }: { incidents: IncidentDetail[]; onChanged: () => void }) {
  const [filter, setFilter] = useState<Filter>("active");
  const [severity, setSeverity] = useState("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const rows = incidents.filter((i) => matches(i, filter) && (severity === "all" || i.severity === severity));
  const selected = incidents.find((i) => i.id === selectedId) ?? null;

  // Keep a valid selection as the list changes.
  useEffect(() => {
    if (!rows.some((r) => r.id === selectedId)) setSelectedId(rows[0]?.id ?? null);
  }, [rows.map((r) => r.id).join(","), filter, severity]);

  const setStatus = async (incident: IncidentDetail, status: IncidentStatus, confirmText?: string) => {
    if (confirmText && !window.confirm(confirmText)) return;
    setBusy(true);
    setError(null);
    try {
      await apiSend("POST", `/api/incidents/${incident.id}/status`, { status });
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Update failed");
    } finally {
      setBusy(false);
    }
  };

  const markNormal = async (incident: IncidentDetail) => {
    const anomaly = incident.category === "Anomaly";
    const text = anomaly
      ? "Mark this behavior as normal for the device?\n\nThe incident is closed and the Anomaly AI will learn this pattern as ordinary."
      : "Approve this as expected?\n\nThe incident is closed and what it describes is added to the normal baseline, so it will not alert again.";
    if (!window.confirm(text)) return;
    setBusy(true);
    setError(null);
    try {
      await apiSend("POST", `/api/incidents/${incident.id}/${anomaly ? "mark-normal" : "approve"}`, {});
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Update failed");
    } finally {
      setBusy(false);
    }
  };

  const count = (f: Filter) => incidents.filter((i) => matches(i, f)).length;

  return (
    <div className="content">
      <section className="page-summary">
        <div><p>ACTIVE THREATS</p><strong>{count("active")}</strong></div>
        <div><p>CRITICAL / HIGH (ACTIVE)</p><strong>{incidents.filter((i) => matches(i, "active") && (i.severity === "critical" || i.severity === "high")).length}</strong></div>
        <div><p>CONTAINED</p><strong>{count("contained")}</strong></div>
        <div><p>CLOSED</p><strong>{count("closed")}</strong></div>
      </section>

      <div className="threat-layout">
        <article className="panel table-panel">
          <div className="filters">
            {FILTERS.map((f) => (
              <button key={f.key} className={`chip ${filter === f.key ? "on" : ""}`} onClick={() => setFilter(f.key)}>
                {f.label} <small>{count(f.key)}</small>
              </button>
            ))}
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="threat-list">
            {rows.map((i) => (
              <button key={i.id} className={`threat-row ${i.id === selectedId ? "sel" : ""}`} onClick={() => setSelectedId(i.id)}>
                <span className={`sev-bar ${i.severity}`} />
                <span className="threat-main">
                  <strong>{i.title}</strong>
                  <small>{i.device_name ?? "No device"} · {i.network_name ?? "No network"} · {timeAgo(i.created_at)}</small>
                </span>
                <b className={`pill ${i.status === "closed" ? "" : i.status === "contained" ? "healthy" : "warning"}`}>{i.status}</b>
                <b className={`risk-num ${i.severity === "critical" || i.severity === "high" ? "bad" : "warn"}`}>{i.risk_score}</b>
              </button>
            ))}
            {!rows.length && (
              <div className="empty-cell">{incidents.length ? "No incidents match these filters." : "No incidents yet. Detections will appear here."}</div>
            )}
          </div>
        </article>

        <article className="panel detail-panel">
          {!selected ? (
            <div className="empty-cell">Select an incident to see why it was raised.</div>
          ) : (
            <>
              <header>
                <div>
                  <p>{selected.category.toUpperCase()}{selected.mitre_technique ? ` · MITRE ${selected.mitre_technique}` : ""}</p>
                  <h2>{selected.title}</h2>
                </div>
                <div className={`score-badge ${selected.severity}`}><strong>{selected.risk_score}</strong><span>{selected.severity}</span></div>
              </header>

              <dl className="facts">
                <div><dt>Status</dt><dd>{selected.status}</dd></div>
                <div><dt>Raised</dt><dd>{parseUtc(selected.created_at).toLocaleString()}</dd></div>
                <div><dt>Network</dt><dd>{selected.network_name ?? "-"}</dd></div>
                <div><dt>Device</dt><dd>{selected.device_name ? `${selected.device_name} (${selected.device_ip})` : "-"}</dd></div>
                <div><dt>Device state</dt><dd>{selected.device_status ?? "-"}</dd></div>
              </dl>

              <h3>Why it was flagged</h3>
              <ul className="factor-list">
                {selected.factors.map((f) => <li key={f}>{f}</li>)}
              </ul>

              <h3>Evidence</h3>
              {Object.keys(selected.evidence).length ? (
                <table className="evidence">
                  <tbody>
                    {Object.entries(selected.evidence).filter(([k]) => !HIDDEN_EVIDENCE.has(k)).map(([k, v]) => (
                      <tr key={k}><td>{k}</td><td className="mono">{evidenceText(k, v)}</td></tr>
                    ))}
                  </tbody>
                </table>
              ) : <p className="muted">No extra evidence was attached.</p>}

              <div className="action-row">
                {selected.status === "open" && (
                  <button disabled={busy} onClick={() => setStatus(selected, "investigating")}>Start investigation</button>
                )}
                {(selected.status === "open" || selected.status === "investigating") && (
                  <>
                    <button className="danger" disabled={busy} onClick={() => setStatus(selected, "contained",
                      `Contain this incident and mark ${selected.device_name ?? "its device"} as quarantined?\n\nThis is recorded in Cyber Sentinel only. It does not block the device on your network.`)}>
                      Contain device
                    </button>
                    <button disabled={busy} onClick={() => setStatus(selected, "closed", "Close this incident as resolved?")}>Close as resolved</button>
                  </>
                )}
                {selected.status === "contained" && (
                  <button disabled={busy} onClick={() => setStatus(selected, "closed", "Release the device and close this incident?")}>Release and close</button>
                )}
                {APPROVABLE.includes(selected.category) && (selected.status === "open" || selected.status === "investigating") && (
                  <button disabled={busy} onClick={() => markNormal(selected)}>Mark as normal</button>
                )}
                {(selected.status === "contained" || selected.status === "closed") && (
                  <button disabled={busy} onClick={() => setStatus(selected, "investigating")}>Reopen</button>
                )}
              </div>
              {error && <span className="login-error">{error}</span>}
              <p className="muted fine">Containment is a status change recorded here. Real blocking is added in a later step, behind an approval.</p>
            </>
          )}
        </article>
      </div>
    </div>
  );
}
