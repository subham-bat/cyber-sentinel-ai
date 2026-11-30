import { Fragment, useEffect, useState } from "react";
import { api, apiSend } from "../api";
import LearningBanner from "../components/LearningBanner";
import type { ServiceRec } from "../types";
import { timeAgo } from "../time";

type Filter = "review" | "normal" | "all";

const CERT_TEXT = { self_signed: "self-signed certificate", expired: "expired certificate", untrusted_issuer: "unknown certificate issuer" } as const;
const STATUS_PILL = { suspicious: "critical", unverified: "warning", approved: "healthy", baseline: "healthy" } as const;
const STATUS_TEXT = { suspicious: "suspicious", unverified: "unverified", approved: "approved", baseline: "learned" } as const;

export default function RoguePage({ onChanged }: { onChanged: () => void }) {
  const [rows, setRows] = useState<ServiceRec[]>([]);
  const [filter, setFilter] = useState<Filter>("review");
  const [showSim, setShowSim] = useState(true);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const data = await api<ServiceRec[]>("/api/services");
        if (alive) setRows(data);
      } catch { /* ignore, retried */ }
    };
    load();
    const id = setInterval(load, 8000);
    return () => { alive = false; clearInterval(id); };
  }, [tick]);

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      setTick((t) => t + 1);
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    } finally {
      setBusy(false);
    }
  };
  const approve = (s: ServiceRec) => run(() => apiSend("POST", `/api/services/${s.id}/approve`, {}));
  const forget = (s: ServiceRec) => {
    if (!window.confirm(`Forget ${s.device_name}:${s.port}?\n\nIf it is seen again after learning it will be judged as new.`)) return;
    return run(() => apiSend("DELETE", `/api/services/${s.id}`));
  };

  const visible = rows.filter((s) => showSim || !s.simulated);
  const review = visible.filter((s) => s.status === "suspicious" || s.status === "unverified");
  const list = filter === "review" ? review : filter === "normal" ? visible.filter((s) => s.status === "baseline" || s.status === "approved") : visible;
  const suspicious = visible.filter((s) => s.status === "suspicious").length;

  return (
    <div className="content">
      <section className="page-summary">
        <div><p>SERVICES KNOWN</p><strong>{visible.length}</strong></div>
        <div><p>SUSPICIOUS</p><strong className={suspicious ? "bad" : ""}>{suspicious}</strong></div>
        <div><p>UNVERIFIED</p><strong>{visible.filter((s) => s.status === "unverified").length}</strong></div>
        <div><p>APPROVED / LEARNED</p><strong>{visible.filter((s) => s.status === "approved" || s.status === "baseline").length}</strong></div>
      </section>

      <LearningBanner what="services" onChanged={onChanged} />

      <article className="panel notice">
        <strong>How rogue servers are found.</strong> Attackers can set up fake servers, fake login pages or unknown services inside
        a network. The collector lists what this computer offers (and which program runs it) and checks what other devices on the
        LAN offer: open ports, whether a web page asks for a password, and certificate problems. <em>New does not mean malicious.</em>{" "}
        A service is called suspicious only when at least two different kinds of evidence agree (for example a device you never
        approved, plus a login page, plus a self-signed certificate). One sign alone stays &quot;unverified&quot; and creates no incident.
        Click a row to see every sign and its points.
      </article>

      <article className="panel table-panel">
        <div className="filters pad">
          {([["review", "Needs review", review.length], ["normal", "Normal", visible.length - review.length], ["all", "All", visible.length]] as const).map(([key, label, n]) => (
            <button key={key} className={`chip ${filter === key ? "on" : ""}`} onClick={() => setFilter(key)}>{label}<small>{n}</small></button>
          ))}
          <label className="check"><input type="checkbox" checked={showSim} onChange={(e) => setShowSim(e.target.checked)} /> show simulated tests</label>
        </div>
        {error && <span className="login-error">{error}</span>}
        <div className="table-scroll">
          <table>
            <thead><tr><th>Device</th><th>Service</th><th>Evidence</th><th>Status</th><th>Risk</th><th>Last seen</th><th></th></tr></thead>
            <tbody>
              {list.map((s) => {
                const expanded = open === s.id;
                return (
                  <Fragment key={s.id}>
                    <tr className="clickable" onClick={() => setOpen(expanded ? null : s.id)}>
                      <td>
                        <strong>{s.device_name}</strong>
                        {s.simulated && <b className="pill untrusted">simulated</b>}
                        <small className="mono path">{s.device_ip}{s.device_trusted === false ? " · not approved" : ""}</small>
                      </td>
                      <td>{s.service}<small className="mono path">port {s.port} · {s.source === "listen" ? "offered by the device itself" : "found by probing"}</small></td>
                      <td>
                        {s.process && <span className="mono">{s.process}</span>}
                        {s.title && <small className="path">page title: {s.title}</small>}
                        {s.has_login_form && <b className="pill warning">asks for password</b>}
                        {s.cert_problem && <b className="pill warning">{CERT_TEXT[s.cert_problem]}</b>}
                        {!s.process && !s.title && !s.has_login_form && !s.cert_problem && <span className="muted">no details</span>}
                      </td>
                      <td><b className={`pill ${STATUS_PILL[s.status]}`}>{STATUS_TEXT[s.status]}</b></td>
                      <td className="mono">{s.status === "baseline" || s.status === "approved" ? "–" : s.score}</td>
                      <td>{timeAgo(s.last_seen)}</td>
                      <td className="actions" onClick={(e) => e.stopPropagation()}>
                        {(s.status === "suspicious" || s.status === "unverified") && <button disabled={busy} onClick={() => approve(s)}>Approve</button>}
                        <button disabled={busy} onClick={() => forget(s)}>Forget</button>
                      </td>
                    </tr>
                    {expanded && (
                      <tr className="why-row">
                        <td colSpan={7}>
                          {s.signals.length ? (
                            <>
                              <ul className="factor-list">
                                {s.signals.map((sig, i) => <li key={i}><b>+{sig.points}</b> {sig.text}</li>)}
                              </ul>
                              {s.note && <p className="muted fine">{s.note}</p>}
                            </>
                          ) : <span className="muted">Seen while the network was learning, so it counts as normal.{s.process_path ? ` Program: ${s.process_path}` : ""}</span>}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
              {!list.length && <tr><td colSpan={7} className="empty-cell">{filter === "review" ? "No service needs review." : "No services seen yet. Start the collector."}</td></tr>}
            </tbody>
          </table>
        </div>
      </article>
    </div>
  );
}
