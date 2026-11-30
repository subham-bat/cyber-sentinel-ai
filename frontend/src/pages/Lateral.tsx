import { Fragment, useEffect, useMemo, useState } from "react";
import { api, apiSend } from "../api";
import LearningBanner from "../components/LearningBanner";
import type { Flow } from "../types";
import { timeAgo } from "../time";

type Filter = "review" | "learned" | "all";

type Node = { id: string; label: string; host: boolean; flagged: boolean; x: number; y: number };

const W = 640, H = 330;

function layout(flows: Flow[]): { nodes: Node[]; edges: { from: Node; to: Node; flow: Flow }[] } {
  const hosts = new Map<string, string>();
  const peers = new Map<string, { label: string; flagged: boolean }>();
  for (const f of flows) {
    hosts.set(f.device_id, f.device_name ?? f.device_ip ?? "this computer");
    const cur = peers.get(f.peer_ip);
    const flagged = (cur?.flagged ?? false) || (f.status === "new" && f.score >= 40);
    peers.set(f.peer_ip, { label: f.peer_name ?? f.peer_ip, flagged });
  }
  const nodes: Node[] = [];
  const hostList = [...hosts.entries()];
  hostList.forEach(([id, label], i) => {
    const angle = (i / Math.max(hostList.length, 1)) * Math.PI * 2;
    const spread = hostList.length > 1 ? 40 : 0;
    nodes.push({ id: `h:${id}`, label, host: true, flagged: false, x: W / 2 + Math.cos(angle) * spread, y: H / 2 + Math.sin(angle) * spread });
  });
  const peerList = [...peers.entries()];
  peerList.forEach(([ip, p], i) => {
    const angle = (i / Math.max(peerList.length, 1)) * Math.PI * 2 - Math.PI / 2;
    nodes.push({ id: `p:${ip}`, label: p.label, host: false, flagged: p.flagged, x: W / 2 + Math.cos(angle) * 235, y: H / 2 + Math.sin(angle) * 120 });
  });
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const edges = flows.map((f) => {
    const host = byId.get(`h:${f.device_id}`)!;
    const peer = byId.get(`p:${f.peer_ip}`)!;
    return f.direction === "outbound" ? { from: host, to: peer, flow: f } : { from: peer, to: host, flow: f };
  });
  return { nodes, edges };
}

const edgeColor = (f: Flow) =>
  f.simulated ? "#d9b366" : f.status === "new" ? (f.score >= 40 ? "#e8757f" : "#d9b366") : f.status === "trusted" ? "#58ae92" : "#3b5560";

function Graph({ flows }: { flows: Flow[] }) {
  const { nodes, edges } = useMemo(() => layout(flows), [flows]);
  if (!flows.length) return <div className="empty-cell">No connections to other devices have been seen yet.</div>;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="flow-graph" role="img" aria-label="Connections between devices">
      <defs>
        {["#e8757f", "#d9b366", "#58ae92", "#3b5560"].map((c) => (
          <marker key={c} id={`arrow${c.slice(1)}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" fill={c} />
          </marker>
        ))}
      </defs>
      {edges.map(({ from, to, flow }) => {
        const color = edgeColor(flow);
        const dx = to.x - from.x, dy = to.y - from.y, len = Math.hypot(dx, dy) || 1;
        const x2 = to.x - (dx / len) * 20, y2 = to.y - (dy / len) * 20;
        return (
          <g key={flow.id}>
            <line x1={from.x} y1={from.y} x2={x2} y2={y2} stroke={color} strokeWidth={flow.status === "new" ? 2.4 : 1.4}
              strokeDasharray={flow.simulated ? "5 4" : undefined} markerEnd={`url(#arrow${color.slice(1)})`} opacity={0.9}>
              <title>{`${flow.service} (${flow.port}) ${flow.direction}`}</title>
            </line>
          </g>
        );
      })}
      {nodes.map((n) => (
        <g key={n.id}>
          <circle cx={n.x} cy={n.y} r={n.host ? 15 : 12} fill={n.host ? "#12343c" : n.flagged ? "#3a1c22" : "#16222a"}
            stroke={n.host ? "#4bb6c4" : n.flagged ? "#e8757f" : "#46606b"} strokeWidth={2} />
          <text x={n.x} y={n.y + (n.host ? 31 : 27)} textAnchor="middle" className="graph-label">{n.label.length > 18 ? n.label.slice(0, 17) + "…" : n.label}</text>
        </g>
      ))}
    </svg>
  );
}

export default function LateralPage({ onChanged }: { onChanged: () => void }) {
  const [flows, setFlows] = useState<Flow[]>([]);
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
        const data = await api<Flow[]>("/api/lateral");
        if (alive) setFlows(data);
      } catch { /* ignore, retried */ }
    };
    load();
    const id = setInterval(load, 8000);
    return () => { alive = false; clearInterval(id); };
  }, [tick]);

  const visible = flows.filter((f) => showSim || !f.simulated);
  const review = visible.filter((f) => f.status === "new");
  const rows = filter === "review" ? review : filter === "learned" ? visible.filter((f) => f.status !== "new") : visible;
  const devices = new Set(visible.map((f) => f.peer_ip)).size;

  const trust = async (f: Flow) => {
    setBusy(true);
    setError(null);
    try {
      await apiSend("POST", `/api/lateral/flows/${f.id}/trust`, {});
      setTick((t) => t + 1);
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="content">
      <section className="page-summary">
        <div><p>PATHS SEEN</p><strong>{visible.length}</strong></div>
        <div><p>OTHER DEVICES REACHED</p><strong>{devices}</strong></div>
        <div><p>NEED REVIEW</p><strong className={review.length ? "bad" : ""}>{review.length}</strong></div>
        <div><p>RAISED AN INCIDENT</p><strong className={review.some((f) => f.incident_id) ? "bad" : ""}>{review.filter((f) => f.incident_id).length}</strong></div>
      </section>

      <LearningBanner what="paths" onChanged={onChanged} />

      <article className="panel notice">
        <strong>How lateral movement is detected.</strong> After an attacker controls one device they try to reach others through
        remote-access services (file sharing, Remote Desktop, SSH, WinRM...). The collector watches this computer's connections to and
        from other devices on those ports. Paths seen while the network was <em>learning</em> are normal. A new path is only listed;
        it becomes an incident when a second sign is present (someone connecting inward, an unknown or already-flagged device, or
        reaching three or more different devices within ten minutes: a sweep). The collector sees only connections involving its own
        computer, so full network coverage needs a collector on more machines.
      </article>

      <article className="panel graph-panel">
        <div className="panel-head pad">
          <div><p>CONNECTION MAP</p><h2>Who talks to whom on admin ports</h2></div>
          <label className="check"><input type="checkbox" checked={showSim} onChange={(e) => setShowSim(e.target.checked)} /> show simulated tests</label>
        </div>
        <Graph flows={visible} />
        <p className="muted fine pad-note">Arrows point from the device that started the connection. Grey = learned, green = approved, amber = new, red = raised an incident, dashed = simulated.</p>
      </article>

      <article className="panel table-panel">
        <div className="filters pad">
          {([["review", `Needs review`, review.length], ["learned", "Learned", visible.length - review.length], ["all", "All", visible.length]] as const).map(([key, label, n]) => (
            <button key={key} className={`chip ${filter === key ? "on" : ""}`} onClick={() => setFilter(key)}>{label}<small>{n}</small></button>
          ))}
        </div>
        {error && <span className="login-error">{error}</span>}
        <div className="table-scroll">
          <table>
            <thead><tr><th>Path</th><th>Service</th><th>Program / account</th><th>Status</th><th>Risk</th><th>Last seen</th><th></th></tr></thead>
            <tbody>
              {rows.map((f) => {
                const mine = f.device_name ?? f.device_ip ?? "this computer";
                const other = f.peer_name ? `${f.peer_name} (${f.peer_ip})` : f.peer_ip;
                const expanded = open === f.id;
                return (
                  <Fragment key={f.id}>
                    <tr className="clickable" onClick={() => setOpen(expanded ? null : f.id)}>
                      <td><strong>{f.direction === "outbound" ? `${mine} → ${other}` : `${other} → ${mine}`}</strong>
                        {f.simulated && <b className="pill untrusted">simulated</b>}</td>
                      <td>{f.service}<small className="mono path">port {f.port}</small></td>
                      <td>{f.process ?? <span className="muted">unknown</span>}{f.account && <small className="mono path">{f.account}</small>}</td>
                      <td><b className={`pill ${f.status === "new" ? (f.incident_id ? "critical" : "warning") : "healthy"}`}>{f.status === "baseline" ? "learned" : f.status === "trusted" ? "approved" : f.incident_id ? "incident" : "new"}</b></td>
                      <td className="mono">{f.status === "new" ? f.score : "–"}</td>
                      <td>{timeAgo(f.last_seen)}<small className="mono path">{f.hits}x</small></td>
                      <td className="actions" onClick={(e) => e.stopPropagation()}>
                        {f.status === "new" && <button disabled={busy} onClick={() => trust(f)}>Approve path</button>}
                      </td>
                    </tr>
                    {expanded && (
                      <tr className="why-row">
                        <td colSpan={7}>
                          {f.signals.length ? (
                            <ul className="factor-list">
                              {f.signals.map((s, i) => <li key={i}><b>{s.points ? `+${s.points}` : "·"}</b> {s.text}</li>)}
                            </ul>
                          ) : <span className="muted">Seen while the network was learning, so it counts as normal. First seen {timeAgo(f.first_seen)}.</span>}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
              {!rows.length && <tr><td colSpan={7} className="empty-cell">{filter === "review" ? "Nothing needs review." : "Nothing here yet."}</td></tr>}
            </tbody>
          </table>
        </div>
      </article>
    </div>
  );
}
