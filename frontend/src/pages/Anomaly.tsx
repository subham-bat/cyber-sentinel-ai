import { useEffect, useState } from "react";
import { CartesianGrid, Legend, Line, LineChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, apiSend } from "../api";
import type { AnomalyDevice, AnomalyPoint, AnomalySeries } from "../types";
import { parseUtc, timeAgo } from "../time";

// Mirrors backend/app/anomaly_logic.py so the chart can draw the alert level.
const OUTBOUND_FLOOR = 102_400;
const CONFIRM_RATIO = 5;

const STATUS_TEXT: Record<AnomalyDevice["status"], string> = {
  active: "Watching", learning: "Learning", stale: "No recent data", no_data: "No telemetry",
};
const STATUS_PILL: Record<AnomalyDevice["status"], string> = {
  active: "healthy", learning: "warning", stale: "untrusted", no_data: "",
};
const HOURS = [1, 3, 12, 24];

const FEATURE_ROWS: { key: string; label: string; unit: "rate" | "count" }[] = [
  { key: "bytes_sent_ps", label: "Outbound traffic", unit: "rate" },
  { key: "bytes_recv_ps", label: "Inbound traffic", unit: "rate" },
  { key: "packets_sent_ps", label: "Packets out / s", unit: "count" },
  { key: "packets_recv_ps", label: "Packets in / s", unit: "count" },
  { key: "connections", label: "Open connections", unit: "count" },
  { key: "remote_ips", label: "Remote addresses", unit: "count" },
  { key: "new_remote_ips", label: "New remote addresses", unit: "count" },
  { key: "failed_logons", label: "Failed logons", unit: "count" },
];

const rate = (v: number) => (v >= 1048576 ? `${(v / 1048576).toFixed(1)} MB/s` : v >= 1024 ? `${(v / 1024).toFixed(1)} KB/s` : `${v.toFixed(0)} B/s`);
const fmt = (v: number, unit: "rate" | "count") => (unit === "rate" ? rate(v) : v >= 100 ? v.toFixed(0) : v.toFixed(1));

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const FlagDot = (props: any) => {
  const { cx, cy, payload } = props;
  if (!payload?.flagged || cx == null || cy == null) return <g />;
  return <circle cx={cx} cy={cy} r={5} fill={payload.simulated ? "#d9b366" : "#e8757f"} stroke="#0d141a" strokeWidth={2} />;
};

export default function AnomalyPage({ onChanged }: { onChanged: () => void }) {
  const [devices, setDevices] = useState<AnomalyDevice[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hours, setHours] = useState(3);
  const [series, setSeries] = useState<AnomalySeries | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const list = await api<AnomalyDevice[]>("/api/anomaly/devices");
        if (!alive) return;
        setDevices(list);
        setSelectedId((cur) => cur && list.some((d) => d.device_id === cur) ? cur : (list.find((d) => d.status !== "no_data") ?? list[0])?.device_id ?? null);
      } catch { /* the app shell handles expired sessions */ }
    };
    load();
    const id = setInterval(load, 10000);
    return () => { alive = false; clearInterval(id); };
  }, [tick]);

  useEffect(() => {
    if (!selectedId) { setSeries(null); return; }
    let alive = true;
    const load = async () => {
      try {
        const data = await api<AnomalySeries>(`/api/anomaly/devices/${selectedId}/series?hours=${hours}`);
        if (alive) setSeries(data);
      } catch { /* ignore, retried on the next tick */ }
    };
    load();
    const id = setInterval(load, 10000);
    return () => { alive = false; clearInterval(id); };
  }, [selectedId, hours, tick]);

  const withData = devices.filter((d) => d.status !== "no_data");
  const selected = devices.find((d) => d.device_id === selectedId) ?? null;
  const reload = () => { setTick((t) => t + 1); onChanged(); };

  const act = async (path: string, confirmText?: string) => {
    if (confirmText && !window.confirm(confirmText)) return;
    setBusy(true);
    setError(null);
    try {
      await apiSend("POST", path, {});
      reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    } finally {
      setBusy(false);
    }
  };

  const points = series?.points ?? [];
  const chart = points.map((p: AnomalyPoint) => ({
    ...p, time: parseUtc(p.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    sentKB: +(p.bytes_sent_ps / 1024).toFixed(1),
  }));
  const normalMax = series?.baseline?.bytes_sent_ps.normal_max ?? 0;
  const reference = Math.max(normalMax, OUTBOUND_FLOOR) / 1024;
  const flagged = points.filter((p) => p.flagged).slice(-6).reverse();
  const remaining = selected && selected.interval_seconds ? Math.max(selected.needed - selected.samples, 0) * selected.interval_seconds : 0;

  return (
    <div className="content">
      <section className="page-summary">
        <div><p>DEVICES WITH TELEMETRY</p><strong>{withData.length}</strong></div>
        <div><p>WATCHING</p><strong>{devices.filter((d) => d.status === "active").length}</strong></div>
        <div><p>LEARNING</p><strong>{devices.filter((d) => d.status === "learning").length}</strong></div>
        <div><p>UNUSUAL INTERVALS (24H)</p><strong className={devices.some((d) => d.flagged_24h) ? "bad" : ""}>{devices.reduce((n, d) => n + d.flagged_24h, 0)}</strong></div>
      </section>

      <article className="panel notice">
        <strong>How the Anomaly AI works.</strong> The collector measures its computer every interval: traffic, open connections,
        new remote addresses and failed logons. Each device first learns what is normal for <em>itself</em> (an Isolation Forest plus
        its own normal-peak levels), then flags intervals that break the pattern and explains why. It sees only devices that run the
        collector; other devices on the network have no telemetry yet. Use <em>Mark as normal</em> on a false alarm and it learns from it.
      </article>

      <div className="threat-layout">
        <article className="panel table-panel">
          <div className="threat-list">
            {withData.map((d) => (
              <button key={d.device_id} className={`threat-row anomaly-row ${d.device_id === selectedId ? "sel" : ""}`} onClick={() => setSelectedId(d.device_id)}>
                <span className="threat-main">
                  <strong>{d.device_name}</strong>
                  <small>{d.ip_address} · {d.network_name} · {d.last_sample_at ? timeAgo(d.last_sample_at) : "never"}</small>
                  {d.status === "learning" && <span className="progress"><i style={{ width: `${Math.min(100, (d.samples / d.needed) * 100)}%` }} /></span>}
                </span>
                {d.flagged_24h > 0 && <b className="pill critical">{d.flagged_24h} unusual</b>}
                <b className={`pill ${STATUS_PILL[d.status]}`}>{STATUS_TEXT[d.status]}</b>
              </button>
            ))}
            {!withData.length && <div className="empty-cell">No device has sent telemetry yet. Start the collector.</div>}
            {devices.length > withData.length && (
              <div className="muted fine pad-note">{devices.length - withData.length} other device(s) have no telemetry: the collector measures only the computer it runs on.</div>
            )}
          </div>
        </article>

        <article className="panel detail-panel">
          {!selected || selected.status === "no_data" ? (
            <div className="empty-cell">Select a device with telemetry.</div>
          ) : (
            <>
              <header>
                <div>
                  <p>{selected.status === "active" ? "MODEL ACTIVE" : selected.status === "learning" ? "LEARNING NORMAL BEHAVIOR" : "WAITING FOR DATA"}</p>
                  <h2>{selected.device_name}</h2>
                </div>
                <div className="hours">
                  {HOURS.map((h) => <button key={h} className={`chip ${hours === h ? "on" : ""}`} onClick={() => setHours(h)}>{h}h</button>)}
                </div>
              </header>

              {selected.status === "learning" && (
                <div className="learn-box">
                  <div className="progress big"><i style={{ width: `${Math.min(100, (selected.samples / selected.needed) * 100)}%` }} /></div>
                  <span>{selected.samples} of {selected.needed} ordinary samples collected. About {Math.ceil(remaining / 60)} min left at {selected.interval_seconds}s per sample.</span>
                </div>
              )}

              <h3>Outbound traffic (KB/s)</h3>
              <div className="chart-box">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={chart} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
                    <CartesianGrid stroke="#1b272f" vertical={false} />
                    <XAxis dataKey="time" stroke="#53626d" fontSize={10} minTickGap={40} />
                    <YAxis stroke="#53626d" fontSize={10} width={46} />
                    <Tooltip contentStyle={{ background: "#0d141a", border: "1px solid #26343d", fontSize: 12 }} />
                    {series?.baseline && <ReferenceLine y={reference} stroke="#58ae92" strokeDasharray="4 4" label={{ value: "normal peak", fill: "#58ae92", fontSize: 10, position: "insideTopLeft" }} />}
                    {series?.baseline && <ReferenceLine y={reference * CONFIRM_RATIO} stroke="#d75a68" strokeDasharray="4 4" label={{ value: "alert level", fill: "#d75a68", fontSize: 10, position: "insideTopLeft" }} />}
                    <Line type="monotone" dataKey="sentKB" name="KB/s out" stroke="#4bb6c4" strokeWidth={2} dot={<FlagDot />} isAnimationActive={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>

              <h3>Connections and addresses</h3>
              <div className="chart-box short">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={chart} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
                    <CartesianGrid stroke="#1b272f" vertical={false} />
                    <XAxis dataKey="time" stroke="#53626d" fontSize={10} minTickGap={40} />
                    <YAxis stroke="#53626d" fontSize={10} width={46} />
                    <Tooltip contentStyle={{ background: "#0d141a", border: "1px solid #26343d", fontSize: 12 }} />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Line type="monotone" dataKey="connections" name="Connections" stroke="#4bb6c4" strokeWidth={1.8} dot={false} isAnimationActive={false} />
                    <Line type="monotone" dataKey="remote_ips" name="Remote addresses" stroke="#9b8cff" strokeWidth={1.8} dot={false} isAnimationActive={false} />
                    <Line type="monotone" dataKey="new_remote_ips" name="New addresses" stroke="#d9b366" strokeWidth={1.8} dot={<FlagDot />} isAnimationActive={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>

              {flagged.length > 0 && (
                <>
                  <h3>Recent unusual intervals</h3>
                  <ul className="factor-list">
                    {flagged.map((p) => (
                      <li key={p.t}>
                        <b className={p.simulated ? "warn" : "bad"}>{p.risk}</b> {parseUtc(p.t).toLocaleTimeString()}{p.simulated ? " (simulated)" : ""}: {p.reasons.join("; ")}
                      </li>
                    ))}
                  </ul>
                </>
              )}

              <h3>What is normal for this device</h3>
              {series?.baseline ? (
                <table className="evidence">
                  <thead><tr><th>Measure</th><th>Typical</th><th>Normal peak</th></tr></thead>
                  <tbody>
                    {FEATURE_ROWS.map((f) => (
                      <tr key={f.key}><td>{f.label}</td><td className="mono">{fmt(series.baseline![f.key].typical, f.unit)}</td><td className="mono">{fmt(series.baseline![f.key].normal_max, f.unit)}</td></tr>
                    ))}
                  </tbody>
                </table>
              ) : <p className="muted">Shown once the model has finished learning.</p>}

              <div className="action-row">
                <button disabled={busy || selected.status === "learning"} onClick={() => act(`/api/anomaly/devices/${selected.device_id}/retrain`)}>Retrain now</button>
                <button className="danger" disabled={busy} onClick={() => act(`/api/anomaly/devices/${selected.device_id}/reset`,
                  `Forget everything learned about ${selected.device_name}?\n\nUse this if the device moved to a different network or changed role. It starts learning again from zero.`)}>Reset baseline</button>
              </div>
              {error && <span className="login-error">{error}</span>}
              <p className="muted fine">
                {selected.trained_at ? `Model trained ${timeAgo(selected.trained_at)}. ` : ""}Red dots are unusual intervals, amber dots are simulated tests.
                Spikes of {CONFIRM_RATIO}x the normal peak alert on their own; smaller ones need a second sign.
              </p>
            </>
          )}
        </article>
      </div>
    </div>
  );
}
