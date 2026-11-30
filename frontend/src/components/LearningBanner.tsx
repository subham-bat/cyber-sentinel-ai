import { useEffect, useState } from "react";
import { api, apiSend } from "../api";
import type { BaselineState } from "../types";

const clock = (iso: string) => new Date(iso.endsWith("Z") ? iso : iso + "Z").toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

export default function LearningBanner({ what, onChanged }: { what: "paths" | "services"; onChanged: () => void }) {
  const [states, setStates] = useState<BaselineState[]>([]);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const data = await api<BaselineState[]>("/api/network-baseline");
        if (alive) setStates(data);
      } catch { /* the app shell handles expired sessions */ }
    };
    load();
    const id = setInterval(load, 10000);
    return () => { alive = false; clearInterval(id); };
  }, [tick]);

  const act = async (state: BaselineState, action: "finish" | "relearn") => {
    if (action === "relearn" && !window.confirm(`Start learning again on ${state.network_name}?\n\nAnything new during the next ${state.minutes} minutes will be treated as normal.`)) return;
    setBusy(true);
    try {
      await apiSend("POST", `/api/network-baseline/${state.network_id}/${action}`, {});
      setTick((t) => t + 1);
      onChanged();
    } finally {
      setBusy(false);
    }
  };

  const active = states.filter((s) => !s.waiting);
  if (!states.length) return null;
  return (
    <article className="panel notice learning">
      {states.map((s) => (
        <div key={s.network_id} className="learning-row">
          <span>
            <b className={`pill ${s.waiting ? "" : s.learning ? "warning" : "healthy"}`}>{s.waiting ? "waiting" : s.learning ? "learning" : "watching"}</b>
            <strong>{s.network_name}</strong>{" "}
            {s.waiting && <>No data from the collector yet. Learning starts with its first report and lasts {s.minutes} minutes.</>}
            {s.learning && !s.waiting && <>Everything seen until {s.ends_at ? clock(s.ends_at) : "soon"} counts as normal ({s[what]} learned so far). Use your computer as usual.</>}
            {!s.learning && !s.waiting && <>Normal {what} were learned ({s[what]}). Anything new from now on is judged.</>}
          </span>
          {s.learning && !s.waiting && <button disabled={busy} onClick={() => act(s, "finish")}>Finish learning now</button>}
          {!s.learning && !s.waiting && <button disabled={busy} onClick={() => act(s, "relearn")}>Learn again</button>}
        </div>
      ))}
      {!active.length && null}
    </article>
  );
}
