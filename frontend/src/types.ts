export type Incident = {
  id: string;
  title: string;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  risk_score: number;
  created_at: string;
};

export type DashboardData = {
  totals: {
    networks: number;
    devices: number;
    active_incidents: number;
    decoys: number;
  };
  risk_distribution: Record<"critical" | "high" | "medium" | "low", number>;
  recent_incidents: Incident[];
  global_risk: number;
  global_risk_label: string;
  events_24h: number;
};

export type TrendApi = { hour: string; events: number; threats: number };
export type TrendPoint = { time: string; events: number; threats: number };

export type Device = {
  id: string;
  network_id: string;
  name: string;
  ip_address: string;
  mac_address: string;
  device_type: string;
  status: string;
  risk_score: number;
  is_trusted: boolean;
  last_seen: string;
  online: boolean;
};

export type NetworkSummary = {
  id: string;
  name: string;
  cidr: string;
  environment: string;
  status: "healthy" | "warning" | "critical";
  device_count: number;
  online_devices: number;
  untrusted_devices: number;
  active_incidents: number;
  max_risk: number;
  last_seen: string | null;
};

export type IncidentStatus = "open" | "investigating" | "contained" | "closed";

export type IncidentDetail = Incident & {
  description: string;
  status: IncidentStatus;
  mitre_technique: string | null;
  network_id: string | null;
  network_name: string | null;
  device_id: string | null;
  device_name: string | null;
  device_ip: string | null;
  device_status: string | null;
  factors: string[];
  evidence: Record<string, unknown>;
};

export type Decoy = {
  id: string;
  network_id: string;
  network_name: string | null;
  device_id: string | null;
  device_name: string | null;
  name: string;
  asset_type: string;
  status: "active" | "triggered" | "tampered" | "missing";
  access_count: number;
  is_isolated: boolean;
  location: string | null;
  last_accessed_at: string | null;
  last_accessed_by: string | null;
  last_access_kind: "read" | "modified" | "deleted" | null;
  created_at: string;
};

export type FeatureBaseline = Record<string, { typical: number; normal_max: number }>;

export type AnomalyDevice = {
  device_id: string;
  device_name: string;
  ip_address: string;
  network_name: string | null;
  status: "no_data" | "learning" | "active" | "stale";
  samples: number;
  needed: number;
  interval_seconds: number | null;
  last_sample_at: string | null;
  last_risk: number | null;
  flagged_24h: number;
  trained_at: string | null;
  baseline: FeatureBaseline | null;
};

export type AnomalyPoint = {
  t: string;
  bytes_sent_ps: number;
  bytes_recv_ps: number;
  packets_sent_ps: number;
  packets_recv_ps: number;
  connections: number;
  remote_ips: number;
  new_remote_ips: number;
  failed_logons: number;
  risk: number | null;
  flagged: boolean;
  simulated: boolean;
  reasons: string[];
};

export type AnomalySeries = { baseline: FeatureBaseline | null; points: AnomalyPoint[] };

export type Signal = { text: string; points: number; category?: string };

export type BaselineState = {
  network_id: string;
  network_name: string;
  waiting: boolean;
  learning: boolean;
  started_at: string | null;
  ends_at: string | null;
  minutes: number;
  paths: number;
  services: number;
};

export type Flow = {
  id: string;
  device_id: string;
  device_name: string | null;
  device_ip: string | null;
  peer_ip: string;
  peer_name: string | null;
  direction: "outbound" | "inbound";
  port: number;
  service: string;
  process: string | null;
  account: string | null;
  status: "baseline" | "new" | "trusted";
  score: number;
  signals: Signal[];
  hits: number;
  simulated: boolean;
  incident_id: string | null;
  first_seen: string;
  last_seen: string;
};

export type ServiceRec = {
  id: string;
  device_id: string;
  device_name: string | null;
  device_ip: string | null;
  device_trusted: boolean | null;
  port: number;
  service: string;
  source: "listen" | "probe";
  process: string | null;
  process_path: string | null;
  title: string | null;
  has_login_form: boolean;
  cert_problem: "self_signed" | "expired" | "untrusted_issuer" | null;
  status: "baseline" | "approved" | "unverified" | "suspicious";
  score: number;
  signals: Signal[];
  note: string;
  simulated: boolean;
  incident_id: string | null;
  first_seen: string;
  last_seen: string;
};
