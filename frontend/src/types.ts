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
  name: string;
  ip_address: string;
  mac_address: string;
  device_type: string;
  status: string;
  risk_score: number;
};
