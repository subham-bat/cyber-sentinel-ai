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
};

export type Device = {
  id: string;
  name: string;
  ip_address: string;
  mac_address: string;
  device_type: string;
  status: string;
  risk_score: number;
};
