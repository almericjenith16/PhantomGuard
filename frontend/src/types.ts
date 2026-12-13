export interface UserInfo {
  username: string;
  email: string;
  role: 'admin' | 'analyst' | 'viewer';
}

export interface SecurityEvent {
  id: number;
  event_uid: string;
  timestamp: string;
  source_module: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  risk_score: number;
  source_ip: string;
  target_asset: string;
  source_country: string;
  source_lat?: number;
  source_lon?: number;
  mitre_tactic: string;
  mitre_technique: string;
  title: string;
  description: string;
  status: string;
  assigned_agent: string;
}

export interface AgentState {
  role: string;
  status: string;
  tasks_completed: number;
  last_action: string;
  updated_at: string;
}

export interface AgentTrace {
  timestamp: string;
  agent: string;
  incident_id: string;
  action: string;
}

export interface HeatmapRow {
  category: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ThreatArc {
  event_uid: string;
  source_ip: string;
  country: string;
  lat: number;
  lon: number;
  severity: string;
  category: string;
  title: string;
  status: string;
}

export interface TopologyNode {
  id: string;
  label: string;
  type: string;
  status: string;
}

export interface TopologyLink {
  source: string;
  target: string;
}

export interface DashboardOverview {
  health_score: number;
  threat_level: 'LOW' | 'ELEVATED' | 'HIGH' | 'CRITICAL';
  metrics: {
    total_events: number;
    blocked_ips: number;
    quarantined_files: number;
    honeypot_captures: number;
    incident_reports: number;
    honeypot_tcp_active: boolean;
  };
  severity_counts: Record<string, number>;
  category_counts: Record<string, number>;
  heatmap: HeatmapRow[];
  threat_arcs: ThreatArc[];
  topology: {
    nodes: TopologyNode[];
    links: TopologyLink[];
  };
  events: SecurityEvent[];
  ml_models: Array<{
    name: string;
    framework: string;
    type: string;
    status: string;
    recon_threshold?: number;
  }>;
  agents: Record<string, AgentState>;
  server_time: string;
}
