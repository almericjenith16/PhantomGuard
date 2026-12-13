import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bot,
  Cpu,
  Flame,
  LogOut,
  Network,
  Radio,
  Shield,
  ShieldAlert,
  Terminal,
  Wrench,
} from 'lucide-react';
import { apiFetch } from './api';
import { AgentPipelineAndChat } from './components/AgentPipelineAndChat';
import { ForensicsTerminalRangeView } from './components/ForensicsTerminalRangeView';
import { LoginView } from './components/LoginView';
import { NetworkTopology } from './components/NetworkTopology';
import { SecurityModulesView } from './components/SecurityModulesView';
import { SeverityHeatmap } from './components/SeverityHeatmap';
import { ThreatMap } from './components/ThreatMap';
import { AgentTrace, DashboardOverview, SecurityEvent, UserInfo } from './types';

type TabKey = 'command' | 'network' | 'agents' | 'modules' | 'forensics';

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
  high: 'bg-amber-500/20 text-amber-300 border-amber-500/50',
  medium: 'bg-sky-500/20 text-sky-300 border-sky-500/50',
  low: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50',
  info: 'bg-slate-700/40 text-slate-300 border-slate-600/50',
};

export default function App() {
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem('cs_token'));
  const [user, setUser] = useState<UserInfo | null>(() => {
    const raw = sessionStorage.getItem('cs_user');
    return raw ? (JSON.parse(raw) as UserInfo) : null;
  });
  const [activeTab, setActiveTab] = useState<TabKey>('command');
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [traces, setTraces] = useState<AgentTrace[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [sevFilter, setSevFilter] = useState<string>('all');
  const wsRef = useRef<WebSocket | null>(null);

  const loadOverview = useCallback(async () => {
    if (!token) return;
    try {
      const [ov, ag] = await Promise.all([
        apiFetch<DashboardOverview>('/api/dashboard/overview', {}, token),
        apiFetch<{ recent_traces: AgentTrace[] }>('/api/agents/status', {}, token),
      ]);
      setOverview(ov);
      setTraces(ag.recent_traces || []);
    } catch {
      // ignore transient error
    }
  }, [token]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  // Secure WebSocket connection with first-message JWT auth (no query-string tokens)
  useEffect(() => {
    if (!token) return;
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const wsUrl = `${proto}://${window.location.host}/ws/soc`;
    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    ws.onopen = () => {
      ws.send(JSON.stringify({ token }));
    };

    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'connected') {
          setWsConnected(true);
        } else if (msg.type === 'security_event') {
          const newEvent = msg.data as SecurityEvent;
          setOverview((prev) =>
            prev
              ? {
                  ...prev,
                  events: [newEvent, ...prev.events.filter((e) => e.event_uid !== newEvent.event_uid)].slice(0, 40),
                }
              : prev,
          );
          loadOverview();
        } else if (msg.type === 'agent_activity') {
          setTraces((prev) => [...(msg.data?.traces || []), ...prev].slice(0, 60));
        }
      } catch {
        // ignore malformed frames
      }
    };

    ws.onclose = () => setWsConnected(false);
    ws.onerror = () => setWsConnected(false);

    return () => {
      ws.close();
    };
  }, [token, loadOverview]);

  const handleLogin = (newToken: string, newUser: UserInfo) => {
    sessionStorage.setItem('cs_token', newToken);
    sessionStorage.setItem('cs_user', JSON.stringify(newUser));
    setToken(newToken);
    setUser(newUser);
  };

  const handleLogout = () => {
    sessionStorage.removeItem('cs_token');
    sessionStorage.removeItem('cs_user');
    setToken(null);
    setUser(null);
    setOverview(null);
  };

  const quickSimulate = async (scenarioId: string) => {
    if (!token || user?.role === 'viewer') return;
    await apiFetch(
      '/api/modules/cyber-range/simulate',
      { method: 'POST', body: JSON.stringify({ scenario_id: scenarioId }) },
      token,
    );
    await loadOverview();
  };

  if (!token || !user) {
    return <LoginView onAuthenticated={handleLogin} />;
  }

  const filteredEvents = (overview?.events || []).filter(
    (e) => sevFilter === 'all' || e.severity === sevFilter,
  );

  const healthColor =
    (overview?.health_score ?? 100) >= 80
      ? 'text-emerald-400'
      : (overview?.health_score ?? 100) >= 60
        ? 'text-amber-400'
        : 'text-rose-400';

  return (
    <div className="min-h-screen cyber-grid-bg text-slate-100 flex flex-col">
      {/* Top SOC Command Bar */}
      <header className="sticky top-0 z-30 backdrop-blur-md bg-[#050811]/90 border-b border-slate-800/80 px-5 py-3">
        <div className="max-w-[1440px] mx-auto flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center">
              <Shield className="w-6 h-6 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">CyberSentinel AI</h1>
                <span className="text-[10px] px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 font-semibold">
                  PhantomGuard
                </span>
              </div>
              <p className="text-[11px] text-slate-400">Detect. Investigate. Defend. • Autonomous SOC</p>
            </div>
          </div>

          {/* Live Health & Quick Range Controls */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900/90 border border-slate-800 text-xs">
              <Radio className={`w-3.5 h-3.5 ${wsConnected ? 'text-emerald-400 animate-pulse' : 'text-slate-500'}`} />
              <span className="text-slate-300">{wsConnected ? 'Live Stream' : 'Polling'}</span>
            </div>

            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900/90 border border-slate-800 text-xs">
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              <span className="text-slate-400">Health:</span>
              <span className={`font-bold font-mono ${healthColor}`}>{overview?.health_score ?? '--'}/100</span>
              <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-200 font-semibold">
                {overview?.threat_level ?? 'SCANNING'}
              </span>
            </div>

            {user.role !== 'viewer' && (
              <button
                onClick={() => quickSimulate('ransomware_burst')}
                className="px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-xs font-semibold flex items-center gap-1.5 transition"
              >
                <Flame className="w-3.5 h-3.5" /> Simulate Attack
              </button>
            )}

            <div className="flex items-center gap-2 pl-2 border-l border-slate-800 text-xs">
              <span className="text-slate-300 font-medium">{user.username}</span>
              <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-violet-500/20 border border-violet-500/40 text-violet-300">
                {user.role}
              </span>
              <button
                onClick={handleLogout}
                className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-400 hover:text-white"
                title="Logout"
              >
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav className="max-w-[1440px] mx-auto mt-3 flex flex-wrap gap-2">
          {(
            [
              { id: 'command', label: 'Command Center', icon: <ShieldAlert className="w-3.5 h-3.5" /> },
              { id: 'network', label: 'Topology & ML', icon: <Network className="w-3.5 h-3.5" /> },
              { id: 'agents', label: '5-Agent AI & Analyst', icon: <Bot className="w-3.5 h-3.5" /> },
              { id: 'modules', label: 'Security Modules', icon: <Wrench className="w-3.5 h-3.5" /> },
              { id: 'forensics', label: 'Terminal, Forensics & Range', icon: <Terminal className="w-3.5 h-3.5" /> },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition border ${
                activeTab === tab.id
                  ? 'bg-cyan-500/15 border-cyan-400/60 text-cyan-300 shadow-sm shadow-cyan-500/20'
                  : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
              }`}
            >
              {tab.icon}
              {tab.label}
            </button>
          ))}
        </nav>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-[1440px] w-full mx-auto p-5 space-y-4">
        {activeTab === 'command' && overview && (
          <>
            {/* KPI Strip */}
            <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
              {[
                { label: 'Security Events', value: overview.metrics.total_events, color: 'text-cyan-400' },
                { label: 'Blocked IPs', value: overview.metrics.blocked_ips, color: 'text-rose-400' },
                { label: 'Quarantined Files', value: overview.metrics.quarantined_files, color: 'text-amber-400' },
                { label: 'Honeypot Captures', value: overview.metrics.honeypot_captures, color: 'text-violet-400' },
                { label: 'Incident Reports', value: overview.metrics.incident_reports, color: 'text-emerald-400' },
              ].map((kpi) => (
                <div key={kpi.label} className="soc-panel rounded-xl p-3.5">
                  <div className="text-[11px] text-slate-400">{kpi.label}</div>
                  <div className={`text-2xl font-bold font-mono mt-0.5 ${kpi.color}`}>{kpi.value}</div>
                </div>
              ))}
            </div>

            {/* Map + Live Security Event Feed */}
            <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
              <div className="xl:col-span-3 soc-panel rounded-xl p-4">
                <div className="flex items-center justify-between mb-3">
                  <h3 className="text-sm font-semibold text-white">Live Cyber Threat Map</h3>
                  <span className="text-[11px] text-slate-400">D3.js Geo-Vector Projection</span>
                </div>
                <ThreatMap arcs={overview.threat_arcs} />
              </div>

              <div className="xl:col-span-2 soc-panel rounded-xl p-4 flex flex-col h-[415px]">
                <div className="flex items-center justify-between mb-3">
                  <h3 className="text-sm font-semibold text-white">Real-Time Security Event Feed</h3>
                  <select
                    value={sevFilter}
                    onChange={(e) => setSevFilter(e.target.value)}
                    className="rounded bg-slate-950 border border-slate-700 px-2 py-1 text-[11px] text-slate-300"
                  >
                    <option value="all">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>

                <div className="flex-1 overflow-y-auto space-y-2 pr-1">
                  {filteredEvents.map((ev) => (
                    <div
                      key={ev.event_uid}
                      className="rounded-lg bg-slate-950/90 border border-slate-800/90 p-2.5 text-xs hover:border-cyan-500/40 transition"
                    >
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-mono text-[10px] text-cyan-400">{ev.event_uid} • {ev.source_module}</span>
                        <span className={`text-[10px] uppercase px-1.5 py-0.5 rounded border font-semibold ${SEVERITY_BADGE[ev.severity] || SEVERITY_BADGE.info}`}>
                          {ev.severity}
                        </span>
                      </div>
                      <div className="font-semibold text-slate-100">{ev.title}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {ev.source_ip} → {ev.target_asset} | {ev.mitre_technique}
                      </div>
                      <div className="flex items-center justify-between mt-1.5 text-[10px] text-slate-500">
                        <span>Risk: <strong className="text-slate-200">{ev.risk_score.toFixed(2)}</strong></span>
                        <span className="text-emerald-400 uppercase">{ev.status}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <SeverityHeatmap heatmap={overview.heatmap} categoryCounts={overview.category_counts} />
          </>
        )}

        {activeTab === 'network' && overview && (
          <div className="space-y-4">
            <div className="soc-panel rounded-xl p-4">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-white">Interactive Enterprise Network Topology</h3>
                <span className="text-[11px] text-slate-400">Drag nodes to inspect blast radius & defensive posture</span>
              </div>
              <NetworkTopology nodes={overview.topology.nodes} links={overview.topology.links} />
            </div>

            <div className="soc-panel rounded-xl p-4">
              <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                <Cpu className="w-4 h-4 text-violet-400" /> Active ML & Deep Learning Engines
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {overview.ml_models.map((m) => (
                  <div key={m.name} className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs">
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-semibold text-white">{m.name}</span>
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 uppercase">
                        {m.status}
                      </span>
                    </div>
                    <p className="text-cyan-300 text-[11px]">{m.framework}</p>
                    <p className="text-slate-400 text-[11px] mt-1">{m.type}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'agents' && overview && (
          <AgentPipelineAndChat token={token} agents={overview.agents} traces={traces} />
        )}

        {activeTab === 'modules' && (
          <SecurityModulesView token={token} user={user} onRefreshDashboard={loadOverview} />
        )}

        {activeTab === 'forensics' && (
          <ForensicsTerminalRangeView token={token} user={user} onRefreshDashboard={loadOverview} />
        )}
      </main>
    </div>
  );
}
