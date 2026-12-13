import React, { useEffect, useState } from 'react';
import { Download, FileCheck, Flame, History, Play, Terminal } from 'lucide-react';
import { apiFetch } from '../api';
import { UserInfo } from '../types';

interface Props {
  token: string;
  user: UserInfo;
  onRefreshDashboard: () => void;
}

export const ForensicsTerminalRangeView: React.FC<Props> = ({ token, user, onRefreshDashboard }) => {
  const canMutate = user.role === 'admin' || user.role === 'analyst';

  const [scenarios, setScenarios] = useState<any[]>([]);
  const [simStatus, setSimStatus] = useState('');
  const [timeline, setTimeline] = useState<any[]>([]);
  const [reports, setReports] = useState<any[]>([]);
  const [selectedReport, setSelectedReport] = useState<any>(null);

  // SOC Terminal state
  const [cmdInput, setCmdInput] = useState('');
  const [termLines, setTermLines] = useState<Array<{ cmd?: string; out: string }>>([
    { out: 'CyberSentinel SOC Operations Terminal initialized. Type "help" for commands.' },
  ]);

  const loadForensics = async () => {
    try {
      const [sc, tl, rpts] = await Promise.all([
        apiFetch<{ scenarios: any[] }>('/api/modules/cyber-range/scenarios', {}, token),
        apiFetch<{ timeline: any[] }>('/api/forensics/timeline', {}, token),
        apiFetch<{ reports: any[] }>('/api/forensics/reports', {}, token),
      ]);
      setScenarios(sc.scenarios || []);
      setTimeline(tl.timeline || []);
      setReports(rpts.reports || []);
      if (!selectedReport && rpts.reports?.length) {
        setSelectedReport(rpts.reports[0]);
      }
    } catch {
      // handled per call
    }
  };

  useEffect(() => {
    loadForensics();
  }, [token]);

  const launchScenario = async (scenarioId: string) => {
    if (!canMutate) return;
    setSimStatus(`Executing Cyber Range scenario '${scenarioId}'...`);
    try {
      const res = await apiFetch<any>(
        '/api/modules/cyber-range/simulate',
        { method: 'POST', body: JSON.stringify({ scenario_id: scenarioId }) },
        token,
      );
      setSimStatus(
        `Completed ${res.scenario}: Incident ${res.event.event_uid} [${res.event.severity.toUpperCase()}] | Actions: ${(res.defense_actions || []).join(', ') || 'Monitored'}`,
      );
      await loadForensics();
      onRefreshDashboard();
    } catch (err) {
      setSimStatus(err instanceof Error ? err.message : 'Simulation failed');
    }
  };

  const runTerminal = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = cmdInput.trim();
    if (!raw) return;
    setCmdInput('');
    if (raw.toLowerCase() === 'clear') {
      setTermLines([]);
      return;
    }
    try {
      const res = await apiFetch<{ command: string; output: string }>(
        '/api/agents/terminal',
        { method: 'POST', body: JSON.stringify({ command: raw }) },
        token,
      );
      setTermLines((prev) => [...prev, { cmd: res.command, out: res.output }]);
      if (raw.startsWith('simulate') || raw.startsWith('block') || raw.startsWith('report')) {
        loadForensics();
        onRefreshDashboard();
      }
    } catch (err) {
      setTermLines((prev) => [
        ...prev,
        { cmd: raw, out: `ERROR: ${err instanceof Error ? err.message : 'Command failed'}` },
      ]);
    }
  };

  const downloadReport = (rpt: any) => {
    const blob = new Blob([rpt.markdown_content], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${rpt.report_uid}_${rpt.incident_id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      {/* Cyber Range Simulation Controls */}
      <div className="soc-panel rounded-xl p-4">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Flame className="w-4 h-4 text-rose-400" /> Cyber Range — Isolated Attack Simulation Suite
          </h3>
          {!canMutate && <span className="text-xs text-amber-400">Viewer mode: simulations disabled</span>}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {scenarios.map((s) => (
            <div key={s.id} className="rounded-lg bg-slate-950/90 border border-slate-800 p-3 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs font-semibold text-white">{s.name}</span>
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300">{s.category}</span>
                </div>
                <p className="text-[11px] text-slate-400 mb-3">{s.description}</p>
              </div>
              <button
                disabled={!canMutate}
                onClick={() => launchScenario(s.id)}
                className="w-full py-1.5 rounded bg-gradient-to-r from-rose-500/80 to-amber-500/80 hover:from-rose-500 hover:to-amber-500 text-slate-950 font-semibold text-xs flex items-center justify-center gap-1.5 disabled:opacity-40 transition"
              >
                <Play className="w-3.5 h-3.5" /> Launch Attack
              </button>
            </div>
          ))}
        </div>
        {simStatus && (
          <div className="mt-3 rounded-lg bg-slate-950 border border-cyan-500/40 px-3 py-2 text-xs text-cyan-200 font-mono">
            {simStatus}
          </div>
        )}
      </div>

      {/* Security Operations Terminal + Forensics Investigation Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="soc-panel rounded-xl p-4 flex flex-col h-[380px]">
          <h3 className="text-sm font-semibold text-white mb-2 flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" /> Security Operations Terminal
          </h3>
          <div className="flex-1 overflow-y-auto rounded-lg bg-[#03060d] border border-slate-800 p-3 font-mono text-[11px] space-y-2 mb-2">
            {termLines.map((line, i) => (
              <div key={i}>
                {line.cmd && <div className="text-cyan-400">$ cybersentinel&gt; {line.cmd}</div>}
                <pre className="whitespace-pre-wrap text-slate-300">{line.out}</pre>
              </div>
            ))}
          </div>
          <form onSubmit={runTerminal} className="flex gap-2">
            <input
              value={cmdInput}
              onChange={(e) => setCmdInput(e.target.value)}
              placeholder="help | status | scan network | scan fim | hunt | intel 194.26.135.72"
              className="flex-1 rounded-lg bg-slate-950 border border-slate-700 px-3 py-1.5 font-mono text-xs text-emerald-300 focus:outline-none focus:border-emerald-400"
            />
            <button type="submit" className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs">
              Execute
            </button>
          </form>
        </div>

        <div className="soc-panel rounded-xl p-4 flex flex-col h-[380px]">
          <h3 className="text-sm font-semibold text-white mb-2 flex items-center gap-2">
            <History className="w-4 h-4 text-violet-400" /> Digital Forensics Chain-of-Custody Timeline
          </h3>
          <div className="flex-1 overflow-y-auto space-y-2 pr-1">
            {timeline.map((item) => (
              <div key={item.id} className="rounded-lg bg-slate-950/90 border border-slate-800 p-2.5 text-xs">
                <div className="flex items-center justify-between text-[10px] mb-1">
                  <span className="font-mono text-cyan-300">{item.incident_id} • {item.phase}</span>
                  <span className="text-slate-500">{new Date(item.timestamp).toLocaleTimeString()}</span>
                </div>
                <p className="text-slate-200 font-medium">{item.actor}: {item.action}</p>
                <p className="text-[10px] font-mono text-slate-500 mt-1">Evidence SHA-256: {item.evidence_hash.slice(0, 28)}...</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Automated Incident Reports */}
      <div className="soc-panel rounded-xl p-4">
        <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
          <FileCheck className="w-4 h-4 text-cyan-400" /> Automated Incident Reports (Reporter Agent)
        </h3>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {reports.map((r) => (
              <button
                key={r.report_uid}
                onClick={() => setSelectedReport(r)}
                className={`w-full text-left rounded-lg p-2.5 border text-xs transition ${
                  selectedReport?.report_uid === r.report_uid
                    ? 'bg-cyan-950/40 border-cyan-500/60'
                    : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex justify-between font-mono text-[10px] text-cyan-300 mb-0.5">
                  <span>{r.report_uid}</span>
                  <span className="uppercase">{r.severity}</span>
                </div>
                <div className="font-semibold text-slate-100 line-clamp-1">{r.title}</div>
                <div className="text-[10px] text-slate-500">{r.incident_id}</div>
              </button>
            ))}
          </div>
          <div className="lg:col-span-2 rounded-lg bg-slate-950 border border-slate-800 p-4 max-h-72 overflow-y-auto">
            {selectedReport ? (
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="font-mono text-xs text-cyan-400">{selectedReport.report_uid}</span>
                  <button
                    onClick={() => downloadReport(selectedReport)}
                    className="px-2.5 py-1 rounded bg-cyan-500/20 border border-cyan-500/40 text-cyan-200 text-xs flex items-center gap-1"
                  >
                    <Download className="w-3.5 h-3.5" /> Export .MD
                  </button>
                </div>
                <pre className="whitespace-pre-wrap text-xs text-slate-300 font-mono leading-relaxed">
                  {selectedReport.markdown_content}
                </pre>
              </div>
            ) : (
              <p className="text-xs text-slate-500">Select a generated report to inspect details.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
