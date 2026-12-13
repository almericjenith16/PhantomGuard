import React, { useState } from 'react';
import { Bot, Send, Sparkles, ShieldCheck, Search, Eye, FileText, Cpu } from 'lucide-react';
import { apiFetch } from '../api';
import { AgentState, AgentTrace } from '../types';

interface Props {
  token: string;
  agents: Record<string, AgentState>;
  traces: AgentTrace[];
}

interface ChatMsg {
  role: 'user' | 'assistant';
  text: string;
  provider?: string;
}

const AGENT_ICONS: Record<string, React.ReactNode> = {
  'Sentinel Agent': <Eye className="w-4 h-4 text-cyan-400" />,
  'Hunter Agent': <Search className="w-4 h-4 text-amber-400" />,
  'Investigator Agent': <Cpu className="w-4 h-4 text-violet-400" />,
  'Defender Agent': <ShieldCheck className="w-4 h-4 text-emerald-400" />,
  'Reporter Agent': <FileText className="w-4 h-4 text-sky-400" />,
};

export const AgentPipelineAndChat: React.FC<Props> = ({ token, agents, traces }) => {
  const [question, setQuestion] = useState('');
  const [messages, setMessages] = useState<ChatMsg[]>([
    {
      role: 'assistant',
      text: 'I am the CyberSentinel AI Security Analyst. Ask me about active threats, ransomware containment, MITRE ATT&CK mappings, or remediation playbooks.',
      provider: 'CyberSentinel AI Core',
    },
  ]);
  const [loading, setLoading] = useState(false);

  const ask = async (promptText?: string) => {
    const q = (promptText ?? question).trim();
    if (!q || loading) return;
    setMessages((prev) => [...prev, { role: 'user', text: q }]);
    if (!promptText) setQuestion('');
    setLoading(true);
    try {
      const res = await apiFetch<{ answer: string; provider: string }>(
        '/api/agents/chat',
        { method: 'POST', body: JSON.stringify({ question: q }) },
        token,
      );
      setMessages((prev) => [...prev, { role: 'assistant', text: res.answer, provider: res.provider }]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', text: err instanceof Error ? err.message : 'Analyst error' },
      ]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* 5-Agent Pipeline */}
      <div className="soc-panel rounded-xl p-4">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-cyan-400" />
            Autonomous 5-Agent Cyber Defense Pipeline
          </h3>
          <span className="text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/40 text-emerald-300">
            All 5 Agents Active
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
          {Object.entries(agents).map(([name, info]) => (
            <div
              key={name}
              className="rounded-lg bg-slate-950/80 border border-slate-800 hover:border-cyan-500/40 p-3 flex flex-col justify-between transition"
            >
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <div className="flex items-center gap-1.5 font-semibold text-xs text-white">
                    {AGENT_ICONS[name] || <Bot className="w-4 h-4 text-cyan-400" />}
                    <span>{name.replace(' Agent', '')}</span>
                  </div>
                  <span className="text-[10px] font-mono text-cyan-300">{info.tasks_completed} ops</span>
                </div>
                <p className="text-[11px] text-slate-400 mb-2">{info.role}</p>
              </div>
              <p className="text-[11px] text-slate-200 bg-slate-900/90 border border-slate-800 rounded p-2 line-clamp-3">
                {info.last_action}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Split: AI Security Analyst Chatbot + Live Agent Reasoning Trace */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 soc-panel rounded-xl p-4 flex flex-col h-[460px]">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Bot className="w-4 h-4 text-cyan-400" /> AI Security Analyst Chatbot
            </h3>
            <div className="flex gap-1.5">
              {['Summarize latest threat', 'Ransomware status?', 'Remediation steps'].map((chip) => (
                <button
                  key={chip}
                  type="button"
                  onClick={() => ask(chip)}
                  className="text-[10px] px-2 py-1 rounded bg-slate-900 border border-slate-700 hover:border-cyan-500/50 text-slate-300 transition"
                >
                  {chip}
                </button>
              ))}
            </div>
          </div>

          <div className="flex-1 overflow-y-auto space-y-3 pr-1 mb-3">
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`rounded-lg p-3 text-xs leading-relaxed whitespace-pre-wrap ${
                  m.role === 'user'
                    ? 'ml-12 bg-cyan-950/50 border border-cyan-500/30 text-cyan-100'
                    : 'mr-8 bg-slate-900/90 border border-slate-800 text-slate-200'
                }`}
              >
                <div className="flex items-center justify-between text-[10px] text-slate-400 mb-1">
                  <span className="font-semibold uppercase">
                    {m.role === 'user' ? 'SOC Operator' : 'CyberSentinel Analyst'}
                  </span>
                  {m.provider && <span className="text-cyan-400">{m.provider}</span>}
                </div>
                {m.text}
              </div>
            ))}
            {loading && <div className="text-xs text-cyan-400 animate-pulse">Analyzing live telemetry...</div>}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              ask();
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask about an incident, MITRE technique, IP reputation, or defense step..."
              className="flex-1 rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
            />
            <button
              type="submit"
              disabled={loading}
              className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5 transition"
            >
              <Send className="w-3.5 h-3.5" /> Ask
            </button>
          </form>
        </div>

        <div className="soc-panel rounded-xl p-4 flex flex-col h-[460px]">
          <h3 className="text-sm font-semibold text-white mb-3">Live Agent Collaboration Feed</h3>
          <div className="flex-1 overflow-y-auto space-y-2 pr-1">
            {traces.length === 0 ? (
              <p className="text-xs text-slate-500">
                Trigger a Cyber Range simulation or run a module scan to watch all 5 agents collaborate in real time.
              </p>
            ) : (
              traces.map((t, i) => (
                <div key={i} className="rounded-lg bg-slate-950/80 border border-slate-800/80 p-2.5 text-xs">
                  <div className="flex items-center justify-between text-[10px] mb-1">
                    <span className="font-semibold text-cyan-300">{t.agent}</span>
                    <span className="font-mono text-slate-500">{t.incident_id}</span>
                  </div>
                  <p className="text-slate-300 text-[11px]">{t.action}</p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
