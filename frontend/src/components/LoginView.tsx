import React, { useState } from 'react';
import { Shield, Lock, Terminal, Cpu } from 'lucide-react';
import { apiFetch } from '../api';
import { UserInfo } from '../types';

interface LoginViewProps {
  onAuthenticated: (token: string, user: UserInfo) => void;
}

export const LoginView: React.FC<LoginViewProps> = ({ onAuthenticated }) => {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('SentinelAdmin!2026');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const body = new URLSearchParams();
      body.append('username', username);
      body.append('password', password);
      const res = await apiFetch<{ access_token: string; user: UserInfo }>('/api/auth/login', {
        method: 'POST',
        body,
      });
      onAuthenticated(res.access_token, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  const quickFill = (u: string, p: string) => {
    setUsername(u);
    setPassword(p);
  };

  return (
    <div className="min-h-screen cyber-grid-bg flex items-center justify-center p-6">
      <div className="w-full max-w-md soc-panel rounded-2xl p-8 border border-cyan-500/30 shadow-2xl shadow-cyan-950/40">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-12 h-12 rounded-xl bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center">
            <Shield className="w-7 h-7 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-white">CyberSentinel AI</h1>
            <p className="text-xs uppercase tracking-widest text-cyan-400 font-semibold">
              PhantomGuard • Detect. Investigate. Defend.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">SOC Operator Username</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-lg bg-slate-950/90 border border-slate-700 px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
              required
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg bg-slate-950/90 border border-slate-700 px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
              required
            />
          </div>

          {error && (
            <div className="text-xs text-rose-300 bg-rose-950/50 border border-rose-500/40 rounded-lg px-3 py-2">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-semibold text-sm flex items-center justify-center gap-2 transition disabled:opacity-50"
          >
            <Lock className="w-4 h-4" />
            {loading ? 'Authenticating...' : 'Enter Command Center'}
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-slate-800/80">
          <p className="text-[11px] uppercase tracking-wider text-slate-400 mb-2.5 flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" /> Quick-Select RBAC Demo Profiles
          </p>
          <div className="grid grid-cols-3 gap-2 text-xs">
            <button
              type="button"
              onClick={() => quickFill('admin', 'SentinelAdmin!2026')}
              className="px-2 py-1.5 rounded-md bg-slate-900 border border-cyan-500/30 hover:border-cyan-400 text-cyan-300 transition"
            >
              Admin
            </button>
            <button
              type="button"
              onClick={() => quickFill('analyst', 'SentinelAnalyst!2026')}
              className="px-2 py-1.5 rounded-md bg-slate-900 border border-violet-500/30 hover:border-violet-400 text-violet-300 transition"
            >
              Analyst
            </button>
            <button
              type="button"
              onClick={() => quickFill('viewer', 'SentinelViewer!2026')}
              className="px-2 py-1.5 rounded-md bg-slate-900 border border-slate-700 hover:border-slate-500 text-slate-300 transition"
            >
              Viewer
            </button>
          </div>
          <p className="mt-3 text-[11px] text-slate-500 flex items-center gap-1">
            <Terminal className="w-3 h-3" /> JWT + RBAC + PBKDF2-SHA256 Protected
          </p>
        </div>
      </div>
    </div>
  );
};
