import React from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { HeatmapRow } from '../types';

interface SeverityHeatmapProps {
  heatmap: HeatmapRow[];
  categoryCounts: Record<string, number>;
}

const cellBg = (count: number, level: 'critical' | 'high' | 'medium' | 'low') => {
  if (count === 0) return 'bg-slate-900/60 text-slate-600 border-slate-800/60';
  if (level === 'critical') return 'bg-rose-500/30 text-rose-200 border-rose-500/60 shadow-inner';
  if (level === 'high') return 'bg-amber-500/30 text-amber-200 border-amber-500/60';
  if (level === 'medium') return 'bg-sky-500/25 text-sky-200 border-sky-500/50';
  return 'bg-emerald-500/25 text-emerald-200 border-emerald-500/50';
};

export const SeverityHeatmap: React.FC<SeverityHeatmapProps> = ({ heatmap, categoryCounts }) => {
  const chartData = Object.entries(categoryCounts).map(([name, value]) => ({ name, count: value }));

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div className="soc-panel rounded-xl p-4">
        <h3 className="text-sm font-semibold text-white mb-3">Threat Severity Heatmap</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-slate-400 border-b border-slate-800">
                <th className="text-left py-2 pr-2 font-medium">Attack Category</th>
                <th className="py-2 px-1.5 text-center font-medium text-rose-400">Crit</th>
                <th className="py-2 px-1.5 text-center font-medium text-amber-400">High</th>
                <th className="py-2 px-1.5 text-center font-medium text-sky-400">Med</th>
                <th className="py-2 px-1.5 text-center font-medium text-emerald-400">Low</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/40">
              {heatmap.map((row) => (
                <tr key={row.category}>
                  <td className="py-1.5 pr-2 text-slate-200 font-medium">{row.category}</td>
                  {(['critical', 'high', 'medium', 'low'] as const).map((lvl) => (
                    <td key={lvl} className="p-1 text-center">
                      <span
                        className={`inline-block min-w-[2.1rem] py-0.5 px-1.5 rounded border font-mono ${cellBg(
                          row[lvl],
                          lvl,
                        )}`}
                      >
                        {row[lvl]}
                      </span>
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="soc-panel rounded-xl p-4 flex flex-col">
        <h3 className="text-sm font-semibold text-white mb-3">Incident Distribution by Vector</h3>
        <div className="flex-1 min-h-[220px]">
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={chartData} margin={{ top: 8, right: 12, left: -16, bottom: 8 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 10 }} />
              <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 10 }} />
              <Tooltip
                contentStyle={{ backgroundColor: '#0b1120', borderColor: '#1e3a5f', fontSize: '12px' }}
              />
              <Bar dataKey="count" fill="#06b6d4" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
};
