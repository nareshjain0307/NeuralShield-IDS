import { useMemo, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { idsApi } from '@/services/api';
import { useWebSocket } from '@/hooks/useWebSocket';

function buildSeries(packets: any[], bucketMs = 1000) {
  const map = new Map<number, { time: number; packets: number; anomalies: number }>();
  for (const p of packets) {
    const ts = p.timestamp || Date.now() / 1000;
    const bucket = Math.floor(ts * 1000 / bucketMs) * bucketMs;
    const entry = map.get(bucket) || { time: bucket, packets: 0, anomalies: 0 };
    entry.packets += 1;
    if (p.is_anomaly || p.score > 0.7) entry.anomalies += 1;
    map.set(bucket, entry);
  }
  return Array.from(map.values())
    .sort((a, b) => a.time - b.time)
    .map((item) => ({
      ...item,
      label: new Date(item.time).toLocaleTimeString(),
    }));
}

export default function Dashboard() {
  const { alerts, stats, packets, isConnected, clearAlerts, clearPackets } = useWebSocket('ws://127.0.0.1:8000/api/v1/ws');
  const navigate = useNavigate();
  const [interfaces, setInterfaces] = useState<string[]>([]);
  const [iface, setIface] = useState('');
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);

  useEffect(() => {
    idsApi.getStatus().then((s) => setIface(s.interface)).catch(() => {});
    idsApi.listPcapAnalyses().catch(() => {});
  }, []);

  const series = useMemo(() => buildSeries(packets), [packets]);

  const startCapture = async () => {
    setStarting(true);
    setCaptureError(null);
    try {
      if (iface) {
        await idsApi.updateSettings({ interface: iface });
      }
      await idsApi.startCapture();
    } catch (e: any) {
      setCaptureError(e?.response?.data?.detail || 'Failed to start capture');
    } finally {
      setStarting(false);
    }
  };

  const stopCapture = async () => {
    setCaptureError(null);
    try {
      await idsApi.stopCapture();
    } catch (e: any) {
      setCaptureError(e?.response?.data?.detail || 'Failed to stop capture');
    }
  };

  const loadInterfaces = async () => {
    try {
      const data = await idsApi.getHealth();
    } catch {}
    try {
      const res = await fetch('http://127.0.0.1:8000/api/v1/interfaces');
      const json = await res.json();
      setInterfaces(json.interfaces || []);
    } catch {
      setInterfaces([]);
    }
  };

  useEffect(() => {
    loadInterfaces();
  }, []);

  const running = !!stats?.is_running;
  const backendCaptureError = (stats as any)?.capture_error || null;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">NeuralShield IDS</h1>
          <p className="text-gray-400 text-sm">Real-time ML-powered intrusion detection</p>
        </div>
        <div className="flex items-center gap-3">
          <span className={`status-dot ${isConnected ? 'active' : 'inactive'}`} />
          <span className="text-sm text-gray-300">{running ? 'Capturing' : isConnected ? 'Connected' : 'Offline'}</span>
          <button onClick={() => navigate('/pcap')} className="px-3 py-1.5 rounded border border-gray-700 text-gray-300 hover:bg-gray-800">
            Offline PCAP
          </button>
        </div>
      </div>

      {(captureError || backendCaptureError) && (
        <div className="rounded border border-red-500/40 bg-red-900/20 p-3 text-red-400 text-sm">
          {captureError || backendCaptureError}
        </div>
      )}

      <div className="glass-panel rounded-lg p-4">
        <div className="flex flex-wrap items-center gap-3">
          <select
            value={iface}
            onChange={(e) => setIface(e.target.value)}
            className="rounded bg-gray-900 border border-gray-700 p-2 text-sm text-white"
          >
            <option value="">Select interface</option>
            {interfaces.map((i) => (
              <option key={i} value={i}>{i}</option>
            ))}
          </select>
          {!running ? (
            <button onClick={startCapture} disabled={starting} className="px-4 py-2 rounded bg-cyber-600 text-white hover:bg-cyber-500 disabled:opacity-50">
              {starting ? 'Starting...' : 'Start Capture'}
            </button>
          ) : (
            <button onClick={stopCapture} className="px-4 py-2 rounded border border-red-500/40 text-red-400 hover:bg-red-500/10">
              Stop Capture
            </button>
          )}
          <button onClick={loadInterfaces} className="px-3 py-2 rounded border border-gray-700 text-gray-300 hover:bg-gray-800">
            Refresh Interfaces
          </button>
          <span className="text-xs text-gray-400">Interface: {stats?.interface || iface || '-'}</span>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard title="Total Packets" value={String(stats?.stats?.total_packets ?? packets.length)} />
        <MetricCard title="Alerts" value={String(alerts.length)} highlight />
        <MetricCard title="Packets Shown" value={String(packets.length)} />
        <MetricCard title="WS Status" value={isConnected ? 'Connected' : 'Disconnected'} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-panel rounded-lg p-4 lg:col-span-2">
          <h2 className="text-lg font-semibold text-white mb-3">Traffic Rate</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={series}>
                <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                <XAxis dataKey="label" stroke="#9CA3AF" tick={{ fontSize: 12 }} />
                <YAxis stroke="#9CA3AF" tick={{ fontSize: 12 }} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0B0F19', borderColor: '#374151' }}
                  labelStyle={{ color: '#E5E7EB' }}
                  itemStyle={{ color: '#E5E7EB' }}
                />
                <Line type="monotone" dataKey="packets" stroke="#22c55e" strokeWidth={2} dot={false} name="Packets" />
                <Line type="monotone" dataKey="anomalies" stroke="#ef4444" strokeWidth={2} dot={false} name="Anomalies" />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-panel rounded-lg p-4 flex flex-col">
          <h2 className="text-lg font-semibold text-white mb-3">Recent Alerts</h2>
          <div className="flex-1 overflow-auto space-y-2 min-h-[12rem]">
            {alerts.length === 0 && <div className="text-sm text-gray-400">No alerts yet.</div>}
            {alerts.map((alert) => (
              <div key={alert.id} className="rounded border border-gray-800 p-2">
                <div className="flex items-center justify-between">
                  <div className="text-white text-sm">{alert.type}</div>
                  <SeverityBadge severity={alert.severity || 'medium'} />
                </div>
                <div className="text-xs text-gray-400">
                  {new Date((alert.timestamp || Date.now() / 1000) * 1000).toLocaleTimeString()} — {alert.detection}
                </div>
                {alert.source_ip && (
                  <div className="text-xs text-gray-300">
                    {alert.source_ip} → {alert.destination_ip}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="glass-panel rounded-lg p-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-lg font-semibold text-white">Live Traffic</h2>
          <div className="flex gap-2">
            <button onClick={clearPackets} className="px-2 py-1 text-xs rounded border border-gray-700 text-gray-300 hover:bg-gray-800">Clear Packets</button>
            <button onClick={clearAlerts} className="px-2 py-1 text-xs rounded border border-gray-700 text-gray-300 hover:bg-gray-800">Clear Alerts</button>
          </div>
        </div>
        <div className="overflow-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-gray-400 border-b border-gray-800">
                <th className="py-2 pr-4">Time</th>
                <th className="py-2 pr-4">Src</th>
                <th className="py-2 pr-4">Dst</th>
                <th className="py-2 pr-4">Proto</th>
                <th className="py-2 pr-4">Sport</th>
                <th className="py-2 pr-4">Dport</th>
                <th className="py-2 pr-4">Score</th>
                <th className="py-2">Flags</th>
              </tr>
            </thead>
            <tbody>
              {packets.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-gray-500">Waiting for packets from WebSocket.</td>
                </tr>
              )}
              {packets.map((p, idx) => {
                const summary = p.summary || {};
                return (
                  <tr key={idx} className="border-b border-gray-800/60">
                    <td className="py-2 pr-4 text-gray-300">{new Date((p.timestamp || Date.now() / 1000) * 1000).toLocaleTimeString()}</td>
                    <td className="py-2 pr-4 text-gray-300">{summary.src || '-'}</td>
                    <td className="py-2 pr-4 text-gray-300">{summary.dst || '-'}</td>
                    <td className="py-2 pr-4 text-gray-300">{summary.proto ?? '-'}</td>
                    <td className="py-2 pr-4 text-gray-300">{summary.sport ?? '-'}</td>
                    <td className="py-2 pr-4 text-gray-300">{summary.dport ?? '-'}</td>
                    <td className="py-2 pr-4 text-gray-300">{p.score ?? '-'}</td>
                    <td className="py-2 text-gray-300">{summary.tcp_flags || '-'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function MetricCard({ title, value, highlight }: { title: string; value: string; highlight?: boolean }) {
  return (
    <div className="glass-panel rounded-lg p-4">
      <div className="text-xs text-gray-400 uppercase tracking-wider">{title}</div>
      <div className={`mt-1 text-2xl font-bold ${highlight ? 'text-alert-critical' : 'text-white'}`}>
        {value}
      </div>
    </div>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const severityLower = (severity || '').toLowerCase();
  const colorMap: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-400',
    high: 'bg-orange-500/20 text-orange-400',
    medium: 'bg-yellow-500/20 text-yellow-400',
    low: 'bg-emerald-500/20 text-emerald-400',
  };
  const classes = colorMap[severityLower] || 'bg-gray-500/20 text-gray-400';
  return <span className={`px-2 py-0.5 rounded text-xs ${classes}`}>{severity}</span>;
}