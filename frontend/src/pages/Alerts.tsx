import { useIdSStore } from '@/store';
import { idsApi } from '@/services/api';

export default function AlertsPage() {
  const alerts = useIdSStore((s) => s.alerts);
  const acknowledgeAlert = useIdSStore((s) => s.acknowledgeAlert);

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-white">Alerts</h1>
      <div className="space-y-3">
        {alerts.length === 0 && (
          <div className="glass-panel rounded-lg p-6 text-gray-400 text-sm">No alerts yet.</div>
        )}
        {alerts.map((alert) => (
          <div key={alert.id} className="glass-panel rounded-lg p-4">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-white font-medium">{alert.type}</div>
                <div className="text-xs text-gray-400">
                  {new Date(alert.timestamp * 1000).toLocaleString()} — {alert.detection}
                </div>
              </div>
              <div className="flex items-center gap-2">
                <SeverityBadge severity={alert.severity} />
                {!alert.acknowledged && (
                  <button
                    onClick={() => acknowledgeAlert(alert.id)}
                    className="px-2 py-1 text-xs rounded border border-cyber-500/40 text-cyber-400 hover:bg-cyber-500/10"
                  >
                    Ack
                  </button>
                )}
              </div>
            </div>
            {alert.source_ip && (
              <div className="mt-2 text-xs text-gray-300">
                Source: {alert.source_ip} → Dest: {alert.destination_ip}
              </div>
            )}
            {alert.explanation?.summary && (
              <div className="mt-2 text-sm text-gray-300">{alert.explanation.summary}</div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const colorMap: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-400',
    high: 'bg-orange-500/20 text-orange-400',
    medium: 'bg-yellow-500/20 text-yellow-400',
    low: 'bg-emerald-500/20 text-emerald-400',
  };
  const classes = colorMap[severity] || 'bg-gray-500/20 text-gray-400';
  return <span className={`px-2 py-0.5 rounded text-xs ${classes}`}>{severity}</span>;
}