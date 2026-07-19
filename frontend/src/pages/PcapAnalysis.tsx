import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { idsApi } from '@/services/api';

type AnalysisJob = {
  file_id: string;
  filename: string;
  total_packets: number;
  anomaly_count: number;
  completed_at: number | null;
  error?: string | null;
};

export default function PcapPage() {
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [jobs, setJobs] = useState<AnalysisJob[]>([]);
  const [selected, setSelected] = useState<AnalysisJob | null>(null);
  const [result, setResult] = useState<any>(null);
  const navigate = useNavigate();

  const onUpload = async () => {
    if (!file) return;
    setUploading(true);
    try {
      const res = await idsApi.uploadPcap(file);
      setJobs((prev) => [res, ...prev]);
      setSelected(res);
      setResult(null);
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Upload failed');
    } finally {
      setUploading(false);
    }
  };

  const loadResult = async (job: AnalysisJob) => {
    setSelected(job);
    setResult(null);
    try {
      const data = await idsApi.getPcapAnalysis(job.file_id);
      setResult(data);
    } catch (e: any) {
      alert(e?.response?.data?.detail || 'Failed to load result');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Offline PCAP Analysis</h1>
          <p className="text-gray-400 text-sm">Upload `.pcap` / `.pcapng` and run the same ML detection stack.</p>
        </div>
        <button onClick={() => navigate('/')} className="px-3 py-1.5 rounded border border-gray-700 text-gray-300 hover:bg-gray-800">
          Back
        </button>
      </div>

      <div className="glass-panel rounded-lg p-6">
        <div className="flex items-center gap-4">
          <label className="flex-1 cursor-pointer">
            <div className="rounded border border-dashed border-gray-600 p-4 text-center text-sm text-gray-300 hover:border-gray-400">
              {file ? file.name : 'Select or drop a PCAP file'}
            </div>
            <input
              type="file"
              accept=".pcap,.pcapng"
              className="hidden"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
            />
          </label>
          <button
            onClick={onUpload}
            disabled={!file || uploading}
            className="px-4 py-2 rounded bg-cyber-600 text-white disabled:opacity-50 hover:bg-cyber-500"
          >
            {uploading ? 'Analyzing...' : 'Analyze'}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-1 glass-panel rounded-lg p-4 space-y-2">
          <h2 className="text-lg font-semibold text-white">Recent Analyses</h2>
          {jobs.length === 0 && (
            <div className="text-sm text-gray-400">No analyses yet.</div>
          )}
          {jobs.map((job) => (
            <button
              key={job.file_id}
              onClick={() => loadResult(job)}
              className={`w-full text-left rounded p-3 border ${
                selected?.file_id === job.file_id ? 'border-cyber-500/60 bg-cyber-500/10' : 'border-gray-800 hover:border-gray-600'
              }`}
            >
              <div className="text-white text-sm">{job.filename}</div>
              <div className="text-xs text-gray-400">
                {job.total_packets} packets • {job.anomaly_count} anomalies
                {job.error ? ` • Error: ${job.error}` : ''}
              </div>
              <div className="text-xs text-gray-500">
                {job.completed_at ? new Date(job.completed_at * 1000).toLocaleString() : 'In progress'}
              </div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-2 glass-panel rounded-lg p-4">
          <h2 className="text-lg font-semibold text-white mb-3">Analysis Result</h2>
          {!selected && (
            <div className="text-sm text-gray-400">Select an analysis to view details.</div>
          )}
          {selected && !result && (
            <div className="text-sm text-gray-400">Loading result...</div>
          )}
          {selected && result && (
            <div className="space-y-4">
              <div className="grid grid-cols-3 gap-4 text-sm">
                <Metric label="Packets" value={String(result.total_packets ?? 0)} />
                <Metric label="Anomalies" value={String(result.anomaly_count ?? 0)} highlight />
                <Metric label="Status" value={result.error ? 'Failed' : 'Completed'} />
              </div>

              {result.error && (
                <div className="text-sm text-red-400">{result.error}</div>
              )}

              <div className="space-y-2">
                <h3 className="text-white font-medium">Anomalies</h3>
                {result.anomalies?.length === 0 && (
                  <div className="text-sm text-gray-400">No anomalies detected.</div>
                )}
                {result.anomalies?.map((alert: any) => (
                  <div key={alert.id} className="rounded border border-gray-800 p-3">
                    <div className="flex items-center justify-between">
                      <div className="text-white text-sm">{alert.type}</div>
                      <SeverityBadge severity={alert.severity} />
                    </div>
                    <div className="text-xs text-gray-400 mt-1">
                      {new Date(alert.timestamp * 1000).toLocaleString()} • {alert.detection}
                    </div>
                    {alert.source_ip && (
                      <div className="text-xs text-gray-300 mt-1">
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
          )}
        </div>
      </div>
    </div>
  );
}

function Metric({ label, value, highlight }: { label: string; value: string; highlight?: boolean }) {
  return (
    <div className="glass-panel rounded p-3">
      <div className="text-xs text-gray-400 uppercase tracking-wider">{label}</div>
      <div className={`mt-1 text-xl font-bold ${highlight ? 'text-alert-critical' : 'text-white'}`}>{value}</div>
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