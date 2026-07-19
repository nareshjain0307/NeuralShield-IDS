import { useState } from 'react';
import { idsApi } from '@/services/api';

export default function SettingsPage() {
  const [vt, setVt] = useState('');
  const [abuse, setAbuse] = useState('');
  const [iface, setIface] = useState('');
  const [autoBlock, setAutoBlock] = useState(false);
  const [message, setMessage] = useState('');

  const onSave = async () => {
    try {
      await idsApi.updateSettings({
        virustotal_api_key: vt || undefined,
        abuseipdb_api_key: abuse || undefined,
        interface: iface || undefined,
        enable_auto_block: autoBlock,
      });
      setMessage('Settings updated');
      setTimeout(() => setMessage(''), 2000);
    } catch (e: any) {
      setMessage(e?.response?.data?.detail || 'Failed to update settings');
    }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-white">Settings</h1>
      <div className="glass-panel rounded-lg p-6 space-y-4">
        <div>
          <label className="block text-sm text-gray-300 mb-1">VirusTotal API Key</label>
          <input
            value={vt}
            onChange={(e) => setVt(e.target.value)}
            placeholder="vt_..."
            className="w-full rounded bg-gray-900 border border-gray-700 p-2 text-sm text-white"
          />
        </div>
        <div>
          <label className="block text-sm text-gray-300 mb-1">AbuseIPDB API Key</label>
          <input
            value={abuse}
            onChange={(e) => setAbuse(e.target.value)}
            placeholder="key..."
            className="w-full rounded bg-gray-900 border border-gray-700 p-2 text-sm text-white"
          />
        </div>
        <div>
          <label className="block text-sm text-gray-300 mb-1">Capture Interface</label>
          <input
            value={iface}
            onChange={(e) => setIface(e.target.value)}
            placeholder="eth0 / wlan0"
            className="w-full rounded bg-gray-900 border border-gray-700 p-2 text-sm text-white"
          />
        </div>
        <label className="flex items-center gap-2 text-sm text-gray-300">
          <input type="checkbox" checked={autoBlock} onChange={(e) => setAutoBlock(e.target.checked)} />
          Enable auto-block
        </label>
        <button onClick={onSave} className="px-4 py-2 rounded bg-cyber-600 text-white hover:bg-cyber-500">
          Save Settings
        </button>
        {message && <div className="text-sm text-gray-300">{message}</div>}
      </div>
    </div>
  );
}