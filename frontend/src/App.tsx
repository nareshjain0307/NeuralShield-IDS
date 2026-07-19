import { useEffect } from 'react';
import { HashRouter as Router, Routes, Route, Navigate, NavLink } from 'react-router-dom';
import Dashboard from '@/pages/Dashboard';
import AlertsPage from '@/pages/Alerts';
import ModelsPage from '@/pages/Models';
import PcapPage from '@/pages/PcapAnalysis';
import SettingsPage from '@/pages/Settings';
import { useIdSStore } from '@/store';

function Nav() {
  const link = (to: string, label: string) => (
    <NavLink
      to={to}
      className={({ isActive }) =>
        `px-3 py-1.5 rounded text-sm ${
          isActive ? 'bg-gray-800 text-white' : 'text-gray-300 hover:bg-gray-800'
        }`
      }
    >
      {label}
    </NavLink>
  );
  return (
    <nav className="flex items-center gap-2 mb-6">
      {link('/', 'Dashboard')}
      {link('/alerts', 'Alerts')}
      {link('/models', 'Models')}
      {link('/pcap', 'PCAP')}
      {link('/settings', 'Settings')}
    </nav>
  );
}

function App() {
  const fetchStatus = useIdSStore((s) => s.fetchStatus);

  useEffect(() => {
    fetchStatus();
    const interval = setInterval(fetchStatus, 5000);
    return () => clearInterval(interval);
  }, [fetchStatus]);

  return (
    <Router>
      <div className="min-h-screen bg-black text-gray-100">
        <main className="p-6">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h1 className="text-2xl font-bold text-white">NeuralShield IDS</h1>
              <p className="text-gray-400 text-sm">Real-time ML-powered intrusion detection</p>
            </div>
            <Nav />
          </div>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/alerts" element={<AlertsPage />} />
            <Route path="/models" element={<ModelsPage />} />
            <Route path="/pcap" element={<PcapPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
    </Router>
  );
}

export default App;