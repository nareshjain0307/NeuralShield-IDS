import { useIdSStore } from '@/store';

export default function ModelsPage() {
  const engineStatus = useIdSStore((s) => s.engineStatus);

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-white">Models</h1>
      <div className="glass-panel rounded-lg p-4 space-y-3 text-sm">
        <ModelRow label="Anomaly Detector" active={!!engineStatus?.models?.anomaly_detector} detail="Isolation Forest + XGBoost ensemble" />
        <ModelRow label="Sequence Model" active={!!engineStatus?.models?.sequence_model} detail="LSTM attention autoencoder" />
        <ModelRow label="Threat Intel" active={!!engineStatus?.models?.threat_intel} detail="AbuseIPDB / VirusTotal enrichments" />
        <ModelRow label="Explainer" active={!!engineStatus?.models?.explainer} detail="SHAP-based explanations" />
      </div>
    </div>
  );
}

function ModelRow({ label, active, detail }: { label: string; active: boolean; detail: string }) {
  return (
    <div className="flex items-center justify-between">
      <div>
        <div className="text-white">{label}</div>
        <div className="text-gray-400">{detail}</div>
      </div>
      <span className={`status-dot ${active ? 'active' : 'inactive'}`} />
    </div>
  );
}