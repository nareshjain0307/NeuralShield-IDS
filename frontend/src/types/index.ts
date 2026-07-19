export interface EngineStatus {
  is_running: boolean;
  interface: string;
  stats: {
    total_packets: number;
    anomalies_detected: number;
    false_positives: number;
    blocks_triggered: number;
    start_time: number;
  };
  models: Record<string, boolean>;
  buffer_size: number;
  sequence_size: number;
  capture_error?: string;
}

export interface Alert {
  id: string;
  timestamp: number;
  type: string;
  detection: string;
  severity: string;
  packet_summary: Record<string, any>;
  features?: number[];
  explanation?: {
    top_features: Array<{
      name: string;
      value: number;
      shap_value: number;
      impact: string;
    }>;
    risk_factors: Array<{
      factor: string;
      severity: string;
      detail: string;
    }>;
    mitigation: Array<{
      action: string;
      target: string;
      duration?: number;
      reason: string;
    }>;
    summary: string;
    confidence: number;
  };
  source_ip?: string;
  destination_ip?: string;
  ml_result?: Record<string, any>;
}

export interface ThreatIntel {
  ip: string;
  threat_score: number;
  is_known_malicious: boolean;
  country?: string;
  org?: string;
  sources: string[];
}

export interface DetectionRequest {
  features: number[];
}

export interface DetectionResult {
  is_anomaly: boolean;
  score: number;
  confidence: number;
  threshold: number;
  explanation?: any;
  supervised_prob?: number;
}
