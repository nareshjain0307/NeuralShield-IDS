import numpy as np
import joblib
import os
import structlog
from typing import Dict, List, Optional, Any
from app.core.config import settings

HAS_SHAP = False
try:
    import shap
    HAS_SHAP = True
except Exception:
    HAS_SHAP = False

logger = structlog.get_logger(__name__)

FEATURE_NAMES = [
    "packet_length", "ttl", "protocol", "payload_len", "df_flag", "mf_flag",
    "sport", "dport", "seq", "ack", "dataofs", "tcp_flags", "window", "tcp_payload_len",
    "udp_len", "icmp_type", "icmp_code",
    "payload_entropy", "shellcode_score", "sql_inj_score", "xss_score",
    "time_of_day", "unique_ips", "unique_ports",
    "flow_packets", "flow_mean_len", "flow_std_len", "flow_bytes_sum", "flow_mean_bytes",
    "mean_interval", "std_interval", "min_interval", "max_interval",
    "flow_duration", "flow_packets_per_sec", "flow_flags_count",
    "port_scan_count", "connection_count",
]

class ThreatExplainer:
    def __init__(self, model_path: str = "/home/xploit/Desktop/intership/ids_project/data/models"):
        self.model_path = model_path
        self.feature_names = FEATURE_NAMES[:settings.FEATURE_COUNT]
        self.explainer: Optional[Any] = None
        self.background_data: Optional[np.ndarray] = None
        self.is_initialized = False
        
    def initialize(self, model, background_data: np.ndarray):
        if not HAS_SHAP:
            logger.warning("shap_not_available")
            return
        try:
            self.background_data = background_data[:100]
            self.explainer = shap.KernelExplainer(model.predict_single, self.background_data)
            self.is_initialized = True
            logger.info("shap_explainer_initialized", background_samples=len(self.background_data))
        except Exception as e:
            logger.error("shap_init_failed", error=str(e))
            self.is_initialized = False
    
    def explain_prediction(self, features: np.ndarray, prediction_result: Dict) -> Dict:
        explanation = {
            'top_features': [],
            'risk_factors': [],
            'mitigation': [],
            'summary': "Analysis pending",
            'confidence': prediction_result.get('confidence', 0),
        }
        
        if features.shape[-1] != len(self.feature_names):
            flat = features.flatten()
            features = flat[:len(self.feature_names)]
            if len(features) < len(self.feature_names):
                features = np.pad(features, (0, len(self.feature_names) - len(features)))
        
        if self.is_initialized and self.explainer is not None:
            try:
                import warnings
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    shap_values = self.explainer.shap_values(features.reshape(1, -1))[0]
                indices = np.argsort(np.abs(shap_values))[::-1][:5]
                explanation['top_features'] = [
                    {
                        'name': self.feature_names[i] if i < len(self.feature_names) else f"feature_{i}",
                        'value': float(features[i]),
                        'shap_value': float(shap_values[i]),
                        'impact': 'increases' if shap_values[i] > 0 else 'decreases',
                    }
                    for i in indices
                ]
            except Exception as e:
                logger.error("shap_explanation_failed", error=str(e))
        
        if prediction_result.get('is_anomaly', False):
            if prediction_result.get('supervised_prob', 0) > 0.8:
                explanation['risk_factors'].append({'factor': 'ML Classification', 'severity': 'high', 'detail': 'Supervised model indicates high threat probability'})
            if prediction_result.get('score', 0) > 0.9:
                explanation['risk_factors'].append({'factor': 'Anomaly Score', 'severity': 'high', 'detail': 'Severe deviation from normal behavior'})
            
            entropy_idx = self.feature_names.index('payload_entropy') if 'payload_entropy' in self.feature_names else -1
            if entropy_idx >= 0 and float(features[entropy_idx]) > 6.0:
                explanation['risk_factors'].append({'factor': 'High Payload Entropy', 'severity': 'medium', 'detail': 'Payload appears encrypted or obfuscated'})
            
            sql_idx = self.feature_names.index('sql_inj_score') if 'sql_inj_score' in self.feature_names else -1
            if sql_idx >= 0 and float(features[sql_idx]) > 0.3:
                explanation['risk_factors'].append({'factor': 'SQL Injection Pattern', 'severity': 'high', 'detail': 'Potential SQL injection attack detected'})
            
            xss_idx = self.feature_names.index('xss_score') if 'xss_score' in self.feature_names else -1
            if xss_idx >= 0 and float(features[xss_idx]) > 0.3:
                explanation['risk_factors'].append({'factor': 'XSS Pattern', 'severity': 'medium', 'detail': 'Potential cross-site scripting attempt'})
            
            shell_idx = self.feature_names.index('shellcode_score') if 'shellcode_score' in self.feature_names else -1
            if shell_idx >= 0 and float(features[shell_idx]) > 0.2:
                explanation['risk_factors'].append({'factor': 'Shellcode Signature', 'severity': 'high', 'detail': 'Shellcode-like patterns detected'})
            
            if prediction_result.get('score', 0) > 0.9:
                explanation['mitigation'].append({'action': 'block', 'target': 'source_ip', 'duration': 3600, 'reason': 'High confidence attack'})
                explanation['mitigation'].append({'action': 'alert', 'target': 'soc_team', 'reason': 'Immediate SOC notification required'})
            elif prediction_result.get('score', 0) > 0.7:
                explanation['mitigation'].append({'action': 'monitor', 'target': 'source_ip', 'duration': 1800, 'reason': 'Elevated threat level'})
                explanation['mitigation'].append({'action': 'alert', 'target': 'soc_team', 'reason': 'Notify SOC for investigation'})
            
            if prediction_result.get('supervised_prob', 0) > 0.8 and prediction_result.get('confidence', 0) > 0.8:
                explanation['summary'] = "High confidence attack detected. Multiple threat indicators present. Immediate action recommended."
            elif prediction_result.get('score', 0) > 0.9:
                explanation['summary'] = "Severe anomaly detected with high probability. Recommended to isolate and investigate."
            else:
                explanation['summary'] = "Potential threat detected. Recommend monitoring and deeper packet inspection."
        else:
            explanation['summary'] = "Traffic appears normal. No significant anomalies detected."
        
        return explanation