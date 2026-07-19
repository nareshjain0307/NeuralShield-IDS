import asyncio
import threading
import time
import uuid
from typing import Optional, Dict, Any, Callable
from collections import deque
import numpy as np
import structlog

from scapy.all import sniff, get_if_list, conf
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP

from app.ml.feature_extractor import PacketFeatureExtractor
from app.ml.anomaly_detector import AnomalyDetector, EnsembleAnomalyDetector
from app.ml.sequence_model import SequenceModel
from app.ml.threat_intel import ThreatIntelligence
from app.ml.explainer import ThreatExplainer
from app.core.config import settings

logger = structlog.get_logger(__name__)

class PacketCaptureEngine:
    def __init__(self, alert_callback: Optional[Callable] = None):
        self.alert_callback = alert_callback
        self.is_running = False
        self.capture_thread: Optional[threading.Thread] = None
        self.event_loop: Optional[asyncio.AbstractEventLoop] = None
        
        self.feature_extractor = PacketFeatureExtractor(
            sequence_length=settings.SEQUENCE_LENGTH,
            feature_count=settings.FEATURE_COUNT
        )
        
        self.anomaly_detector = EnsembleAnomalyDetector(model_path=f"{settings.MODEL_PATH}/ensemble")
        self.sequence_model = SequenceModel(
            sequence_length=settings.SEQUENCE_LENGTH,
            feature_count=settings.FEATURE_COUNT,
            model_path=f"{settings.MODEL_PATH}/sequence"
        )
        self.threat_intel = ThreatIntelligence()
        self.explainer = ThreatExplainer(model_path=settings.MODEL_PATH)
        
        self.packet_buffer = deque(maxlen=settings.PACKET_BUFFER_SIZE)
        self.sequence_buffer: deque = deque(maxlen=settings.SEQUENCE_LENGTH)
        self.alert_history: deque = deque(maxlen=1000)
        self.stats = {
            'total_packets': 0,
            'anomalies_detected': 0,
            'false_positives': 0,
            'blocks_triggered': 0,
            'start_time': None,
        }
        self.background_data: Optional[np.ndarray] = None
        self.capture_error: Optional[str] = None
        
    def start(self):
        if self.is_running:
            logger.warning("capture_already_running")
            return
            
        logger.info("starting_capture_engine", interface=settings.INTERFACE)
        self.is_running = True
        self.stats['start_time'] = time.time()
        
        self.capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.capture_thread.start()
        
        asyncio.create_task(self._initialize_ml())
        
    def stop(self):
        logger.info("stopping_capture_engine")
        self.is_running = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
        
    def _capture_loop(self):
        try:
            sniff(
                iface=settings.INTERFACE,
                prn=self._process_packet,
                store=False,
                filter=settings.CAPTURE_FILTER,
                stop_filter=lambda _: not self.is_running,
            )
        except Exception as e:
            self.capture_error = str(e)
            self.is_running = False
            logger.error("capture_error", error=str(e))
            
    def _process_packet(self, packet):
        if not self.is_running:
            return
            
        try:
            features = self.feature_extractor.extract_features(packet)
            if features is None:
                return
                
            self.packet_buffer.append({
                'timestamp': time.time(),
                'features': features.tolist(),
                'summary': self._get_packet_summary(packet),
            })
            
            self.sequence_buffer.append(features)
            
            if len(self.sequence_buffer) >= settings.SEQUENCE_LENGTH and getattr(self.sequence_model, 'model', None) is not None:
                sequence = np.array(list(self.sequence_buffer))
                seq_result = self.sequence_model.predict_single(sequence)
                if seq_result.get('is_anomaly', False) and seq_result.get('score', 0) > 0.8:
                    self._trigger_alert(features, seq_result, packet, "sequence")
                self.sequence_buffer.clear()
                
            anomaly_result = self.anomaly_detector.predict_single(features)
            if anomaly_result.get('is_anomaly', False) and anomaly_result.get('score', 0) > 0.7:
                self._trigger_alert(features, anomaly_result, packet, "anomaly")
                
            self.stats['total_packets'] += 1
                
        except Exception as e:
            logger.error("packet_processing_failed", error=str(e))
            
    def _get_packet_summary(self, packet) -> Dict:
        summary = {'layers': [layer.__name__ for layer in packet.layers()]}
        if IP in packet:
            ip = packet[IP]
            summary['src'] = ip.src
            summary['dst'] = ip.dst
            summary['proto'] = ip.proto
        if TCP in packet:
            summary['sport'] = packet[TCP].sport
            summary['dport'] = packet[TCP].dport
        elif UDP in packet:
            summary['sport'] = packet[UDP].sport
            summary['dport'] = packet[UDP].dport
        return summary
    
    def _trigger_alert(self, features, ml_result, packet, detection_type):
        alert = {
            'id': str(uuid.uuid4()),
            'timestamp': time.time(),
            'type': 'anomaly_detected',
            'detection': detection_type,
            'ml_result': ml_result,
            'packet_summary': self._get_packet_summary(packet),
            'features': features.tolist(),
        }
        
        if IP in packet:
            ip = packet[IP]
            alert['source_ip'] = ip.src
            alert['destination_ip'] = ip.dst
        
        self.alert_history.append(alert)
        self.stats['anomalies_detected'] += 1
        
        logger.warning("alert_triggered", alert_id=alert['id'], detection=detection_type, score=ml_result.get('score', 0))
        
        explanation = self.explainer.explain_prediction(features, ml_result)
        alert['explanation'] = explanation
        
        if self.alert_callback:
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(self.alert_callback(alert))
            except RuntimeError:
                asyncio.run(self.alert_callback(alert))
    
    async def _initialize_ml(self):
        try:
            self.anomaly_detector.load_models()
            self.sequence_model.load_models()
            logger.info("ml_models_loaded", iforest=self.anomaly_detector.is_trained, sequence=self.sequence_model.is_trained)
        except Exception as e:
            logger.error("ml_init_failed", error=str(e))
            self._generate_synthetic_training_data()
            
    def _generate_synthetic_training_data(self):
        logger.info("generating_synthetic_training_data")
        np.random.seed(42)
        n_samples = 10000
        n_features = settings.FEATURE_COUNT
        normal_data = np.random.randn(n_samples, n_features) * 0.5 + 2.0
        normal_data[:, 0] = np.abs(normal_data[:, 0]) + 40
        normal_data[:, 2] = np.random.choice([6, 17, 1], n_samples)
        normal_data[:, 21] = np.random.uniform(0, 24, n_samples)
        
        self.anomaly_detector.train(normal_data)
        logger.info("synthetic_training_completed")
        
    def get_status(self) -> Dict:
        return {
            'is_running': self.is_running,
            'interface': settings.INTERFACE,
            'stats': self.stats,
            'models': {
                'anomaly_detector': self.anomaly_detector.is_trained,
                'sequence_model': self.sequence_model.is_trained,
                'threat_intel': True,
                'explainer': self.explainer.is_initialized,
            },
            'buffer_size': len(self.packet_buffer),
            'sequence_size': len(self.sequence_buffer),
            'capture_error': self.capture_error,
        }
