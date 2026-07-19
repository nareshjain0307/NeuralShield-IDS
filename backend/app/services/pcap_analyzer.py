import os
import io
import uuid
import time
import tempfile
from typing import Optional, List, Dict, Any
from pathlib import Path

import numpy as np
from scapy.all import rdpcap, sniff, IP, TCP, UDP, ICMP, Raw
import structlog

from app.ml.feature_extractor import PacketFeatureExtractor
from app.ml.anomaly_detector import AnomalyDetector, EnsembleAnomalyDetector
from app.ml.sequence_model import SequenceModel
from app.ml.threat_intel import ThreatIntelligence
from app.ml.explainer import ThreatExplainer
from app.core.config import settings

logger = structlog.get_logger(__name__)


class PcapAnalysisResult:
    def __init__(self, file_id: str, filename: str):
        self.file_id = file_id
        self.filename = filename
        self.total_packets = 0
        self.anomalies: List[Dict[str, Any]] = []
        self.packet_summaries: List[Dict[str, Any]] = []
        self.feature_rows: List[List[float]] = []
        self.error: Optional[str] = None
        self.completed_at: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_id": self.file_id,
            "filename": self.filename,
            "total_packets": self.total_packets,
            "anomaly_count": len(self.anomalies),
            "anomalies": self.anomalies[-200:],
            "packet_summaries": self.packet_summaries[-200:],
            "error": self.error,
            "completed_at": self.completed_at,
        }


class PcapAnalyzer:
    def __init__(self):
        self.feature_extractor = PacketFeatureExtractor(
            sequence_length=settings.SEQUENCE_LENGTH,
            feature_count=settings.FEATURE_COUNT,
        )
        self.anomaly_detector = EnsembleAnomalyDetector(
            model_path=f"{settings.MODEL_PATH}/ensemble"
        )
        self.sequence_model = SequenceModel(
            sequence_length=settings.SEQUENCE_LENGTH,
            feature_count=settings.FEATURE_COUNT,
            model_path=f"{settings.MODEL_PATH}/sequence",
        )
        self.threat_intel = ThreatIntelligence()
        self.explainer = ThreatExplainer(model_path=settings.MODEL_PATH)
        self.results: Dict[str, PcapAnalysisResult] = {}
        self._models_loaded = False

    async def initialize(self):
        if not self._models_loaded:
            try:
                self.anomaly_detector.load_models()
                self.sequence_model.load_models()
                self._models_loaded = True
                logger.info("pcap_analyzer_models_loaded")
            except Exception as e:
                logger.error("pcap_analyzer_model_load_failed", error=str(e))

    def analyze_bytes(self, data: bytes, filename: str = "upload.pcap") -> PcapAnalysisResult:
        file_id = str(uuid.uuid4())
        result = PcapAnalysisResult(file_id=file_id, filename=filename)

        tmp_path: Optional[str] = None
        try:
            suffix = Path(filename).suffix or ".pcap"
            fd, tmp_path = tempfile.mkstemp(suffix=suffix)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)

            packets = rdpcap(tmp_path)
            result.total_packets = len(packets)
            logger.info("pcap_loaded", filename=filename, packets=len(packets))

            sequence_buffer = []
            enriched_ips = {}

            for packet in packets:
                features = self.feature_extractor.extract_features(packet)
                if features is None:
                    continue

                result.feature_rows.append(features.tolist())
                result.packet_summaries.append(self._summarize_packet(packet, features))

                anomaly_result = self.anomaly_detector.predict_single(features)
                seq_result = None
                sequence_buffer.append(features)
                if len(sequence_buffer) > settings.SEQUENCE_LENGTH:
                    sequence_buffer = sequence_buffer[-settings.SEQUENCE_LENGTH :]
                if len(sequence_buffer) == settings.SEQUENCE_LENGTH:
                    seq_result = self.sequence_model.predict_single(
                        np.array(sequence_buffer, dtype=np.float32)
                    )

                detection = self._choose_detection(anomaly_result, seq_result)
                if detection and detection.get("is_anomaly"):
                    explanation = self.explainer.explain_prediction(features, detection)
                    alert = self._build_alert(packet, features, detection, explanation)
                    result.anomalies.append(alert)

                    src = alert.get("source_ip")
                    if src and src not in enriched_ips:
                        try:
                            loop = __import__("asyncio").get_event_loop()
                            enriched_ips[src] = loop.run_until_complete(
                                self.threat_intel.enrich_ip(src)
                            )
                        except RuntimeError:
                            enriched_ips[src] = None
                    if src and enriched_ips.get(src):
                        alert["threat_intel"] = enriched_ips[src]

            result.completed_at = time.time()
            logger.info(
                "pcap_analysis_complete",
                file_id=file_id,
                packets=result.total_packets,
                anomalies=len(result.anomalies),
            )
            return result

        except Exception as e:
            result.error = str(e)
            result.completed_at = time.time()
            logger.error("pcap_analysis_failed", filename=filename, error=str(e))
            return result
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    def analyze_path(self, path: str) -> PcapAnalysisResult:
        data = Path(path).read_bytes()
        return self.analyze_bytes(data, filename=Path(path).name)

    def get_result(self, file_id: str) -> Optional[Dict[str, Any]]:
        result = self.results.get(file_id)
        return result.to_dict() if result else None

    def _choose_detection(self, anomaly_result: Dict[str, Any], seq_result: Optional[Dict[str, Any]]):
        if seq_result and seq_result.get("is_anomaly") and seq_result.get("score", 0) > 0.8:
            return {
                "is_anomaly": True,
                "score": max(anomaly_result.get("score", 0), seq_result.get("score", 0)),
                "confidence": max(anomaly_result.get("confidence", 0), seq_result.get("confidence", 0)),
                "threshold": anomaly_result.get("threshold", 0),
                "supervised_prob": anomaly_result.get("supervised_prob"),
                "detection": "sequence",
            }
        if anomaly_result.get("is_anomaly") and anomaly_result.get("score", 0) > 0.7:
            out = dict(anomaly_result)
            out["detection"] = "anomaly"
            return out
        return None

    def _build_alert(self, packet, features, detection: Dict[str, Any], explanation: Dict[str, Any]) -> Dict[str, Any]:
        alert = {
            "id": str(uuid.uuid4()),
            "timestamp": time.time(),
            "type": "anomaly_detected",
            "detection": detection.get("detection", "unknown"),
            "severity": self._score_to_severity(detection.get("score", 0)),
            "ml_result": detection,
            "packet_summary": self._summarize_packet(packet, features),
            "features": features.tolist(),
            "explanation": explanation,
        }
        if IP in packet:
            ip = packet[IP]
            alert["source_ip"] = ip.src
            alert["destination_ip"] = ip.dst
        return alert

    def _summarize_packet(self, packet, features) -> Dict[str, Any]:
        summary = {
            "length": len(packet),
            "layers": [layer.__name__ for layer in packet.layers()],
            "features": features.tolist() if hasattr(features, "tolist") else list(features),
        }
        if IP in packet:
            ip = packet[IP]
            summary["src"] = ip.src
            summary["dst"] = ip.dst
            summary["proto"] = ip.proto
            summary["ttl"] = ip.ttl
        if TCP in packet:
            tcp = packet[TCP]
            summary["sport"] = tcp.sport
            summary["dport"] = tcp.dport
            summary["tcp_flags"] = str(tcp.flags)
        elif UDP in packet:
            udp = packet[UDP]
            summary["sport"] = udp.sport
            summary["dport"] = udp.dport
        if Raw in packet:
            payload = bytes(packet[Raw])
            summary["payload_len"] = len(payload)
            summary["payload_entropy"] = self._quick_entropy(payload)
        return summary

    def _quick_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        probs = [f / len(data) for f in freq if f > 0]
        return float(-sum(p * __import__("math").log2(p) for p in probs))

    def _score_to_severity(self, score: float) -> str:
        if score >= 0.9:
            return "critical"
        if score >= 0.8:
            return "high"
        if score >= 0.7:
            return "medium"
        return "low"
