import numpy as np
import pandas as pd
from scapy.all import IP, TCP, UDP, ICMP, Raw, Ether, ARP, DNS, DNSQR, DNSRR
from scapy.layers.http import HTTPRequest, HTTPResponse
import hashlib
import time
from collections import defaultdict, deque
from typing import Dict, List, Optional, Tuple
import structlog

logger = structlog.get_logger(__name__)

class PacketFeatureExtractor:
    def __init__(self, sequence_length: int = 50, feature_count: int = 25):
        self.sequence_length = sequence_length
        self.feature_count = feature_count
        self.flow_stats = defaultdict(lambda: {
            'packets': deque(maxlen=sequence_length),
            'bytes': deque(maxlen=sequence_length),
            'timestamps': deque(maxlen=sequence_length),
            'flags': defaultdict(int),
            'start_time': None,
            'last_time': None,
        })
        self.global_stats = {
            'total_packets': 0,
            'total_bytes': 0,
            'unique_ips': set(),
            'unique_ports': set(),
            'protocols': defaultdict(int),
        }
        self.port_scan_tracker = defaultdict(set)
        self.connection_tracker = defaultdict(int)
        
    def extract_features(self, packet) -> Optional[np.ndarray]:
        try:
            features = self._extract_packet_features(packet)
            if features is None:
                return None
            
            flow_key = self._get_flow_key(packet)
            self._update_flow_stats(flow_key, packet, features)
            self._update_global_stats(packet, features)
            
            flow_features = self._compute_flow_features(flow_key)
            combined = np.concatenate([features, flow_features])
            
            if len(combined) > self.feature_count:
                combined = combined[:self.feature_count]
            elif len(combined) < self.feature_count:
                combined = np.pad(combined, (0, self.feature_count - len(combined)))
            
            return combined.astype(np.float32)
        except Exception as e:
            logger.error("feature_extraction_failed", error=str(e))
            return None
    
    def _extract_packet_features(self, packet) -> Optional[np.ndarray]:
        features = []
        
        if IP in packet:
            ip = packet[IP]
            features.extend([
                len(packet),
                ip.ttl,
                ip.proto,
                len(ip.payload) if ip.payload else 0,
                1 if ip.flags & 0x01 else 0,
                1 if ip.flags & 0x02 else 0,
            ])
            self.global_stats['unique_ips'].add(ip.src)
            self.global_stats['unique_ips'].add(ip.dst)
            self.global_stats['protocols'][ip.proto] += 1
            
            if TCP in packet:
                tcp = packet[TCP]
                features.extend([
                    tcp.sport,
                    tcp.dport,
                    tcp.seq,
                    tcp.ack,
                    tcp.dataofs,
                    tcp.flags,
                    tcp.window,
                    len(tcp.payload) if tcp.payload else 0,
                ])
                self.global_stats['unique_ports'].add(tcp.sport)
                self.global_stats['unique_ports'].add(tcp.dport)
                self.port_scan_tracker[ip.src].add(tcp.dport)
                flow_key = (ip.src, ip.dst, tcp.sport, tcp.dport, 'TCP')
                
            elif UDP in packet:
                udp = packet[UDP]
                features.extend([
                    udp.sport,
                    udp.dport,
                    udp.len,
                    0, 0, 0, 0, 0,
                ])
                self.global_stats['unique_ports'].add(udp.sport)
                self.global_stats['unique_ports'].add(udp.dport)
                self.port_scan_tracker[ip.src].add(udp.dport)
                flow_key = (ip.src, ip.dst, udp.sport, udp.dport, 'UDP')
                
            elif ICMP in packet:
                icmp = packet[ICMP]
                features.extend([
                    icmp.type,
                    icmp.code,
                    0, 0, 0, 0, 0, 0,
                ])
                flow_key = (ip.src, ip.dst, 0, 0, 'ICMP')
            else:
                features.extend([0] * 8)
                flow_key = (ip.src, ip.dst, 0, 0, str(ip.proto))
        else:
            features.extend([0] * 14)
            flow_key = ("0.0.0.0", "0.0.0.0", 0, 0, "OTHER")
        
        if Raw in packet:
            payload = bytes(packet[Raw])
            features.extend([
                len(payload),
                self._calculate_entropy(payload),
                self._detect_shellcode(payload),
                self._detect_sql_injection(payload),
                self._detect_xss(payload),
            ])
        else:
            features.extend([0, 0, 0, 0, 0])
        
        features.append(time.time() % 86400)
        features.append(len(self.global_stats['unique_ips']))
        features.append(len(self.global_stats['unique_ports']))
        
        return np.array(features, dtype=np.float32)
    
    def _get_flow_key(self, packet) -> Tuple:
        if IP in packet:
            ip = packet[IP]
            if TCP in packet:
                tcp = packet[TCP]
                return (ip.src, ip.dst, tcp.sport, tcp.dport, 'TCP')
            elif UDP in packet:
                udp = packet[UDP]
                return (ip.src, ip.dst, udp.sport, udp.dport, 'UDP')
            elif ICMP in packet:
                return (ip.src, ip.dst, 0, 0, 'ICMP')
        return ("0.0.0.0", "0.0.0.0", 0, 0, "OTHER")
    
    def _update_flow_stats(self, flow_key: Tuple, packet, features: np.ndarray):
        flow = self.flow_stats[flow_key]
        now = time.time()
        
        if flow['start_time'] is None:
            flow['start_time'] = now
        flow['last_time'] = now
        
        flow['packets'].append(len(packet))
        flow['bytes'].append(len(packet[Raw]) if Raw in packet else 0)
        flow['timestamps'].append(now)
        
        if TCP in packet:
            flow['flags'][packet[TCP].flags] += 1
        
        self.connection_tracker[flow_key] += 1
    
    def _update_global_stats(self, packet, features: np.ndarray):
        self.global_stats['total_packets'] += 1
        self.global_stats['total_bytes'] += len(packet)
    
    def _compute_flow_features(self, flow_key: Tuple) -> np.ndarray:
        flow = self.flow_stats[flow_key]
        features = []
        
        if len(flow['packets']) > 0:
            features.extend([
                len(flow['packets']),
                np.mean(flow['packets']),
                np.std(flow['packets']) if len(flow['packets']) > 1 else 0,
                np.sum(flow['bytes']),
                np.mean(flow['bytes']) if flow['bytes'] else 0,
            ])
            
            if len(flow['timestamps']) > 1:
                intervals = np.diff(list(flow['timestamps']))
                features.extend([
                    np.mean(intervals),
                    np.std(intervals) if len(intervals) > 1 else 0,
                    np.min(intervals),
                    np.max(intervals),
                ])
            else:
                features.extend([0, 0, 0, 0])
            
            duration = flow['last_time'] - flow['start_time'] if flow['start_time'] and flow['last_time'] else 0
            features.append(duration)
            features.append(len(flow['packets']) / duration if duration > 0 else 0)
            features.append(sum(flow['flags'].values()))
        else:
            features.extend([0] * 11)
        
        port_count = len(self.port_scan_tracker.get(flow_key[0], set()))
        features.append(port_count)
        features.append(self.connection_tracker.get(flow_key, 0))
        
        return np.array(features, dtype=np.float32)
    
    def _calculate_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        freq = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        prob = freq / len(data)
        prob = prob[prob > 0]
        return float(-np.sum(prob * np.log2(prob)))
    
    def _detect_shellcode(self, data: bytes) -> float:
        shellcode_signatures = [
            b'\x90' * 10,
            b'\x31\xc0',
            b'\x31\xdb',
            b'\xcd\x80',
            b'\x0f\x05',
            b'\x48\x31\xc0',
            b'\x48\x31\xff',
        ]
        score = 0.0
        for sig in shellcode_signatures:
            if sig in data:
                score += 0.2
        return min(score, 1.0)
    
    def _detect_sql_injection(self, data: bytes) -> float:
        sql_patterns = [
            b'UNION SELECT', b'OR 1=1', b'DROP TABLE', b'INSERT INTO',
            b'DELETE FROM', b'SELECT *', b'--', b';--', b'OR \'1\'=\'1',
            b'WAITFOR DELAY', b'BENCHMARK(', b'SLEEP(',
        ]
        data_upper = data.upper()
        score = 0.0
        for pattern in sql_patterns:
            if pattern in data_upper:
                score += 0.15
        return min(score, 1.0)
    
    def _detect_xss(self, data: bytes) -> float:
        xss_patterns = [
            b'<script', b'javascript:', b'onerror=', b'onload=',
            b'alert(', b'document.cookie', b'eval(', b'<img',
            b'<svg', b'onmouseover', b'onfocus',
        ]
        data_lower = data.lower()
        score = 0.0
        for pattern in xss_patterns:
            if pattern in data_lower:
                score += 0.15
        return min(score, 1.0)
    
    def get_flow_summary(self, flow_key: Tuple) -> dict:
        flow = self.flow_stats.get(flow_key, {})
        return {
            'flow_key': flow_key,
            'packet_count': len(flow.get('packets', [])),
            'byte_count': sum(flow.get('bytes', [])),
            'duration': flow.get('last_time', 0) - flow.get('start_time', 0) if flow.get('start_time') and flow.get('last_time') else 0,
            'flags': dict(flow.get('flags', {})),
            'port_scan_score': len(self.port_scan_tracker.get(flow_key[0], set())) / 1000.0,
        }
    
    def get_global_stats(self) -> dict:
        return {
            'total_packets': self.global_stats['total_packets'],
            'total_bytes': self.global_stats['total_bytes'],
            'unique_ips': len(self.global_stats['unique_ips']),
            'unique_ports': len(self.global_stats['unique_ports']),
            'protocols': dict(self.global_stats['protocols']),
            'active_flows': len(self.flow_stats),
            'potential_port_scanners': sum(1 for ports in self.port_scan_tracker.values() if len(ports) > 100),
        }
    
    def reset(self):
        self.flow_stats.clear()
        self.global_stats = {
            'total_packets': 0,
            'total_bytes': 0,
            'unique_ips': set(),
            'unique_ports': set(),
            'protocols': defaultdict(int),
        }
        self.port_scan_tracker.clear()
        self.connection_tracker.clear()
