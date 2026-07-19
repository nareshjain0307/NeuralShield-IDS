import aiohttp
import asyncio
import hashlib
import structlog
from typing import Dict, Optional, List
from datetime import datetime, timedelta
from app.core.config import settings

logger = structlog.get_logger(__name__)

class ThreatIntelligence:
    def __init__(self):
        self.abuseipdb_key = settings.ABUSEIPDB_API_KEY
        self.virustotal_key = settings.VIRUSTOTAL_API_KEY
        self.cache = {}
        self.cache_ttl = timedelta(hours=1)
        self.session: Optional[aiohttp.ClientSession] = None
        
    async def initialize(self):
        self.session = aiohttp.ClientSession()
        
    async def close(self):
        if self.session:
            await self.session.close()
            
    async def enrich_ip(self, ip: str) -> Dict:
        cache_key = f"ip:{ip}"
        if cache_key in self.cache:
            data, ts = self.cache[cache_key]
            if datetime.now() - ts < self.cache_ttl:
                return data
        
        enriched = {
            'ip': ip,
            'threat_score': 0.0,
            'sources': [],
            'country': None,
            'org': None,
            'is_known_malicious': False,
        }
        
        abuse_result = await self._check_abuseipdb(ip)
        if abuse_result:
            enriched.update(abuse_result)
            
        vt_result = await self._check_virustotal_ip(ip)
        if vt_result:
            enriched['sources'].append('virustotal')
            enriched.setdefault('threat_scores', {})['virustotal'] = vt_result.get('score', 0)
            enriched['threat_score'] = max(enriched.get('threat_score', 0), vt_result.get('score', 0))
            if vt_result.get('malicious', False):
                enriched['is_known_malicious'] = True
        
        self.cache[cache_key] = (enriched, datetime.now())
        return enriched
    
    async def _check_abuseipdb(self, ip: str) -> Optional[Dict]:
        if not self.abuseipdb_key:
            return None
        if not self.session:
            return None
            
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": self.abuseipdb_key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        
        try:
            async with self.session.get(url, headers=headers, params=params, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    info = data.get('data', {})
                    return {
                        'threat_score': info.get('abuseConfidenceScore', 0) / 100.0,
                        'country': info.get('countryCode'),
                        'org': info.get('isp'),
                        'is_known_malicious': info.get('abuseConfidenceScore', 0) > 75,
                        'abuse_reports': info.get('totalReports', 0),
                        'last_reported': info.get('lastReportedAt'),
                        'sources': ['abuseipdb'],
                    }
        except Exception as e:
            logger.error("abuseipdb_check_failed", ip=ip, error=str(e))
        return None
    
    async def _check_virustotal_ip(self, ip: str) -> Optional[Dict]:
        if not self.virustotal_key:
            return None
        if not self.session:
            return None
            
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"x-apikey": self.virustotal_key}
        
        try:
            async with self.session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                    malicious = stats.get('malicious', 0)
                    total = sum(stats.values())
                    score = malicious / total if total > 0 else 0
                    return {
                        'score': score,
                        'malicious': malicious > 0,
                        'detections': malicious,
                        'total_engines': total,
                    }
        except Exception as e:
            logger.error("virustotal_check_failed", ip=ip, error=str(e))
        return None
    
    async def check_file_hash(self, file_hash: str) -> Optional[Dict]:
        if not self.virustotal_key or not self.session:
            return None
            
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": self.virustotal_key}
        
        try:
            async with self.session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                    malicious = stats.get('malicious', 0)
                    total = sum(stats.values())
                    positives = data.get('data', {}).get('attributes', {}).get('last_analysis_results', {})
                    detections = {k: v.get('result', 'clean') for k, v in positives.items() if v.get('result') != 'clean'}
                    return {
                        'hash': file_hash,
                        'malicious': malicious > 0,
                        'score': malicious / total if total > 0 else 0,
                        'detections': detections,
                        'total_detections': malicious,
                    }
        except Exception as e:
            logger.error("virustotal_file_check_failed", hash=file_hash, error=str(e))
        return None
    
    def compute_file_hash(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()
