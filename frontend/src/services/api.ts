import axios from 'axios';
import type { EngineStatus, Alert, DetectionRequest, DetectionResult, ThreatIntel } from '@/types';

const API_BASE = '/api/v1';

const api = axios.create({
  baseURL: API_BASE,
  headers: {
    'Content-Type': 'application/json',
  },
});

export const idsApi = {
  getHealth: async () => {
    const { data } = await api.get('/health');
    return data;
  },

  getStatus: async (): Promise<EngineStatus> => {
    const { data } = await api.get('/status');
    return data;
  },

  getAlerts: async (limit = 100): Promise<Alert[]> => {
    const { data } = await api.get(`/alerts?limit=${limit}`);
    return data;
  },

  acknowledgeAlert: async (alertId: string) => {
    const { data } = await api.post(`/alerts/${alertId}/acknowledge`);
    return data;
  },

  getStats: async () => {
    const { data } = await api.get('/stats');
    return data;
  },

  detect: async (request: DetectionRequest): Promise<DetectionResult> => {
    const { data } = await api.post('/detect', request);
    return data;
  },

  lookupThreatIntel: async (ip: string): Promise<ThreatIntel> => {
    const { data } = await api.get(`/threat-intel/${ip}`);
    return data;
  },

  startCapture: async () => {
    const { data } = await api.post('/capture/start');
    return data;
  },

  stopCapture: async () => {
    const { data } = await api.post('/capture/stop');
    return data;
  },

  getModels: async () => {
    const { data } = await api.get('/models');
    return data;
  },

  updateSettings: async (payload: { virustotal_api_key?: string; abuseipdb_api_key?: string; interface?: string; enable_auto_block?: boolean }) => {
    const { data } = await api.post('/settings', payload);
    return data;
  },

  uploadPcap: async (file: File) => {
    const form = new FormData();
    form.append('file', file);
    const { data } = await api.post('/analysis/pcap/upload', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return data;
  },

  getPcapAnalysis: async (fileId: string) => {
    const { data } = await api.get(`/analysis/pcap/${fileId}`);
    return data;
  },

  listPcapAnalyses: async () => {
    const { data } = await api.get('/analysis/pcap');
    return data;
  },

  listInterfaces: async () => {
    const { data } = await api.get('/interfaces');
    return data.interfaces || [];
  },
};