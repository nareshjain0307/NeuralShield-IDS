import { create } from 'zustand';
import type { EngineStatus, Alert } from '@/types';
import { idsApi } from '@/services/api';

interface IdSStore {
  engineStatus: EngineStatus | null;
  alerts: Alert[];
  loading: boolean;
  error: string | null;
  fetchStatus: () => Promise<void>;
  fetchAlerts: (limit?: number) => Promise<void>;
  acknowledgeAlert: (alertId: string) => Promise<void>;
  startCapture: () => Promise<void>;
  stopCapture: () => Promise<void>;
}

export const useIdSStore = create<IdSStore>((set, get) => ({
  engineStatus: null,
  alerts: [],
  loading: false,
  error: null,
  fetchStatus: async () => {
    set({ loading: true, error: null });
    try {
      const status = await idsApi.getStatus();
      set({ engineStatus: status });
    } catch (error: any) {
      set({ error: error.message });
    } finally {
      set({ loading: false });
    }
  },
  fetchAlerts: async (limit = 100) => {
    set({ loading: true, error: null });
    try {
      const alerts = await idsApi.getAlerts(limit);
      set({ alerts });
    } catch (error: any) {
      set({ error: error.message });
    } finally {
      set({ loading: false });
    }
  },
  acknowledgeAlert: async (alertId: string) => {
    try {
      await idsApi.acknowledgeAlert(alertId);
      set((state) => ({
        alerts: state.alerts.map((a) =>
          a.id === alertId ? { ...a, acknowledged: true, acknowledged_at: Date.now() / 1000 } : a
        ),
      }));
    } catch (error: any) {
      set({ error: error.message });
    }
  },
  startCapture: async () => {
    await idsApi.startCapture();
    get().fetchStatus();
  },
  stopCapture: async () => {
    await idsApi.stopCapture();
    get().fetchStatus();
  },
}));