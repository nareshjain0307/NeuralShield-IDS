import { useEffect, useRef, useCallback, useState } from 'react';
import ReconnectingWebSocket from 'reconnecting-websocket';
import type { Alert, EngineStatus } from '@/types';

export function useWebSocket(url: string) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [stats, setStats] = useState<EngineStatus | null>(null);
  const [packets, setPackets] = useState<any[]>([]);
  const [isConnected, setIsConnected] = useState(false);
  const wsRef = useRef<ReconnectingWebSocket | null>(null);

  useEffect(() => {
    const ws = new ReconnectingWebSocket(url, [], {
      maxRetries: 10,
      retryInterval: 2000,
    });
    wsRef.current = ws;

    ws.addEventListener('open', () => {
      console.log('WebSocket connected');
      setIsConnected(true);
    });

    ws.addEventListener('message', (event) => {
      try {
        const message = JSON.parse(event.data);
        if (message.type === 'alert') {
          setAlerts((prev) => [message.data, ...prev].slice(0, 500));
        } else if (message.type === 'stats') {
          setStats(message.data);
        } else if (message.type === 'packet') {
          setPackets((prev) => [message.data, ...prev].slice(0, 100));
        }
      } catch (e) {
        console.error('Failed to parse WS message', e);
      }
    });

    ws.addEventListener('close', () => {
      console.log('WebSocket disconnected');
      setIsConnected(false);
    });

    return () => {
      ws.close();
    };
  }, [url]);

  const sendMessage = useCallback((message: object) => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(message));
    }
  }, []);

  const clearAlerts = useCallback(() => {
    setAlerts([]);
  }, []);

  const clearPackets = useCallback(() => {
    setPackets([]);
  }, []);

  return { alerts, stats, packets, isConnected, sendMessage, clearAlerts, clearPackets };
}
