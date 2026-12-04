import { useEffect, useRef, useState } from 'react';
import { getApiConfig } from '../services/apiClient';

export function useWebSocket(enabled, onMessage) {
  const [wsLabel, setWsLabel] = useState('Connecting...');
  const [connected, setConnected] = useState(false);
  const callbackRef = useRef(onMessage);
  callbackRef.current = onMessage;

  useEffect(() => {
    if (!enabled) return undefined;

    const { WS_URL, API_BASE } = getApiConfig();
    const isNetlifyHost = window.location.hostname.endsWith('.netlify.app') && !WS_URL && !API_BASE;
    if (isNetlifyHost) {
      setConnected(true);
      setWsLabel('Live Polling (3s)');
      return undefined;
    }

    let ws = null;
    let reconnectTimer = null;
    let stopped = false;

    const connect = () => {
      if (stopped) return;
      const targetWsUrl = WS_URL || (
        (window.location.protocol === 'https:' ? 'wss://' : 'ws://') +
        window.location.host +
        '/ws'
      );

      try {
        ws = new WebSocket(targetWsUrl);
      } catch (_) {
        setConnected(false);
        setWsLabel('Polling Fallback');
        return;
      }

      ws.onopen = () => {
        setConnected(true);
        setWsLabel('Live Connected');
      };

      ws.onmessage = (event) => {
        try {
          const parsed = JSON.parse(event.data);
          callbackRef.current?.(parsed);
        } catch (_) {}
      };

      ws.onclose = () => {
        setConnected(false);
        setWsLabel('Reconnecting...');
        if (!stopped) {
          reconnectTimer = setTimeout(connect, 3500);
        }
      };

      ws.onerror = () => {
        setConnected(false);
      };
    };

    connect();
    return () => {
      stopped = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (ws) {
        try { ws.close(); } catch (_) {}
      }
    };
  }, [enabled]);

  return { connected, wsLabel };
}
