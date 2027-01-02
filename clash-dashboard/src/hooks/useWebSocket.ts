import { useEffect, useRef, useState, useCallback } from 'react';

export type ReadyState = 'CONNECTING' | 'OPEN' | 'CLOSING' | 'CLOSED';

interface UseWebSocketReturn<T> {
  lastMessage: T | null;
  readyState: ReadyState;
}

/**
 * With `onMessage`, `lastMessage` stays null, so that a message does not render
 * the component by itself. `pauseHidden` disconnects while the tab is hidden.
 */
export function useWebSocket<T = unknown>(
  url: string | null,
  onMessage?: (message: T) => void,
  pauseHidden = false,
): UseWebSocketReturn<T> {
  const [lastMessage, setLastMessage] = useState<T | null>(null);
  const [readyState, setReadyState] = useState<ReadyState>('CLOSED');
  const wsRef = useRef<WebSocket | null>(null);
  const retryCount = useRef(0);
  const retryTimeout = useRef<ReturnType<typeof setTimeout> | null>(null);
  const onMessageRef = useRef(onMessage);
  onMessageRef.current = onMessage;

  const connect = useCallback(() => {
    if (!url) {
      wsRef.current?.close();
      wsRef.current = null;
      retryCount.current = 0;
      setReadyState('CLOSED');
      setLastMessage(null);
      return;
    }

    setReadyState('CONNECTING');
    const ws = new WebSocket(url);
    wsRef.current = ws;

    ws.onopen = () => {
      if (wsRef.current !== ws) return;
      setReadyState('OPEN');
      retryCount.current = 0;
    };

    ws.onmessage = (event) => {
      if (wsRef.current !== ws) return;
      try {
        const data = JSON.parse(event.data) as T;
        if (onMessageRef.current) onMessageRef.current(data);
        else setLastMessage(data);
      } catch {
        // ignore parse errors
      }
    };

    ws.onclose = () => {
      if (wsRef.current !== ws) return;
      setReadyState('CLOSED');
      wsRef.current = null;

      const delay = Math.min(1000 * 2 ** retryCount.current, 30000);
      retryCount.current += 1;
      retryTimeout.current = setTimeout(connect, delay);
    };

    ws.onerror = () => {
      ws.close();
    };
  }, [url]);

  useEffect(() => {
    // The handlers of a socket do nothing once it is not the current one.
    const disconnect = () => {
      if (retryTimeout.current) clearTimeout(retryTimeout.current);
      const ws = wsRef.current;
      wsRef.current = null;
      ws?.close();
    };
    const update = () => {
      disconnect();
      if (!pauseHidden || !document.hidden) connect();
      else setReadyState('CLOSED');
    };
    update();
    if (pauseHidden) document.addEventListener('visibilitychange', update);

    return () => {
      document.removeEventListener('visibilitychange', update);
      disconnect();
    };
  }, [connect, pauseHidden]);

  return { lastMessage, readyState };
}
