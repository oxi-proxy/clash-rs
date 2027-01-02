import { useState } from 'react';
import { useWebSocket } from './useWebSocket';
import { getWsUrl } from '../lib/api';
import type { TrafficData } from '../lib/api';

const HISTORY_LENGTH = 60;

interface TrafficHistory {
  up: number[];
  down: number[];
  timestamps: number[];
}

interface UseTrafficReturn {
  history: TrafficHistory;
  current: TrafficData;
}

export function useTraffic(): UseTrafficReturn {
  const url = getWsUrl('/ws/traffic');
  const [history, setHistory] = useState<TrafficHistory>({
    up: new Array(HISTORY_LENGTH).fill(0),
    down: new Array(HISTORY_LENGTH).fill(0),
    timestamps: Array.from({ length: HISTORY_LENGTH }, (_, i) => Date.now() / 1000 - (HISTORY_LENGTH - 1 - i)),
  });

  const [current, setCurrent] = useState<TrafficData>({ up: 0, down: 0 });

  useWebSocket<TrafficData>(url, (message) => {
    setCurrent(message);
    setHistory((prev) => {
      const now = Date.now() / 1000;
      return {
        up: [...prev.up.slice(1), message.up],
        down: [...prev.down.slice(1), message.down],
        timestamps: [...prev.timestamps.slice(1), now],
      };
    });
  }, true);

  return { history, current };
}
