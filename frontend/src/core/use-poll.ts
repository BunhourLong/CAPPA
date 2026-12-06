import { useCallback, useEffect, useRef } from 'react';

/**
 * Calls `load` now and every `intervalMs`, cancelling the previous request each time,
 * and reports each result (null on failure). A new `load` restarts the schedule.
 * Returns a function that reloads immediately.
 */
export function usePoll<T>(
  load: (signal: AbortSignal) => Promise<T>,
  intervalMs: number,
  onResult: (result: T | null) => void,
): () => void {
  const report = useRef(onResult);
  const reload = useRef<() => void>(() => undefined);

  useEffect(() => {
    report.current = onResult;
  });

  useEffect(() => {
    let controller: AbortController | null = null;
    const tick = () => {
      controller?.abort();
      const current = new AbortController();
      controller = current;
      load(current.signal).then(
        (result) => {
          if (!current.signal.aborted) report.current(result);
        },
        () => {
          // An aborted request was superseded or unmounted; its failure is not news.
          if (!current.signal.aborted) report.current(null);
        },
      );
    };
    tick();
    const timer = setInterval(tick, intervalMs);
    reload.current = tick;
    return () => {
      clearInterval(timer);
      controller?.abort();
      reload.current = () => undefined;
    };
  }, [load, intervalMs]);

  return useCallback(() => reload.current(), []);
}
