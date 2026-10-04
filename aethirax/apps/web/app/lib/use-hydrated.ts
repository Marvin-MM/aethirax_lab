import { useSyncExternalStore } from 'react';

const subscribe = () => () => undefined;

/**
 * False during server rendering and hydration, true afterwards. Controls that
 * only work with JavaScript (copy, show password, cancel) render only then,
 * so the no-JavaScript page never shows a dead button.
 */
export function useHydrated(): boolean {
  return useSyncExternalStore(subscribe, () => true, () => false);
}
