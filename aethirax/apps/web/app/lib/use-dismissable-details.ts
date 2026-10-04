import { useEffect, useRef, type KeyboardEvent, type RefObject } from 'react';

/**
 * Progressive enhancement for a <details> used as a popover (menus,
 * confirmations): with JavaScript it also closes on Escape (focus back on
 * its <summary>) and on a click outside. Without JavaScript the summary
 * still opens and closes it.
 */
export function useDismissableDetails(): {
  ref: RefObject<HTMLDetailsElement | null>;
  close: (options?: { focusSummary?: boolean }) => void;
  onKeyDown: (event: KeyboardEvent<HTMLDetailsElement>) => void;
} {
  const ref = useRef<HTMLDetailsElement>(null);

  const close = ({ focusSummary = true } = {}) => {
    const details = ref.current;
    if (!details?.open) return;
    details.open = false;
    if (focusSummary) details.querySelector('summary')?.focus();
  };

  useEffect(() => {
    const onPointer = (event: PointerEvent) => {
      const details = ref.current;
      if (details?.open && !details.contains(event.target as Node)) details.open = false;
    };
    document.addEventListener('pointerdown', onPointer);
    return () => document.removeEventListener('pointerdown', onPointer);
  }, []);

  const onKeyDown = (event: KeyboardEvent<HTMLDetailsElement>) => {
    if (event.key === 'Escape' && ref.current?.open) {
      event.preventDefault();
      close();
    }
  };

  return { ref, close, onKeyDown };
}
