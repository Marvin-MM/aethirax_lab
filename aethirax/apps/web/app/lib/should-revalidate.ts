import type { ShouldRevalidateFunctionArgs } from 'react-router';

/**
 * After an action that leaves this origin (the Continue page), the
 * interaction is finished: reloading the page's data would only find it gone
 * and flash an error before the browser leaves.
 */
export function shouldRevalidate({ actionResult, defaultShouldRevalidate }: ShouldRevalidateFunctionArgs): boolean {
  if (actionResult && typeof actionResult === 'object' && 'continueTo' in actionResult && actionResult.continueTo) return false;
  return defaultShouldRevalidate;
}
