import { createContext, useContext } from 'react';

/**
 * The CSP nonce of the current document. On the server it comes from the
 * request; in the browser it is read back from a nonce'd script (browsers
 * hide the attribute but keep the `nonce` property).
 */
const NonceContext = createContext<string | undefined>(undefined);

export const NonceProvider = NonceContext.Provider;

export function useNonce(): string | undefined {
  return useContext(NonceContext);
}

export function documentNonce(): string | undefined {
  if (typeof document === 'undefined') return undefined;
  return document.querySelector<HTMLScriptElement>('script[nonce]')?.nonce || undefined;
}
