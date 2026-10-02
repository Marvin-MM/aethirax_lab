import { useMatches } from 'react-router';
import type { BrandingData } from './branding';

/** Client branding of the deepest route that loaded one (interaction pages). */
export function useBranding(): BrandingData | null {
  const matches = useMatches();
  for (let i = matches.length - 1; i >= 0; i--) {
    const data = matches[i]?.loaderData as { branding?: BrandingData | null } | undefined;
    if (data?.branding) return data.branding;
  }
  return null;
}
