/**
 * Client branding on interaction pages (§17.6): name, logo and colours from
 * the server's validated client registration. Colours must be 6-digit hex;
 * logos load only from allowlisted HTTPS origins (also listed in img-src).
 */
import type { ClientBranding } from '@aethirax/contracts';

export interface BrandingData {
  name: string;
  logoUrl: string | null;
  primary: string | null;
}

const HEX = /^#[0-9a-fA-F]{6}$/;

export function toBranding(branding: ClientBranding | null | undefined, logoOrigins: readonly string[]): BrandingData | null {
  if (!branding) return null;
  let logoUrl: string | null = null;
  if (branding.logo_url) {
    try {
      const url = new URL(branding.logo_url);
      if (url.protocol === 'https:' && logoOrigins.includes(url.origin)) logoUrl = url.toString();
    } catch {
      logoUrl = null;
    }
  }
  return {
    name: branding.display_name,
    logoUrl,
    primary: branding.primary_color && HEX.test(branding.primary_color) ? branding.primary_color.toLowerCase() : null,
  };
}

/** WCAG relative luminance of a 6-digit hex colour. */
function luminance(hex: string): number {
  const channel = (i: number): number => {
    const v = parseInt(hex.slice(i, i + 2), 16) / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
}

function contrast(a: number, b: number): number {
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

/**
 * CSS variables for the brand colour, with whichever of black or white text
 * contrasts more. Every colour reaches at least 4.5:1 against one of the two,
 * so branded buttons stay WCAG AA; the guard below is defensive.
 */
export function brandStyle(branding: BrandingData): string | null {
  if (!branding.primary) return null;
  const l = luminance(branding.primary);
  const onWhite = contrast(l, 1);
  const onBlack = contrast(l, 0);
  const fg = onWhite >= onBlack ? '#ffffff' : '#000000';
  if (Math.max(onWhite, onBlack) < 4.5) return null;
  return `:root{--brand:${branding.primary};--brand-fg:${fg}}`;
}
