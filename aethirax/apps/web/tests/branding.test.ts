import { describe, expect, test } from 'vitest';
import { brandStyle, toBranding } from '../app/lib/branding';

describe('client branding (§17.6)', () => {
  test('logos only from allowlisted HTTPS origins', () => {
    const allowed = ['https://cdn.example.com'];
    expect(toBranding({ display_name: 'Shop', logo_url: 'https://cdn.example.com/l.png', primary_color: null, accent_color: null }, allowed)?.logoUrl).toBe('https://cdn.example.com/l.png');
    expect(toBranding({ display_name: 'Shop', logo_url: 'https://evil.example/l.png', primary_color: null, accent_color: null }, allowed)?.logoUrl).toBeNull();
    expect(toBranding({ display_name: 'Shop', logo_url: 'http://cdn.example.com/l.png', primary_color: null, accent_color: null }, allowed)?.logoUrl).toBeNull();
  });

  test('colours: 6-digit hex only; never CSS injection', () => {
    expect(toBranding({ display_name: 'S', logo_url: null, primary_color: 'red;}body{display:none', accent_color: null }, [])?.primary).toBeNull();
    expect(toBranding({ display_name: 'S', logo_url: null, primary_color: '#0F766E', accent_color: null }, [])?.primary).toBe('#0f766e');
  });

  test('text colour (black or white) keeps AA contrast on any brand colour', () => {
    expect(brandStyle({ name: 'S', logoUrl: null, primary: '#0f766e' })).toBe(':root{--brand:#0f766e;--brand-fg:#ffffff}');
    expect(brandStyle({ name: 'S', logoUrl: null, primary: '#fde047' })).toBe(':root{--brand:#fde047;--brand-fg:#000000}');
    expect(brandStyle({ name: 'S', logoUrl: null, primary: '#777777' })).toBe(':root{--brand:#777777;--brand-fg:#000000}');
  });
});
