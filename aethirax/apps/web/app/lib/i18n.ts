/**
 * i18next (§17.1): every string lives in `app/locales/*`; English ships.
 * The locale is negotiated on the server from `ui_locales` (OIDC) and
 * Accept-Language, and rendered into `<html lang>`, which the client reads.
 */
import i18next, { type i18n } from 'i18next';
import { initReactI18next } from 'react-i18next';
import en from '../locales/en';

export const SUPPORTED_LOCALES = ['en'] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];

export const resources = { en: { translation: en } } as const;

export function createI18n(locale: string): i18n {
  const instance = i18next.createInstance();
  void instance.use(initReactI18next).init({
    lng: locale,
    fallbackLng: 'en',
    supportedLngs: [...SUPPORTED_LOCALES],
    resources,
    // React escapes output itself.
    interpolation: { escapeValue: false },
    initAsync: false,
    returnNull: false,
  });
  return instance;
}

function primary(tag: string): string {
  return tag.trim().toLowerCase().split('-')[0] ?? '';
}

/** First supported locale from `ui_locales` (space-separated), then Accept-Language (q-ordered). */
export function negotiateLocale(uiLocales: string | null, acceptLanguage: string | null, fallback: string): Locale {
  const supported = new Set<string>(SUPPORTED_LOCALES);
  for (const tag of (uiLocales ?? '').split(/\s+/).filter(Boolean)) {
    if (supported.has(primary(tag))) return primary(tag) as Locale;
  }
  const ranked = (acceptLanguage ?? '')
    .split(',')
    .map((part) => {
      const [tag, ...params] = part.split(';');
      const q = params.map((p) => p.trim()).find((p) => p.startsWith('q='));
      return { tag: primary(tag ?? ''), q: q ? Number(q.slice(2)) || 0 : 1 };
    })
    .filter((entry) => entry.tag && entry.q > 0)
    .sort((a, b) => b.q - a.q);
  for (const { tag } of ranked) if (supported.has(tag)) return tag as Locale;
  return (supported.has(primary(fallback)) ? primary(fallback) : 'en') as Locale;
}
