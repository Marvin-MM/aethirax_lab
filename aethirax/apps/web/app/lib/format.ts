import { useTranslation } from 'react-i18next';

/** Locale-aware formatting of server timestamps (always ISO strings). */
export function useFormatter() {
  const { i18n } = useTranslation();
  const locale = i18n.language || 'en';
  return {
    date: (iso: string | null | undefined) => (iso ? new Intl.DateTimeFormat(locale, { dateStyle: 'long' }).format(new Date(iso)) : ''),
    dateTime: (iso: string | null | undefined) =>
      iso ? new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' }).format(new Date(iso)) + ' UTC' : '',
  };
}
