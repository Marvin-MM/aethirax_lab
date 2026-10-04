import { cn } from './ui/cn';

/** Optimised artwork (scripts/brand-assets.py), 2x the display height; the browser picks light or dark. */
const ART = {
  wordmark: { light: '/brand/wordmark-light.png', dark: '/brand/wordmark-dark.png', width: 310, height: 64, darkWidth: 277 },
  mark: { light: '/brand/mark-light.png', dark: '/brand/mark-dark.png', width: 121, height: 80, darkWidth: 122 },
} as const;

/**
 * The Aethirax logo: `wordmark` (symbol and name) or `mark` (symbol only).
 * `alt` defaults to the product name; pass "" when text next to it already names it.
 */
export function Logo({ variant = 'wordmark', className, alt = 'Aethirax' }: { variant?: keyof typeof ART; className?: string; alt?: string }) {
  const art = ART[variant];
  return (
    <picture>
      <source srcSet={art.dark} media="(prefers-color-scheme: dark)" width={art.darkWidth} height={art.height} />
      <img src={art.light} alt={alt} width={art.width} height={art.height} decoding="async" className={cn('w-auto', className)} />
    </picture>
  );
}
