import type { ReactNode } from 'react';
import { CircleAlert, CircleCheck, Info } from 'lucide-react';
import { cn } from './cn';

type Tone = 'error' | 'success' | 'info';

const TONES: Record<Tone, string> = {
  error: 'border-danger bg-danger-surface text-ink',
  success: 'border-success bg-success-surface text-ink',
  info: 'border-line bg-panel text-ink',
};

const ICONS = { error: CircleAlert, success: CircleCheck, info: Info } as const;

export function Alert({ tone = 'info', title, children, id }: { tone?: Tone; title?: ReactNode; children?: ReactNode; id?: string }) {
  const Icon = ICONS[tone];
  return (
    <div id={id} role={tone === 'error' ? 'alert' : 'status'} className={cn('flex gap-3 rounded-md border p-3 text-sm', TONES[tone])}>
      <Icon aria-hidden="true" className={cn('mt-0.5 size-4 shrink-0', tone === 'error' ? 'text-danger' : tone === 'success' ? 'text-success' : 'text-ink-muted')} />
      <div className="space-y-1">
        {title ? <p className="font-semibold">{title}</p> : null}
        {children}
      </div>
    </div>
  );
}
