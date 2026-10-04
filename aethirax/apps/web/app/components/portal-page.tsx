import type { ReactNode } from 'react';

/** Page and section scaffolding for the account portal. */
export function PortalPage({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-ink sm:text-3xl">{title}</h1>
        {description ? <p className="text-sm text-ink-muted">{description}</p> : null}
      </header>
      {children}
    </div>
  );
}

export function Section({ title, description, children, id }: { title: string; description?: ReactNode; children: ReactNode; id?: string }) {
  return (
    <section id={id} tabIndex={id ? -1 : undefined} aria-labelledby={id ? `${id}-title` : undefined} className="scroll-mt-24 space-y-4 rounded-xl border border-line bg-panel p-4 focus:outline-none sm:p-6 md:scroll-mt-10">
      <div className="space-y-1">
        <h2 id={id ? `${id}-title` : undefined} className="text-lg font-semibold text-ink">{title}</h2>
        {description ? <div className="text-sm text-ink-muted">{description}</div> : null}
      </div>
      {children}
    </section>
  );
}
