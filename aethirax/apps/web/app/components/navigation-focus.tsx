import { useEffect, useRef } from 'react';
import { useLocation } from 'react-router';

/**
 * After a client-side navigation: to the linked section when the URL has a
 * fragment, otherwise back to the top with focus on the new page's heading,
 * so screen readers announce it (WCAG 2.4.3).
 *
 * Replaces React Router's <ScrollRestoration>, whose inline script React
 * re-assigns through innerHTML — blocked by the Trusted Types policy.
 */
export function NavigationFocus() {
  const location = useLocation();
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    const target = location.hash ? document.getElementById(decodeURIComponent(location.hash.slice(1))) : null;
    if (target) {
      target.scrollIntoView({ block: 'start' });
      target.focus({ preventScroll: true });
      return;
    }
    window.scrollTo(0, 0);
    const heading = document.querySelector<HTMLElement>('main h1');
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
  }, [location.pathname, location.hash]);
  return null;
}
