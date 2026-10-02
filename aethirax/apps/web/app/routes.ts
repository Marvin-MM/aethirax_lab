import { type RouteConfig, index, layout, route } from '@react-router/dev/routes';

export default [
  index('routes/index.tsx'),
  // Sign-in steps (driven by ?interaction=…)
  route('login', 'routes/login.tsx'),
  route('signup', 'routes/signup.tsx'),
  route('verify-email', 'routes/verify-email.tsx'),
  route('mfa', 'routes/mfa.tsx'),
  route('terms', 'routes/terms.tsx'),
  route('link-account', 'routes/link-account.tsx'),
  route('new-password', 'routes/new-password.tsx'),
  route('review-security', 'routes/review-security.tsx'),
  route('restore-account', 'routes/restore-account.tsx'),
  route('interaction/passkey-options', 'routes/interaction.passkey-options.ts'),
  // Recovery and security codes
  route('forgot-password', 'routes/forgot-password.tsx'),
  route('reset-password', 'routes/reset-password.tsx'),
  route('recover', 'routes/recover.tsx'),
  route('recover/cancel', 'routes/recover.cancel.tsx'),
  route('security/report', 'routes/security.report.tsx'),
  route('security/email-revert', 'routes/security.email-revert.tsx'),
  // Sign-out
  route('logout', 'routes/logout.tsx'),
  route('logged-out', 'routes/logged-out.tsx'),
  // Step-up for the account portal
  route('step-up', 'routes/step-up.tsx'),
  route('step-up/passkey-options', 'routes/step-up.passkey-options.ts'),
  // Account portal (Aethirax session required)
  layout('routes/account/layout.tsx', [
    route('account', 'routes/account/index.tsx'),
    route('account/profile', 'routes/account/profile.tsx'),
    route('account/security', 'routes/account/security.tsx'),
    route('account/security/passkey-options', 'routes/account/passkey-options.ts'),
    route('account/sessions', 'routes/account/sessions.tsx'),
    route('account/apps', 'routes/account/apps.tsx'),
    route('account/activity', 'routes/account/activity.tsx'),
    route('account/delete', 'routes/account/delete.tsx'),
  ]),
  route('error', 'routes/error.tsx'),
  route('*', 'routes/not-found.tsx'),
] satisfies RouteConfig;
