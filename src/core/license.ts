/**
 * Atlassian Marketplace Forge licensing guard.
 *
 * When `app.licensing.enabled: true` is declared in `manifest.yml`, Forge injects
 * `context.license` (`{ active: boolean, isEvaluation?: boolean, ... }`) into UI,
 * resolver, action, trigger, and validator invocations on production sites (and
 * in development/staging when installed with `--license active|inactive`).
 *
 * - Missing `license` (unlicensed evaluation build, local tests, or dev installs
 *   without `--license`) allows full access.
 * - Explicit `{ active: false }` fails closed on UI, Rovo/MCP actions, and
 *   background scans while keeping GDPR personal-data reporting active and
 *   avoiding deadlocking Jira workflow transitions.
 */

export interface ForgeLicense {
  active?: boolean;
  /** Legacy Forge license field kept as defensive fallback across runtime versions. */
  isActive?: boolean;
  isEvaluation?: boolean;
}

export const LICENSE_INACTIVE_MESSAGE =
  'Your Keyrook ShipGate Marketplace license is inactive or expired. Manage your subscription in Atlassian Administration to continue.';

export function isLicenseBlocked(context: unknown): boolean {
  if (!context || typeof context !== 'object') return false;
  const lic = (context as { license?: ForgeLicense | null }).license;
  return Boolean(lic && typeof lic === 'object' && (lic.active === false || lic.isActive === false));
}
