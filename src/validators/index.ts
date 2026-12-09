/**
 * Jira workflow validators (Forge `jira:workflowValidator`).
 *
 * Enforces ShipGate rules directly on Jira status transitions so teams can
 * block moving leaky or unapproved work items into Review, Staging, or Done.
 * Fails closed on errors without ever echoing secret values.
 */
import { isLicenseBlocked } from '../core/license';
import { validateWorkflowTransition } from '../services/shipgate';

export interface WorkflowValidatorEvent {
  issue?: { key?: string; id?: string };
  transition?: { from?: { id?: string; name?: string }; to?: { id?: string; name?: string }; name?: string };
}

export interface WorkflowValidatorResult {
  result: boolean;
  errorMessage?: string;
}

export async function validateReleaseGateTransition(
  event: WorkflowValidatorEvent,
  context?: unknown,
): Promise<WorkflowValidatorResult> {
  if (isLicenseBlocked(context)) return { result: true };
  return validateWorkflowTransition(event?.issue?.key, 'release-gate');
}

export async function validateNoLeakedSecretsTransition(
  event: WorkflowValidatorEvent,
  context?: unknown,
): Promise<WorkflowValidatorResult> {
  if (isLicenseBlocked(context)) return { result: true };
  return validateWorkflowTransition(event?.issue?.key, 'secrets-only');
}
