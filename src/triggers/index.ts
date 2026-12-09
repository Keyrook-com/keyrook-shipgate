/**
 * Product event triggers. They run as the app (there is no user), scan the
 * changed content, store only redacted findings, and label the issue when a
 * new secret appears. `filter.ignoreSelf` in the manifest stops our own label
 * update from re-triggering a scan.
 */
import { isLicenseBlocked, LICENSE_INACTIVE_MESSAGE } from '../core/license';
import { runPersonalDataReport } from '../services/privacy';
import { handleIssueEvent, handlePageEvent, pageBylineProperties } from '../services/shipgate';

interface JiraEvent {
  eventType?: string;
  issue?: { key?: string; id?: string };
}

interface ConfluenceEvent {
  eventType?: string;
  content?: { id?: string | number; type?: string };
}

export async function onJiraIssueEvent(event: JiraEvent, context?: unknown): Promise<void> {
  if (isLicenseBlocked(context)) return;
  const issueKey = event?.issue?.key;
  if (!issueKey) return;
  try {
    const result = await handleIssueEvent(issueKey);
    if (result.newFindings > 0) console.info(`ShipGate flagged ${issueKey}: ${result.newFindings} new finding(s)`);
  } catch (error) {
    // Log the failure class only: messages could quote content.
    console.error(`ShipGate scan failed for ${issueKey}`, error instanceof Error ? error.name : typeof error);
  }
}

export async function onConfluencePageEvent(event: ConfluenceEvent, context?: unknown): Promise<void> {
  if (isLicenseBlocked(context)) return;
  const pageId = event?.content?.id;
  if (pageId === undefined || (event.content?.type && event.content.type !== 'page')) return;
  try {
    const result = await handlePageEvent(pageId);
    if (result.newFindings > 0) console.info(`ShipGate flagged page ${String(pageId)}: ${result.newFindings} new finding(s)`);
  } catch (error) {
    console.error(`ShipGate scan failed for page ${String(pageId)}`, error instanceof Error ? error.name : typeof error);
  }
}

/** Dynamic properties for the Confluence content byline item: shows live secret count or Clean without clicking. */
export async function onConfluenceBylineProperties(
  payload?: { content?: { id?: string | number }; extension?: { content?: { id?: string | number } }; license?: { active?: boolean; isActive?: boolean } },
  context?: { extension?: { content?: { id?: string | number } }; license?: { active?: boolean; isActive?: boolean } },
): Promise<{ title: string; tooltip: string }> {
  if (isLicenseBlocked(context) || isLicenseBlocked(payload)) {
    return { title: 'ShipGate · License inactive', tooltip: LICENSE_INACTIVE_MESSAGE };
  }
  const pageId = payload?.extension?.content?.id ?? payload?.content?.id ?? context?.extension?.content?.id;
  return pageBylineProperties(pageId);
}

/** Daily scheduled trigger; the report itself runs at most once per 7-day cycle. Logs counts only, never account IDs. */
export async function onPersonalDataSchedule(): Promise<void> {
  try {
    const r = await runPersonalDataReport();
    if (!r.skipped) {
      console.info(
        `ShipGate personal data report: ${r.accounts} account(s) reported, ${r.closed} closed, ${r.recordsErased} record(s) erased, ${r.gatesRevoked} gate(s) revoked`,
      );
    }
  } catch (error) {
    // A rejected Forge helper call carries the HTTP response; log only its status (429 means retry later).
    const status = (error as { status?: unknown })?.status;
    console.error('ShipGate personal data report failed; it will retry on the next run', typeof status === 'number' ? `HTTP ${status}` : error instanceof Error ? error.name : typeof error);
  }
}
