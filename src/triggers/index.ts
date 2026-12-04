/**
 * Product event triggers. They run as the app (there is no user), scan the
 * changed content, store only redacted findings, and label the issue when a
 * new secret appears. `filter.ignoreSelf` in the manifest stops our own label
 * update from re-triggering a scan.
 */
import { handleIssueEvent, handlePageEvent } from '../services/shipgate';

interface JiraEvent {
  eventType?: string;
  issue?: { key?: string; id?: string };
}

interface ConfluenceEvent {
  eventType?: string;
  content?: { id?: string | number; type?: string };
}

export async function onJiraIssueEvent(event: JiraEvent): Promise<void> {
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

export async function onConfluencePageEvent(event: ConfluenceEvent): Promise<void> {
  const pageId = event?.content?.id;
  if (pageId === undefined || (event.content?.type && event.content.type !== 'page')) return;
  try {
    const result = await handlePageEvent(pageId);
    if (result.newFindings > 0) console.info(`ShipGate flagged page ${String(pageId)}: ${result.newFindings} new finding(s)`);
  } catch (error) {
    console.error(`ShipGate scan failed for page ${String(pageId)}`, error instanceof Error ? error.name : typeof error);
  }
}
