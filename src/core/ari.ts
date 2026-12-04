/** Atlassian Resource Identifier helpers (Teamwork Graph takes ARIs as ids). */

export const jiraIssueAri = (cloudId: string, issueId: string) => `ari:cloud:jira:${cloudId}:issue/${issueId}`;
export const confluencePageAri = (cloudId: string, pageId: string) => `ari:cloud:confluence:${cloudId}:page/${pageId}`;
export const userAri = (accountId: string) => `ari:cloud:identity::user/${accountId}`;

const SITE_ARI = /^ari:cloud:(?:jira|confluence)::site\/([0-9a-f-]{36})$/i;
const UUID = /^[0-9a-f-]{36}$/i;

/**
 * Finds the site's cloudId in whatever context a Forge entry point received:
 * resolver/function context (`cloudId`, `installContext`) or a Rovo payload
 * (`payload.context.cloudId`).
 */
export function cloudIdFrom(...sources: unknown[]): string | undefined {
  for (const source of sources) {
    if (typeof source !== 'object' || source === null) continue;
    const record = source as Record<string, unknown>;
    if (typeof record.cloudId === 'string' && UUID.test(record.cloudId)) return record.cloudId;
    if (typeof record.installContext === 'string') {
      const match = SITE_ARI.exec(record.installContext);
      if (match?.[1]) return match[1];
    }
  }
  return undefined;
}

export function projectKeyOf(issueKey: string): string {
  return issueKey.slice(0, issueKey.lastIndexOf('-'));
}
