/**
 * Thin, typed adapter over Jira REST v3, Confluence REST v2 and the Teamwork
 * Graph GraphQL API. Every call states whose identity it uses:
 *  - 'user': the person in front of the UI / Rovo chat. Jira and Confluence
 *    enforce their permissions, so a 404 here means "you can't see this".
 *  - 'app': only for product triggers, which run without a user.
 */
import api, { route } from '@forge/api';

export type Principal = 'user' | 'app';

export class AtlassianError extends Error {
  constructor(
    readonly status: number,
    readonly operation: string,
    message: string,
  ) {
    super(message);
    this.name = 'AtlassianError';
  }

  get isNotFoundOrForbidden(): boolean {
    return this.status === 401 || this.status === 403 || this.status === 404;
  }
}

type Route = ReturnType<typeof route>;

const requester = (principal: Principal) => (principal === 'user' ? api.asUser() : api.asApp());

async function call<T>(product: 'jira' | 'confluence', principal: Principal, operation: string, path: Route, init?: RequestInit): Promise<T> {
  const client = requester(principal);
  const headers = { Accept: 'application/json', ...(init?.body ? { 'Content-Type': 'application/json' } : {}) };
  const response =
    product === 'jira'
      ? await client.requestJira(path, { ...init, headers } as never)
      : await client.requestConfluence(path, { ...init, headers } as never);
  if (!response.ok) {
    // Never echo the response body: it may contain the very content we are protecting.
    throw new AtlassianError(response.status, operation, `${operation} failed with HTTP ${response.status}`);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export interface JiraIssue {
  id: string;
  key: string;
  fields: {
    summary?: string;
    description?: unknown;
    status?: { name?: string; statusCategory?: { key?: string } };
    assignee?: { accountId?: string; displayName?: string } | null;
    issuelinks?: unknown[];
    labels?: string[];
    project?: { key?: string; name?: string };
    updated?: string;
  };
}

const ISSUE_FIELDS = 'summary,description,status,assignee,issuelinks,labels,project,updated';

export function getIssue(principal: Principal, issueKey: string): Promise<JiraIssue> {
  return call('jira', principal, 'Read issue', route`/rest/api/3/issue/${issueKey}?fields=${ISSUE_FIELDS}`);
}

export interface JiraComment {
  id: string;
  body?: unknown;
}

export async function getIssueComments(principal: Principal, issueKey: string, max = 100): Promise<JiraComment[]> {
  const page = await call<{ comments?: JiraComment[] }>(
    'jira',
    principal,
    'Read comments',
    route`/rest/api/3/issue/${issueKey}/comment?maxResults=${String(max)}&orderBy=-created`,
  );
  return page.comments ?? [];
}

export function getRemoteLinks(principal: Principal, issueKey: string): Promise<unknown[]> {
  return call('jira', principal, 'Read remote links', route`/rest/api/3/issue/${issueKey}/remotelink`);
}

export async function addIssueLabel(issueKey: string, label: string): Promise<void> {
  await call('jira', 'app', 'Add label', route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    body: JSON.stringify({ update: { labels: [{ add: label }] } }),
  });
}

export async function removeIssueLabel(issueKey: string, label: string): Promise<void> {
  await call('jira', 'app', 'Remove label', route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    body: JSON.stringify({ update: { labels: [{ remove: label }] } }),
  });
}

export async function searchRecentIssueKeys(principal: Principal, projectKey: string, max = 25): Promise<string[]> {
  const jql = `project = "${projectKey.replace(/"/g, '')}" ORDER BY updated DESC`;
  const result = await call<{ issues?: Array<{ key?: string }> }>(
    'jira',
    principal,
    'Search issues',
    route`/rest/api/3/search/jql?jql=${jql}&maxResults=${String(max)}&fields=summary`,
  );
  return (result.issues ?? []).map((issue) => issue.key).filter((key): key is string => Boolean(key));
}

/**
 * Picks a valid non-subtask issue type for `projectKey` using Jira's createmeta
 * endpoint (covered by `read:jira-work`). Keeps demo seeding working on Scrum,
 * JSM, custom-template, and non-English Jira sites where "Task" may not exist.
 */
export async function pickCreatableIssueType(
  principal: Principal,
  projectKey: string,
): Promise<{ id: string } | { name: string }> {
  try {
    const meta = await call<{ issueTypes?: Array<{ id?: string; name?: string; subtask?: boolean }> }>(
      'jira',
      principal,
      'Read createmeta issue types',
      route`/rest/api/3/issue/createmeta/${projectKey}/issuetypes`,
    );
    const types = (meta.issueTypes ?? []).filter((t): t is { id: string; name: string; subtask?: boolean } => Boolean(t.id && t.name && !t.subtask));
    const preferred = ['task', 'story', 'bug', 'work item'];
    for (const want of preferred) {
      const hit = types.find((t) => t.name.toLowerCase() === want);
      if (hit) return { id: hit.id };
    }
    if (types[0]) return { id: types[0].id };
  } catch {
    // Fall back to standard Task name when createmeta is unavailable.
  }
  return { name: 'Task' };
}

export async function createIssue(
  principal: Principal,
  input: { projectKey: string; summary: string; description: unknown; labels: string[]; issueTypeName?: string; issueType?: { id: string } | { name: string } },
): Promise<{ id: string; key: string }> {
  return call('jira', principal, 'Create issue', route`/rest/api/3/issue`, {
    method: 'POST',
    body: JSON.stringify({
      fields: {
        project: { key: input.projectKey },
        summary: input.summary,
        description: input.description,
        labels: input.labels,
        issuetype: input.issueType ?? { name: input.issueTypeName ?? 'Task' },
      },
    }),
  });
}

export async function addIssueComment(principal: Principal, issueKey: string, body: unknown): Promise<void> {
  await call('jira', principal, 'Add comment', route`/rest/api/3/issue/${issueKey}/comment`, {
    method: 'POST',
    body: JSON.stringify({ body }),
  });
}

/** Writes an indexed Jira issue entity property (used for JQL search: shipgateVerdict, shipgateScore, etc.). */
export async function setIssueProperty(principal: Principal, issueKey: string, propertyKey: string, value: unknown): Promise<void> {
  await call('jira', principal, 'Set issue property', route`/rest/api/3/issue/${issueKey}/properties/${propertyKey}`, {
    method: 'PUT',
    body: JSON.stringify(value),
  });
}

/** Lists Jira projects visible to the signed-in user (for the dashboard gadget configuration picker). */
export async function listProjects(principal: Principal): Promise<Array<{ key: string; name: string }>> {
  const result = await call<{ values?: Array<{ key?: string; name?: string }> }>(
    'jira',
    principal,
    'List projects',
    route`/rest/api/3/project/search?maxResults=50`,
  );
  return (result.values ?? [])
    .filter((p): p is { key: string; name: string } => typeof p.key === 'string' && typeof p.name === 'string')
    .map((p) => ({ key: p.key, name: p.name }));
}

/** True when the current user is a project admin or Jira admin (allowed to approve/revoke gates). */
export async function currentUserCanApprove(projectKey: string): Promise<boolean> {
  const result = await call<{ permissions?: Record<string, { havePermission?: boolean }> }>(
    'jira',
    'user',
    'Check permissions',
    route`/rest/api/3/mypermissions?projectKey=${projectKey}&permissions=ADMINISTER_PROJECTS,ADMINISTER`,
  );
  const permissions = result.permissions ?? {};
  return Boolean(permissions.ADMINISTER_PROJECTS?.havePermission || permissions.ADMINISTER?.havePermission);
}

export interface ConfluencePage {
  id: string;
  title?: string;
  spaceId?: string;
  ownerId?: string;
  authorId?: string;
  version?: { createdAt?: string; number?: number };
  body?: { storage?: { value?: string } };
  _links?: { webui?: string; base?: string };
}

export function getConfluencePage(principal: Principal, pageId: string): Promise<ConfluencePage> {
  return call('confluence', principal, 'Read page', route`/wiki/api/v2/pages/${pageId}?body-format=storage`);
}

/**
 * Teamwork Graph query (curated queries need no registration). Runs as the
 * current user only; the platform offers no app-identity variant.
 */
export async function teamworkGraph(query: string, variables: Record<string, unknown>, operationName: string): Promise<unknown> {
  const response = await api.asUser().requestTeamworkGraph(query, variables, operationName);
  if (!response.ok) throw new AtlassianError(response.status, 'Teamwork Graph', `Teamwork Graph failed with HTTP ${response.status}`);
  return response.json();
}
