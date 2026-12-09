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
    fixVersions?: Array<{ id?: string; name?: string }>;
    fixversions?: Array<{ id?: string; name?: string }>;
    project?: { key?: string; name?: string };
    updated?: string;
    [key: string]: unknown;
  };
}

// `*navigable` returns all standard fields (including fixversions) plus Jira custom text fields using existing `read:jira-work`.
const ISSUE_FIELDS = '*navigable';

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

export type ProjectScanMode = 'recent' | 'backfill-90d' | 'custom-jql';

export async function searchRecentIssueKeys(principal: Principal, projectKey: string, max = 25): Promise<string[]> {
  return searchProjectIssueKeys(principal, projectKey, { mode: 'recent', max });
}

/**
 * Searches Jira work item keys inside `projectKey` for either recent items,
 * a 90-day historical backfill, or a project-scoped custom JQL predicate.
 * Always wraps custom JQL inside `project = "<PROJECT>" AND (<filter>)` and
 * rejects embedded `ORDER BY` clauses so callers cannot escape the project scope.
 */
export async function searchProjectIssueKeys(
  principal: Principal,
  projectKey: string,
  options: { mode?: ProjectScanMode; customJql?: string; max?: number } = {},
): Promise<string[]> {
  const safeProject = projectKey.replace(/[^A-Z0-9_]/gi, '');
  const mode: ProjectScanMode = options.mode ?? 'recent';
  const max = Math.max(1, Math.min(50, Math.trunc(options.max ?? (mode === 'recent' ? 20 : 50))));
  let jql: string;
  if (mode === 'backfill-90d') {
    jql = `project = "${safeProject}" AND updated >= -90d ORDER BY updated DESC`;
  } else if (mode === 'custom-jql') {
    const clean = (options.customJql ?? '').trim().replace(/[\r\n]+/g, ' ').slice(0, 300);
    if (!clean) {
      jql = `project = "${safeProject}" ORDER BY updated DESC`;
    } else if (/\border\s+by\b/i.test(clean)) {
      throw new AtlassianError(400, 'Search issues', 'Custom JQL filter cannot include ORDER BY');
    } else {
      jql = `project = "${safeProject}" AND (${clean}) ORDER BY updated DESC`;
    }
  } else {
    jql = `project = "${safeProject}" ORDER BY updated DESC`;
  }
  const result = await call<{ issues?: Array<{ key?: string }> }>(
    'jira',
    principal,
    'Search issues',
    route`/rest/api/3/search/jql?jql=${jql}&maxResults=${String(max)}&fields=summary`,
  );
  return (result.issues ?? []).map((issue) => issue.key).filter((key): key is string => Boolean(key));
}

export interface JiraVersion {
  id: string;
  name: string;
  released: boolean;
  archived: boolean;
  releaseDate?: string;
  description?: string;
}

/** Lists non-archived Jira Fix Versions for a project (unreleased first, then newest releaseDate). */
export async function listProjectVersions(principal: Principal, projectKey: string): Promise<JiraVersion[]> {
  const safeKey = projectKey.replace(/[^A-Z0-9_]/gi, '');
  const raw = await call<Array<Partial<JiraVersion>>>(
    'jira',
    principal,
    'List project versions',
    route`/rest/api/3/project/${safeKey}/versions`,
  );
  return (Array.isArray(raw) ? raw : [])
    .filter((v): v is Partial<JiraVersion> & { id: string; name: string } => typeof v.id === 'string' && typeof v.name === 'string' && !v.archived)
    .map((v) => ({
      id: v.id,
      name: v.name,
      released: Boolean(v.released),
      archived: false,
      ...(typeof v.releaseDate === 'string' ? { releaseDate: v.releaseDate } : {}),
      ...(typeof v.description === 'string' ? { description: v.description } : {}),
    }))
    .sort((a, b) => Number(a.released) - Number(b.released) || (b.releaseDate ?? '').localeCompare(a.releaseDate ?? '') || a.name.localeCompare(b.name));
}

/** Searches Jira work item keys assigned to a specific Fix Version inside a project. */
export async function searchVersionIssueKeys(
  principal: Principal,
  projectKey: string,
  versionName: string,
  max = 15,
): Promise<{ keys: string[]; truncated: boolean }> {
  const safeProject = projectKey.replace(/[^A-Z0-9_]/gi, '');
  const safeVersion = versionName.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  const jql = `project = "${safeProject}" AND fixVersion = "${safeVersion}" ORDER BY updated DESC`;
  const result = await call<{ issues?: Array<{ key?: string }> }>(
    'jira',
    principal,
    'Search version issues',
    route`/rest/api/3/search/jql?jql=${jql}&maxResults=${String(max + 1)}&fields=summary`,
  );
  const all = (result.issues ?? []).map((issue) => issue.key).filter((key): key is string => Boolean(key));
  return { keys: all.slice(0, max), truncated: all.length > max };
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

export function getIssueComment(principal: Principal, issueKey: string, commentId: string): Promise<JiraComment> {
  return call('jira', principal, 'Read comment', route`/rest/api/3/issue/${issueKey}/comment/${commentId}`);
}

export async function updateIssueComment(principal: Principal, issueKey: string, commentId: string, body: unknown): Promise<void> {
  await call('jira', principal, 'Update comment', route`/rest/api/3/issue/${issueKey}/comment/${commentId}`, {
    method: 'PUT',
    body: JSON.stringify({ body }),
  });
}

export async function updateIssueDescription(principal: Principal, issueKey: string, description: unknown): Promise<void> {
  await call('jira', principal, 'Update description', route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    body: JSON.stringify({ fields: { description } }),
  });
}

export async function updateIssueSummary(principal: Principal, issueKey: string, summary: string): Promise<void> {
  await call('jira', principal, 'Update summary', route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    body: JSON.stringify({ fields: { summary } }),
  });
}

export async function updateIssueCustomField(
  principal: Principal,
  issueKey: string,
  fieldKey: string,
  value: unknown,
): Promise<void> {
  if (!/^customfield_\d{1,12}$/.test(fieldKey)) {
    throw new AtlassianError(400, 'Update custom field', 'Invalid Jira custom field key');
  }
  await call('jira', principal, 'Update custom field', route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    body: JSON.stringify({ fields: { [fieldKey]: value } }),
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

/** True when the current user has permission to browse a Jira project (guards KVS-backed project reads). */
export async function currentUserCanBrowseProject(projectKey: string): Promise<boolean> {
  const result = await call<{ permissions?: Record<string, { havePermission?: boolean }> }>(
    'jira',
    'user',
    'Check project visibility',
    route`/rest/api/3/mypermissions?projectKey=${projectKey}&permissions=BROWSE_PROJECTS`,
  );
  return Boolean(result.permissions?.BROWSE_PROJECTS?.havePermission);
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
