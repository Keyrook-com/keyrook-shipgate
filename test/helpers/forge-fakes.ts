/**
 * In-memory fakes for @forge/api (Jira, Confluence, Teamwork Graph) and
 * @forge/kvs, so the service layer can be exercised end to end in Vitest.
 * Responses mimic the documented REST shapes closely enough for our parsers.
 */

type Principal = 'user' | 'app';

const response = (status: number, body?: unknown) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => (body === undefined ? undefined : JSON.parse(JSON.stringify(body))),
});

/** Same contract as Forge's `route` tag: interpolated values are URL-encoded. */
export function route(strings: TemplateStringsArray, ...values: unknown[]): string {
  return strings.reduce((out, part, i) => out + part + (i < values.length ? encodeURIComponent(String(values[i])) : ''), '');
}

export interface FakeIssue {
  id: string;
  key: string;
  summary: string;
  description: unknown;
  statusName: string;
  statusCategory: 'new' | 'indeterminate' | 'done';
  assignee: string | null;
  labels: string[];
  links: unknown[];
  fixVersions?: string[];
  customFields?: Record<string, unknown>;
}

export interface FakePage {
  id: string;
  title: string;
  ownerId?: string;
  createdAt: string;
  storage: string;
}

export interface RecordedCall {
  principal: Principal;
  product: 'jira' | 'confluence' | 'twg';
  method: string;
  path: string;
}

export const adf = (...lines: string[]) => ({
  type: 'doc',
  version: 1,
  content: lines.map((text) => ({ type: 'paragraph', content: [{ type: 'text', text }] })),
});

class FakeSite {
  issues = new Map<string, FakeIssue>();
  comments = new Map<string, Array<{ id: string; body: unknown }>>();
  remoteLinks = new Map<string, unknown[]>();
  issueProperties = new Map<string, Record<string, unknown>>();
  pages = new Map<string, FakePage>();
  forbiddenPages = new Set<string>();
  forbiddenProjects = new Set<string>();
  forbiddenEdits = new Set<string>();
  issueTypesByProject = new Map<string, Array<{ id: string; name: string; subtask?: boolean }>>();
  versionsByProject = new Map<string, Array<{ id: string; name: string; released: boolean; archived?: boolean; releaseDate?: string }>>();
  lastSearchJql: string | null = null;
  lastCreatedIssueType: unknown = undefined;
  projects: Array<{ key: string; name: string }> = [{ key: 'SHIP', name: 'ShipGate Test' }];
  canApprove = true;
  twg = { fail: false, owners: {} as Record<string, string[]>, creators: {} as Record<string, string[]>, pullRequests: 0, assignedWorkItems: 0, deniedCalls: 0 };
  calls: RecordedCall[] = [];
  private nextId = 10_000;

  reset(): void {
    this.issues.clear();
    this.comments.clear();
    this.remoteLinks.clear();
    this.issueProperties.clear();
    this.pages.clear();
    this.forbiddenPages.clear();
    this.forbiddenProjects.clear();
    this.forbiddenEdits.clear();
    this.issueTypesByProject.clear();
    this.versionsByProject.clear();
    this.lastSearchJql = null;
    this.lastCreatedIssueType = undefined;
    this.projects = [{ key: 'SHIP', name: 'ShipGate Test' }];
    this.canApprove = true;
    this.twg = { fail: false, owners: {}, creators: {}, pullRequests: 0, assignedWorkItems: 0, deniedCalls: 0 };
    this.calls = [];
    this.nextId = 10_000;
  }

  getIssueProperty(issueKey: string, propertyKey = 'shipgate-readiness'): Record<string, unknown> | undefined {
    return this.issueProperties.get(`${issueKey}:${propertyKey}`);
  }

  addIssue(partial: Partial<FakeIssue> & { key: string }): FakeIssue {
    const issue: FakeIssue = {
      id: String(this.nextId++),
      summary: `Work on ${partial.key}`,
      description: adf('Routine change.'),
      statusName: 'In Progress',
      statusCategory: 'indeterminate',
      assignee: 'acc-dev',
      labels: [],
      links: [],
      ...partial,
    };
    this.issues.set(issue.key, issue);
    return issue;
  }

  addComment(issueKey: string, ...lines: string[]): void {
    const list = this.comments.get(issueKey) ?? [];
    list.push({ id: String(this.nextId++), body: adf(...lines) });
    this.comments.set(issueKey, list);
  }

  linkPage(issueKey: string, page: FakePage): void {
    this.pages.set(page.id, page);
    const links = this.remoteLinks.get(issueKey) ?? [];
    links.push({
      globalId: `appId=x&pageId=${page.id}`,
      application: { type: 'com.atlassian.confluence' },
      object: { url: `https://acme.atlassian.net/wiki/spaces/OPS/pages/${page.id}`, title: page.title },
    });
    this.remoteLinks.set(issueKey, links);
  }

  client(principal: Principal) {
    return {
      requestJira: async (path: string, init?: { method?: string; body?: string }) => this.jira(principal, path, init),
      requestConfluence: async (path: string, init?: { method?: string }) => this.confluence(principal, path, init),
      requestTeamworkGraph: async (query: string, variables: Record<string, string>, operationName: string) =>
        this.teamworkGraph(principal, query, variables, operationName),
    };
  }

  private issueJson(issue: FakeIssue) {
    return {
      id: issue.id,
      key: issue.key,
      fields: {
        summary: issue.summary,
        description: issue.description,
        status: { name: issue.statusName, statusCategory: { key: issue.statusCategory } },
        assignee: issue.assignee ? { accountId: issue.assignee } : null,
        issuelinks: issue.links,
        labels: issue.labels,
        fixVersions: (issue.fixVersions ?? []).map((name, idx) => ({ id: String(100 + idx), name })),
        project: { key: issue.key.split('-')[0] },
        ...(issue.customFields ?? {}),
      },
    };
  }

  private jira(principal: Principal, path: string, init?: { method?: string; body?: string }) {
    const method = init?.method ?? 'GET';
    this.calls.push({ principal, product: 'jira', method, path });
    const url = new URL(path, 'https://site.test');
    const parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent); // rest api 3 ...
    const [, , , resource, key, sub, propKey] = parts;

    if (resource === 'mypermissions') {
      const proj = url.searchParams.get('projectKey') ?? '';
      const canBrowse = !this.forbiddenProjects.has(proj);
      return response(200, {
        permissions: {
          BROWSE_PROJECTS: { havePermission: canBrowse },
          ADMINISTER_PROJECTS: { havePermission: canBrowse && this.canApprove },
          ADMINISTER: { havePermission: false },
        },
      });
    }
    if (resource === 'project' && key === 'search' && method === 'GET') {
      return response(200, { values: this.projects });
    }
    if (resource === 'project' && key && sub === 'versions' && method === 'GET') {
      if (principal === 'user' && this.forbiddenProjects.has(key)) return response(403);
      return response(200, this.versionsByProject.get(key) ?? []);
    }
    if (resource === 'search' && key === 'jql') {
      const jql = url.searchParams.get('jql') ?? '';
      this.lastSearchJql = jql;
      const project = /project = "([^"]+)"/.exec(jql)?.[1];
      const fixVersion = /fixVersion = "([^"]+)"/.exec(jql)?.[1];
      const maxResults = Number(url.searchParams.get('maxResults') ?? '50');
      const issues = [...this.issues.values()]
        .filter((i) => i.key.startsWith(`${project}-`))
        .filter((i) => (!fixVersion ? true : (i.fixVersions ?? []).includes(fixVersion)))
        .slice(0, Number.isFinite(maxResults) && maxResults > 0 ? maxResults : 50)
        .map((i) => ({ key: i.key }));
      return response(200, { issues });
    }
    if (resource !== 'issue') return response(404);
    if (key === 'createmeta' && sub && propKey === 'issuetypes' && method === 'GET') {
      const types = this.issueTypesByProject.get(sub);
      return types ? response(200, { issueTypes: types }) : response(404);
    }
    if (!key && method === 'POST') {
      const body = JSON.parse(init?.body ?? '{}');
      this.lastCreatedIssueType = body.fields.issuetype;
      const project = body.fields.project.key;
      const count = [...this.issues.keys()].filter((k) => k.startsWith(`${project}-`)).length;
      const issue = this.addIssue({ key: `${project}-${count + 100}`, summary: body.fields.summary, description: body.fields.description, labels: body.fields.labels });
      return response(201, { id: issue.id, key: issue.key });
    }
    const issue = key ? this.issues.get(key) : undefined;
    if (!issue) return response(404);
    if (!sub && method === 'GET') return response(200, this.issueJson(issue));
    if (!sub && method === 'PUT') {
      if (principal === 'user' && this.forbiddenEdits.has(issue.key)) return response(403);
      const body = JSON.parse(init?.body ?? '{}');
      for (const op of body.update?.labels ?? []) {
        if (op.add && !issue.labels.includes(op.add)) issue.labels.push(op.add);
        if (op.remove) issue.labels = issue.labels.filter((l) => l !== op.remove);
      }
      if (body.fields && typeof body.fields === 'object') {
        if (typeof body.fields.summary === 'string') issue.summary = body.fields.summary;
        if (body.fields.description !== undefined) issue.description = body.fields.description;
        for (const [k, v] of Object.entries(body.fields as Record<string, unknown>)) {
          if (k.startsWith('customfield_')) {
            issue.customFields = { ...(issue.customFields ?? {}), [k]: v };
          }
        }
      }
      return response(204);
    }
    if (sub === 'comment' && propKey && method === 'GET') {
      const found = (this.comments.get(issue.key) ?? []).find((c) => c.id === propKey);
      return found ? response(200, found) : response(404);
    }
    if (sub === 'comment' && propKey && method === 'PUT') {
      if (principal === 'user' && this.forbiddenEdits.has(issue.key)) return response(403);
      const list = this.comments.get(issue.key) ?? [];
      const found = list.find((c) => c.id === propKey);
      if (!found) return response(404);
      const body = JSON.parse(init?.body ?? '{}');
      found.body = body.body;
      return response(200, found);
    }
    if (sub === 'comment' && method === 'GET') return response(200, { comments: this.comments.get(issue.key) ?? [] });
    if (sub === 'comment' && method === 'POST') {
      const body = JSON.parse(init?.body ?? '{}');
      const list = this.comments.get(issue.key) ?? [];
      list.push({ id: String(this.nextId++), body: body.body });
      this.comments.set(issue.key, list);
      return response(201, {});
    }
    if (sub === 'remotelink') return response(200, this.remoteLinks.get(issue.key) ?? []);
    if (sub === 'properties' && propKey && method === 'PUT') {
      this.issueProperties.set(`${issue.key}:${propKey}`, JSON.parse(init?.body ?? '{}') as Record<string, unknown>);
      return response(200, {});
    }
    return response(404);
  }

  private confluence(principal: Principal, path: string, init?: { method?: string }) {
    this.calls.push({ principal, product: 'confluence', method: init?.method ?? 'GET', path });
    const id = /\/wiki\/api\/v2\/pages\/(\d+)/.exec(path)?.[1];
    if (principal === 'user' && id && this.forbiddenPages.has(id)) return response(403);
    const page = id ? this.pages.get(id) : undefined;
    if (!page) return response(404);
    return response(200, {
      id: page.id,
      title: page.title,
      ownerId: page.ownerId,
      version: { createdAt: page.createdAt },
      body: { storage: { value: page.storage } },
    });
  }

  private teamworkGraph(principal: Principal, _query: string, variables: Record<string, string>, operationName: string) {
    this.calls.push({ principal, product: 'twg', method: 'POST', path: operationName });
    if (this.twg.fail) return response(503);
    if (this.twg.deniedCalls > 0) {
      // Seen on Forge demo sites: HTTP 200, no data, and a transient organisation permission error.
      this.twg.deniedCalls -= 1;
      return response(200, {
        data: null,
        errors: [
          { message: 'User is not permitted to query this organization', extensions: { classification: 'ValidationError' } },
          { message: "The field at path '/graphStore/cypherQueryV2' was declared as a non null type", extensions: { classification: 'NullValueInNonNullableField' } },
        ],
      });
    }
    if (operationName === 'shipgate_pageOwners') {
      const pageId = /page\/(\d+)$/.exec(variables.id ?? '')?.[1] ?? '';
      const owners = this.twg.owners[pageId] ?? [];
      return response(200, {
        data: {
          confluencePageOwners: {
            edges: owners.map((accountId) => ({ node: { __typename: 'AtlassianUser', accountId, name: accountId } })),
            pageInfo: { hasNextPage: false },
          },
        },
      });
    }
    if (operationName === 'shipgate_pageCreator') {
      const pageId = /page\/(\d+)$/.exec(variables.id ?? '')?.[1] ?? '';
      const creators = this.twg.creators[pageId] ?? [];
      return response(200, {
        data: {
          confluencePageCreator: {
            edges: creators.map((accountId) => ({ node: { __typename: 'AtlassianUser', accountId, name: accountId } })),
            pageInfo: { hasNextPage: false },
          },
        },
      });
    }
    if (operationName === 'shipgate_linkedPullRequests') {
      return response(200, {
        data: {
          jiraWorkItemLinkedExternalPullRequests: {
            edges: Array.from({ length: this.twg.pullRequests }, () => ({ node: { __typename: 'ExternalPullRequest' } })),
            pageInfo: { hasNextPage: false },
          },
        },
      });
    }
    if (operationName === 'shipgate_userAssignedWorkItems') {
      return response(200, {
        data: {
          atlassianUserAssignedJiraWorkItems: {
            edges: Array.from({ length: this.twg.assignedWorkItems }, (_, i) => ({
              node: { __typename: 'JiraWorkItem', id: `ari:cloud:jira:cloud-1:issue/${1000 + i}` },
            })),
            pageInfo: { hasNextPage: false },
          },
        },
      });
    }
    return response(200, { data: null, errors: [{ message: 'unknown', extensions: { code: 'BAD_REQUEST' } }] });
  }
}

export const fakeSite = new FakeSite();

const clone = <T>(value: T): T => (value === undefined ? value : JSON.parse(JSON.stringify(value)));

class KeyConflictError extends Error {
  code = 'KEY_ALREADY_EXISTS';
  responseDetails = { status: 409, statusText: 'Conflict' };
}

class FakeKvs {
  data = new Map<string, unknown>();
  secrets = new Map<string, unknown>();

  reset(): void {
    this.data.clear();
    this.secrets.clear();
  }

  async get<T>(key: string): Promise<T | undefined> {
    return clone(this.data.get(key) as T | undefined);
  }

  async set(key: string, value: unknown, options?: { keyPolicy?: string }): Promise<void> {
    if (options?.keyPolicy === 'FAIL_IF_EXISTS' && this.data.has(key)) throw new KeyConflictError('exists');
    this.data.set(key, clone(value));
  }

  async delete(key: string): Promise<void> {
    this.data.delete(key);
  }

  async getSecret<T>(key: string): Promise<T | undefined> {
    return clone(this.secrets.get(key) as T | undefined);
  }

  async setSecret(key: string, value: unknown, options?: { keyPolicy?: string }): Promise<void> {
    if (options?.keyPolicy === 'FAIL_IF_EXISTS' && this.secrets.has(key)) throw new KeyConflictError('exists');
    this.secrets.set(key, clone(value));
  }

  query() {
    let prefix = '';
    let limit = 100;
    let cursor = 0;
    const builder = {
      where: (_field: string, condition: { values: [string] }) => {
        prefix = condition.values[0];
        return builder;
      },
      limit: (n: number) => {
        limit = n;
        return builder;
      },
      cursor: (c: string) => {
        cursor = Number(c);
        return builder;
      },
      getMany: async () => {
        const keys = [...this.data.keys()].filter((k) => k.startsWith(prefix)).sort();
        const page = keys.slice(cursor, cursor + limit);
        const next = cursor + limit < keys.length ? String(cursor + limit) : undefined;
        return { results: page.map((key) => ({ key, value: clone(this.data.get(key)) })), ...(next ? { nextCursor: next } : {}) };
      },
    };
    return builder;
  }
}

export const fakeKvs = new FakeKvs();

export const WhereConditions = {
  beginsWith: (value: string) => ({ condition: 'BEGINS_WITH', values: [value] }),
};
