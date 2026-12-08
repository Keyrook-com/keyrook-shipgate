/**
 * Pure parsers that normalise Jira REST, Confluence REST and Teamwork Graph
 * responses into one `ContextSignals` shape, plus the merger that combines a
 * REST baseline with Teamwork Graph enrichment. Every signal records where it
 * came from so the UI can show "via Teamwork Graph" vs "via Jira REST".
 */

export type StatusCategory = 'new' | 'indeterminate' | 'done' | 'unknown';
export type SignalSource = 'rest' | 'twg' | 'twg+rest';
export type TwgStatus = 'ok' | 'empty' | 'unavailable' | 'error';

export interface BlockerRef {
  key: string;
  summary: string;
  statusCategory: StatusCategory;
  relation: string;
  source: SignalSource;
}

export interface LinkedDoc {
  pageId: string;
  title: string;
  url?: string;
  owners: string[];
  lastUpdated?: string;
  source: SignalSource;
}

export interface PullRequestRef {
  id: string;
  title?: string;
  status: 'OPEN' | 'DRAFT' | 'MERGED' | 'DECLINED' | 'UNKNOWN';
  url?: string;
  source: SignalSource;
}

export interface ContextSignals {
  blockers: BlockerRef[];
  linkedDocs: LinkedDoc[];
  pullRequests: PullRequestRef[];
  /** Account ids of people accountable for the work (assignee, doc owners…). */
  owners: string[];
}

export const EMPTY_SIGNALS: ContextSignals = Object.freeze({
  blockers: [],
  linkedDocs: [],
  pullRequests: [],
  owners: [],
}) as ContextSignals;

type Obj = Record<string, unknown>;

const isObj = (value: unknown): value is Obj => typeof value === 'object' && value !== null && !Array.isArray(value);
const str = (value: unknown): string | undefined => (typeof value === 'string' && value.length > 0 ? value : undefined);
const obj = (value: unknown): Obj => (isObj(value) ? value : {});
const arr = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

export function toStatusCategory(value: unknown): StatusCategory {
  const key = str(value)?.toLowerCase();
  if (key === 'new' || key === 'to do' || key === 'todo') return 'new';
  if (key === 'indeterminate' || key === 'in progress') return 'indeterminate';
  if (key === 'done') return 'done';
  return 'unknown';
}

/** Status category of a Jira issue JSON (`fields.status.statusCategory.key`). */
export function parseIssueStatusCategory(issue: unknown): StatusCategory {
  return toStatusCategory(obj(obj(obj(obj(issue).fields).status).statusCategory).key);
}

export function parseIssueAssignee(issue: unknown): string | null {
  return str(obj(obj(obj(issue).fields).assignee).accountId) ?? null;
}

const BLOCKING_RELATION = /\b(?:is blocked by|depends on|is dependent on)\b/i;

/**
 * Blocking relations from `fields.issuelinks`. When the linked issue appears as
 * `inwardIssue`, the relation read from this issue's side is `type.inward`
 * ("is blocked by"); as `outwardIssue` it is `type.outward` ("depends on").
 */
export function parseJiraIssueLinks(issue: unknown): BlockerRef[] {
  const blockers: BlockerRef[] = [];
  for (const link of arr(obj(obj(issue).fields).issuelinks)) {
    const linkObj = obj(link);
    const type = obj(linkObj.type);
    const inward = isObj(linkObj.inwardIssue) ? linkObj.inwardIssue : undefined;
    const other = inward ?? (isObj(linkObj.outwardIssue) ? linkObj.outwardIssue : undefined);
    const relation = str(inward ? type.inward : type.outward) ?? '';
    const key = str(other?.key);
    if (!other || !key || !BLOCKING_RELATION.test(relation)) continue;
    const fields = obj(other.fields);
    blockers.push({
      key,
      summary: str(fields.summary) ?? '',
      statusCategory: toStatusCategory(obj(obj(fields.status).statusCategory).key),
      relation: relation.toLowerCase(),
      source: 'rest',
    });
  }
  return dedupeBy(blockers, (b) => b.key);
}

const CONFLUENCE_PAGE_ID = [/[?&]pageId=(\d+)/, /\/pages\/(\d+)(?:[/?#]|$)/];

export function confluencePageIdFromUrl(url: string | undefined): string | undefined {
  if (!url) return undefined;
  for (const pattern of CONFLUENCE_PAGE_ID) {
    const match = pattern.exec(url);
    if (match?.[1]) return match[1];
  }
  return undefined;
}

/** Confluence pages from `GET /rest/api/3/issue/{key}/remotelink`. */
export function parseJiraRemoteLinks(remoteLinks: unknown): LinkedDoc[] {
  const docs: LinkedDoc[] = [];
  for (const link of arr(remoteLinks)) {
    const linkObj = obj(link);
    const target = obj(linkObj.object);
    const url = str(target.url);
    const appType = str(obj(linkObj.application).type) ?? '';
    const pageId = confluencePageIdFromUrl(str(linkObj.globalId)) ?? confluencePageIdFromUrl(url);
    const isConfluence = appType === 'com.atlassian.confluence' || (url?.includes('/wiki/') ?? false);
    if (!pageId || !isConfluence) continue;
    docs.push({ pageId, title: str(target.title) ?? `Page ${pageId}`, url, owners: [], source: 'rest' });
  }
  return dedupeBy(docs, (d) => d.pageId);
}

/** Enriches a linked doc with `GET /wiki/api/v2/pages/{id}` metadata (owner, last update, canonical webui URL). */
export function applyConfluencePageMetadata(doc: LinkedDoc, page: unknown): LinkedDoc {
  const pageObj = obj(page);
  const owner = str(pageObj.ownerId) ?? str(pageObj.authorId);
  const lastUpdated = str(obj(pageObj.version).createdAt) ?? doc.lastUpdated;
  const links = obj(pageObj._links);
  const base = str(links.base);
  const webui = str(links.webui);
  const canonicalUrl = base && webui ? `${base.replace(/\/$/, '')}${webui.startsWith('/') ? '' : '/'}${webui}` : doc.url;
  return {
    ...doc,
    title: str(pageObj.title) ?? doc.title,
    ...(canonicalUrl ? { url: canonicalUrl } : {}),
    owners: owner ? uniqueSorted([...doc.owners, owner]) : doc.owners,
    ...(lastUpdated ? { lastUpdated } : {}),
  };
}

export type TwgConnection =
  | { ok: true; nodes: Obj[]; hasNextPage: boolean }
  | { ok: false; reason: 'errors' | 'no-data'; codes: string[] };

/**
 * Reads a Teamwork Graph curated-query connection (`data.<field>.edges[].node`).
 * GraphQL errors come back with HTTP 200, so the body must be inspected.
 */
export function parseTwgConnection(body: unknown, field: string): TwgConnection {
  const root = obj(body);
  const connection = obj(root.data)[field];
  const codes = arr(root.errors)
    .map((error) => str(obj(obj(error).extensions).code) ?? str(obj(error).message) ?? 'UNKNOWN')
    .slice(0, 5);
  if (!isObj(connection)) return { ok: false, reason: codes.length > 0 ? 'errors' : 'no-data', codes };
  const nodes = arr(connection.edges)
    .map((edge) => obj(edge).node)
    .filter(isObj);
  return { ok: true, nodes, hasNextPage: obj(connection.pageInfo).hasNextPage === true };
}

const USER_ARI = /^ari:cloud:identity::user\/(.+)$/;

/** Account id from a user node (`ari:cloud:identity::user/<accountId>` or a plain accountId field). */
export function accountIdFromTwgUser(node: Obj): string | undefined {
  const fromField = str(node.accountId);
  if (fromField) return fromField;
  const ari = str(node.id) ?? str(node.ari);
  return ari ? USER_ARI.exec(ari)?.[1] : undefined;
}

export function mapTwgUsers(nodes: readonly Obj[]): string[] {
  return uniqueSorted(nodes.map(accountIdFromTwgUser).filter((id): id is string => Boolean(id)));
}

function toPrStatus(value: unknown): PullRequestRef['status'] {
  const status = (str(value) ?? '').toUpperCase();
  if (status === 'OPEN' || status === 'DRAFT' || status === 'MERGED' || status === 'DECLINED') return status;
  if (status === 'CLOSED') return 'DECLINED';
  return 'UNKNOWN';
}

export function mapTwgPullRequests(nodes: readonly Obj[]): PullRequestRef[] {
  const prs: PullRequestRef[] = [];
  for (const node of nodes) {
    const id = str(node.id);
    if (!id) continue;
    const statusField = isObj(node.status) ? node.status.name : node.status ?? node.state;
    const title = str(node.title) ?? str(node.displayName) ?? str(node.name);
    const url = str(node.url) ?? str(node.webUrl);
    prs.push({
      id,
      status: toPrStatus(statusField),
      source: 'twg',
      ...(title ? { title } : {}),
      ...(url ? { url } : {}),
    });
  }
  return dedupeBy(prs, (pr) => pr.id);
}

function mergeSource(a: SignalSource, b: SignalSource): SignalSource {
  return a === b ? a : 'twg+rest';
}

/**
 * REST is the baseline (works on any site); Teamwork Graph adds or confirms
 * signals. Items found by both are marked `twg+rest`.
 */
export function mergeSignals(rest: ContextSignals, twg: ContextSignals | null): ContextSignals {
  if (!twg) return cloneSignals(rest);

  const blockers = new Map(rest.blockers.map((b) => [b.key, { ...b }]));
  for (const b of twg.blockers) {
    const existing = blockers.get(b.key);
    blockers.set(b.key, existing ? { ...existing, source: mergeSource(existing.source, b.source) } : { ...b });
  }

  const docs = new Map(rest.linkedDocs.map((d) => [d.pageId, { ...d, owners: [...d.owners] }]));
  for (const d of twg.linkedDocs) {
    const existing = docs.get(d.pageId);
    docs.set(
      d.pageId,
      existing
        ? {
            ...existing,
            owners: uniqueSorted([...existing.owners, ...d.owners]),
            source: mergeSource(existing.source, d.source),
            ...(existing.lastUpdated || d.lastUpdated ? { lastUpdated: existing.lastUpdated ?? d.lastUpdated } : {}),
          }
        : { ...d, owners: [...d.owners] },
    );
  }

  const prs = new Map(rest.pullRequests.map((p) => [p.id, { ...p }]));
  for (const p of twg.pullRequests) {
    const existing = prs.get(p.id);
    prs.set(p.id, existing ? { ...existing, source: mergeSource(existing.source, p.source) } : { ...p });
  }

  return {
    blockers: [...blockers.values()].sort((a, b) => a.key.localeCompare(b.key)),
    linkedDocs: [...docs.values()].sort((a, b) => a.pageId.localeCompare(b.pageId)),
    pullRequests: [...prs.values()].sort((a, b) => a.id.localeCompare(b.id)),
    owners: uniqueSorted([...rest.owners, ...twg.owners]),
  };
}

function cloneSignals(signals: ContextSignals): ContextSignals {
  return {
    blockers: signals.blockers.map((b) => ({ ...b })),
    linkedDocs: signals.linkedDocs.map((d) => ({ ...d, owners: [...d.owners] })),
    pullRequests: signals.pullRequests.map((p) => ({ ...p })),
    owners: [...signals.owners],
  };
}

function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort();
}

function dedupeBy<T>(items: readonly T[], key: (item: T) => string): T[] {
  const seen = new Map<string, T>();
  for (const item of items) if (!seen.has(key(item))) seen.set(key(item), item);
  return [...seen.values()];
}
