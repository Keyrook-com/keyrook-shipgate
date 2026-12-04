import { describe, expect, it } from 'vitest';
import {
  DEFAULT_POLICY,
  assessRelease,
  computeContextHash,
  type OpenFinding,
  type ReleaseContext,
} from '../src/core/context-engine';
import {
  EMPTY_SIGNALS,
  accountIdFromTwgUser,
  applyConfluencePageMetadata,
  confluencePageIdFromUrl,
  mapTwgPullRequests,
  mapTwgUsers,
  mergeSignals,
  parseIssueAssignee,
  parseIssueStatusCategory,
  parseJiraIssueLinks,
  parseJiraRemoteLinks,
  parseTwgConnection,
  type BlockerRef,
  type ContextSignals,
  type LinkedDoc,
} from '../src/core/context-parsers';

const NOW = Date.parse('2026-12-04T10:00:00Z');
const DAY = 86_400_000;

const doc = (pageId: string, extra: Partial<LinkedDoc> = {}): LinkedDoc => ({
  pageId,
  title: `Runbook ${pageId}`,
  owners: ['acc-owner'],
  lastUpdated: new Date(NOW - 5 * DAY).toISOString(),
  source: 'rest',
  ...extra,
});
const blocker = (key: string, statusCategory: BlockerRef['statusCategory']): BlockerRef => ({
  key,
  summary: `Blocker ${key}`,
  statusCategory,
  relation: 'is blocked by',
  source: 'rest',
});
const finding = (id: string, severity: OpenFinding['severity']): OpenFinding => ({
  id,
  ruleId: 'github-pat-classic',
  severity,
  location: { kind: 'jira-description', ref: 'SHIP-1' },
});

function context(overrides: Partial<ReleaseContext> = {}, signals: Partial<ContextSignals> = {}): ReleaseContext {
  return {
    issueKey: 'SHIP-1',
    issueStatusCategory: 'indeterminate',
    assigneeAccountId: 'acc-dev',
    openFindings: [],
    signals: { ...EMPTY_SIGNALS, linkedDocs: [doc('100')], ...signals },
    twgStatus: 'ok',
    hasActiveApproval: true,
    now: NOW,
    ...overrides,
  };
}

const jiraLink = (direction: 'inward' | 'outward', typeName: string, inward: string, outward: string, key: string, status: string) => ({
  type: { name: typeName, inward, outward },
  [`${direction}Issue`]: { key, fields: { summary: `Issue ${key}`, status: { statusCategory: { key: status } } } },
});

describe('Jira / Confluence REST parsers', () => {
  it('reads blocking relations from both link directions', () => {
    const issue = {
      fields: {
        issuelinks: [
          jiraLink('inward', 'Blocks', 'is blocked by', 'blocks', 'SHIP-2', 'indeterminate'),
          jiraLink('outward', 'Blocks', 'is blocked by', 'blocks', 'SHIP-3', 'new'),
          jiraLink('outward', 'Dependency', 'is depended on by', 'depends on', 'SHIP-4', 'done'),
          jiraLink('inward', 'Relates', 'relates to', 'relates to', 'SHIP-5', 'new'),
          { type: {}, inwardIssue: null },
        ],
      },
    };
    expect(parseJiraIssueLinks(issue).map((b) => [b.key, b.relation, b.statusCategory])).toEqual([
      ['SHIP-2', 'is blocked by', 'indeterminate'],
      ['SHIP-4', 'depends on', 'done'],
    ]);
  });

  it('reads status category and assignee defensively', () => {
    const issue = { fields: { status: { statusCategory: { key: 'done' } }, assignee: { accountId: 'acc-9' } } };
    expect(parseIssueStatusCategory(issue)).toBe('done');
    expect(parseIssueAssignee(issue)).toBe('acc-9');
    expect(parseIssueStatusCategory({})).toBe('unknown');
    expect(parseIssueAssignee({ fields: { assignee: null } })).toBeNull();
  });

  it('extracts Confluence pages from Jira remote links and ignores other links', () => {
    const links = [
      {
        globalId: 'appId=abc&pageId=12345',
        application: { type: 'com.atlassian.confluence' },
        object: { url: 'https://acme.atlassian.net/wiki/pages/viewpage.action?pageId=12345', title: 'Deploy runbook' },
      },
      { object: { url: 'https://acme.atlassian.net/wiki/spaces/OPS/pages/777/ADR-12', title: 'ADR-12' } },
      { object: { url: 'https://github.com/acme/app/pull/9', title: 'PR' } },
      { object: { url: 'https://acme.atlassian.net/wiki/spaces/OPS/pages/777/ADR-12', title: 'dup' } },
    ];
    expect(parseJiraRemoteLinks(links).map((d) => [d.pageId, d.title])).toEqual([
      ['12345', 'Deploy runbook'],
      ['777', 'ADR-12'],
    ]);
    expect(confluencePageIdFromUrl('https://x/wiki/spaces/A/pages/55')).toBe('55');
    expect(parseJiraRemoteLinks('nope')).toEqual([]);
  });

  it('applies Confluence page owner and last-updated metadata', () => {
    const enriched = applyConfluencePageMetadata(doc('1', { owners: [] }), {
      title: 'Prod deploy runbook',
      ownerId: 'acc-lead',
      version: { createdAt: '2026-11-30T08:00:00Z' },
    });
    expect(enriched).toMatchObject({ title: 'Prod deploy runbook', owners: ['acc-lead'], lastUpdated: '2026-11-30T08:00:00Z' });
  });
});

describe('Teamwork Graph parsers', () => {
  it('reads curated-query connections', () => {
    const body = {
      data: {
        confluencePageOwners: {
          edges: [{ node: { id: 'ari:cloud:identity::user/acc-1' } }, { node: { accountId: 'acc-2' } }, { node: null }],
          pageInfo: { hasNextPage: true },
        },
      },
    };
    const parsed = parseTwgConnection(body, 'confluencePageOwners');
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.hasNextPage).toBe(true);
      expect(mapTwgUsers(parsed.nodes)).toEqual(['acc-1', 'acc-2']);
    }
  });

  it('surfaces GraphQL errors returned with HTTP 200', () => {
    const body = { data: { confluencePageOwners: null }, errors: [{ message: 'x', extensions: { code: 'FORBIDDEN' } }] };
    expect(parseTwgConnection(body, 'confluencePageOwners')).toEqual({ ok: false, reason: 'errors', codes: ['FORBIDDEN'] });
    expect(parseTwgConnection({}, 'missing')).toEqual({ ok: false, reason: 'no-data', codes: [] });
  });

  it('maps users and pull requests from loosely-typed nodes', () => {
    expect(accountIdFromTwgUser({ ari: 'ari:cloud:identity::user/acc-7' })).toBe('acc-7');
    expect(accountIdFromTwgUser({ id: 'ari:cloud:jira:site:issue/1' })).toBeUndefined();
    const prs = mapTwgPullRequests([
      { id: 'pr-1', title: 'Fix', status: 'OPEN', url: 'https://git/1' },
      { id: 'pr-2', displayName: 'Old', state: 'closed' },
      { id: 'pr-3', status: { name: 'MERGED' } },
      { title: 'no id' },
    ]);
    expect(prs.map((p) => [p.id, p.status])).toEqual([
      ['pr-1', 'OPEN'],
      ['pr-2', 'DECLINED'],
      ['pr-3', 'MERGED'],
    ]);
  });

  it('merges REST baseline with Teamwork Graph enrichment and tracks sources', () => {
    const rest: ContextSignals = {
      blockers: [blocker('SHIP-2', 'new')],
      linkedDocs: [doc('100', { owners: [] })],
      pullRequests: [],
      owners: ['acc-dev'],
    };
    const twg: ContextSignals = {
      blockers: [{ ...blocker('SHIP-2', 'new'), source: 'twg' }, { ...blocker('SHIP-9', 'indeterminate'), source: 'twg' }],
      linkedDocs: [{ ...doc('100', { owners: ['acc-lead'] }), source: 'twg' }],
      pullRequests: [{ id: 'pr-1', status: 'OPEN', source: 'twg' }],
      owners: ['acc-lead'],
    };
    const merged = mergeSignals(rest, twg);
    expect(merged.blockers.map((b) => [b.key, b.source])).toEqual([
      ['SHIP-2', 'twg+rest'],
      ['SHIP-9', 'twg'],
    ]);
    expect(merged.linkedDocs[0]).toMatchObject({ pageId: '100', owners: ['acc-lead'], source: 'twg+rest' });
    expect(merged.pullRequests).toHaveLength(1);
    expect(merged.owners).toEqual(['acc-dev', 'acc-lead']);
    expect(mergeSignals(rest, null)).toEqual(rest);
    expect(mergeSignals(rest, null)).not.toBe(rest);
  });
});

describe('assessRelease', () => {
  it('scores a clean, approved, documented work item 100 / SHIP_READY', () => {
    const result = assessRelease(context());
    expect(result).toMatchObject({ score: 100, verdict: 'SHIP_READY', factors: [] });
  });

  it('requires a human sign-off even when the context is clean', () => {
    const result = assessRelease(context({ hasActiveApproval: false }));
    expect(result.verdict).toBe('NEEDS_SIGNOFF');
    expect(result.score).toBe(90);
    expect(result.factors.map((f) => f.id)).toEqual(['signoff']);
  });

  it('blocks on high-severity secrets, ahead of dependency blockers', () => {
    const result = assessRelease(
      context({ openFindings: [finding('f1', 'CRITICAL')] }, { blockers: [blocker('SHIP-2', 'new')] }),
    );
    expect(result.verdict).toBe('BLOCKED_SECRETS');
    expect(result.score).toBe(100 - 40 - 20);
  });

  it('blocks on unresolved dependencies but ignores finished ones', () => {
    expect(assessRelease(context({}, { blockers: [blocker('SHIP-2', 'indeterminate')] })).verdict).toBe('BLOCKED_DEPENDENCY');
    expect(assessRelease(context({}, { blockers: [blocker('SHIP-2', 'done')] })).verdict).toBe('SHIP_READY');
  });

  it('treats medium findings as a score penalty, not a hard block', () => {
    const result = assessRelease(context({ openFindings: [finding('f1', 'MEDIUM')] }));
    expect(result.verdict).toBe('SHIP_READY');
    expect(result.score).toBe(90);
  });

  it('caps penalties and clamps the score at zero', () => {
    const many = Array.from({ length: 10 }, (_, i) => finding(`f${i}`, 'CRITICAL'));
    const result = assessRelease(
      context(
        { openFindings: many, assigneeAccountId: null, hasActiveApproval: false },
        { linkedDocs: [], blockers: [blocker('A-1', 'new'), blocker('A-2', 'new'), blocker('A-3', 'new')] },
      ),
    );
    const secrets = result.factors.find((f) => f.id === 'secrets');
    const blockers = result.factors.find((f) => f.id === 'blockers');
    expect(secrets?.delta).toBe(-DEFAULT_POLICY.secretPenaltyCap);
    expect(blockers?.delta).toBe(-DEFAULT_POLICY.blockerPenaltyCap);
    expect(result.score).toBe(0);
  });

  it('penalises missing, stale and unowned documentation', () => {
    expect(assessRelease(context({}, { linkedDocs: [] })).factors.map((f) => f.id)).toEqual(['docs-missing']);
    const stale = doc('1', { lastUpdated: new Date(NOW - 200 * DAY).toISOString(), owners: [] });
    const ids = assessRelease(context({}, { linkedDocs: [stale] })).factors.map((f) => f.id);
    expect(ids).toEqual(['docs-stale', 'docs-unowned']);
  });

  it('keeps an approved gate below threshold in NEEDS_SIGNOFF', () => {
    const result = assessRelease(
      context(
        { assigneeAccountId: null, openFindings: [finding('m1', 'MEDIUM'), finding('m2', 'MEDIUM')] },
        { linkedDocs: [] },
      ),
    );
    expect(result.score).toBe(100 - 20 - 15 - 10);
    expect(result.verdict).toBe('NEEDS_SIGNOFF');
  });

  it('explains when Teamwork Graph context was unavailable', () => {
    const result = assessRelease(context({ twgStatus: 'unavailable' }));
    expect(result.reasons.some((reason) => reason.includes('Teamwork Graph was unavailable'))).toBe(true);
    expect(result.twgStatus).toBe('unavailable');
  });
});

describe('computeContextHash', () => {
  const base = { issueKey: 'SHIP-1', openFindings: [{ id: 'a' }, { id: 'b' }], unresolvedBlockerKeys: ['SHIP-2'] };

  it('is a deterministic, order-independent SHA-256 digest', () => {
    const hash = computeContextHash(base);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(computeContextHash({ ...base, openFindings: [{ id: 'b' }, { id: 'a' }, { id: 'a' }] })).toBe(hash);
  });

  it('changes when a new secret or blocker appears', () => {
    const hash = computeContextHash(base);
    expect(computeContextHash({ ...base, openFindings: [...base.openFindings, { id: 'c' }] })).not.toBe(hash);
    expect(computeContextHash({ ...base, unresolvedBlockerKeys: ['SHIP-2', 'SHIP-3'] })).not.toBe(hash);
  });

  it('is what assessRelease reports, ignoring finished blockers', () => {
    const result = assessRelease(context({}, { blockers: [blocker('SHIP-2', 'done')] }));
    expect(result.contextHash).toBe(computeContextHash({ issueKey: 'SHIP-1', openFindings: [], unresolvedBlockerKeys: [] }));
  });
});
