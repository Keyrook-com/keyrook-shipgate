/**
 * Turns Jira ADF (Atlassian Document Format) and Confluence storage-format
 * XHTML into plain text for scanning. Link targets are kept, because secrets
 * frequently hide in URLs (webhooks, connection strings, presigned links).
 */

import { placeholderTag } from './sanitizer';
import { findSecretSpans } from './secret-scanner';

const MAX_DEPTH = 200;

const BLOCK_NODES = new Set([
  'paragraph',
  'heading',
  'codeBlock',
  'blockquote',
  'listItem',
  'tableCell',
  'tableHeader',
  'tableRow',
  'panel',
  'expand',
  'nestedExpand',
  'rule',
  'mediaSingle',
  'decisionItem',
  'taskItem',
]);

interface AdfNode {
  type?: unknown;
  text?: unknown;
  attrs?: Record<string, unknown>;
  marks?: Array<{ type?: unknown; attrs?: Record<string, unknown> }>;
  content?: unknown;
}

function isNode(value: unknown): value is AdfNode {
  return typeof value === 'object' && value !== null;
}

export function adfToText(document: unknown): string {
  const parts: string[] = [];
  const visit = (node: unknown, depth: number): void => {
    if (!isNode(node) || depth > MAX_DEPTH) return;
    if (Array.isArray(node)) {
      for (const child of node) visit(child, depth + 1);
      return;
    }
    const type = typeof node.type === 'string' ? node.type : '';
    if (type === 'text' && typeof node.text === 'string') {
      parts.push(node.text);
      for (const mark of node.marks ?? []) {
        const href = mark?.attrs?.href;
        if (mark?.type === 'link' && typeof href === 'string' && href !== node.text) parts.push(` ${href}`);
      }
    } else if (type === 'hardBreak') {
      parts.push('\n');
    } else if (type === 'inlineCard' || type === 'blockCard' || type === 'embedCard') {
      const url = node.attrs?.url;
      if (typeof url === 'string') parts.push(` ${url} `);
    }
    if (Array.isArray(node.content)) for (const child of node.content) visit(child, depth + 1);
    if (BLOCK_NODES.has(type)) parts.push('\n');
  };
  visit(document, 0);
  return parts.join('').replace(/\n{3,}/g, '\n\n').trim();
}

export interface RedactOptions {
  allowlist?: readonly string[];
  customPrefixes?: readonly string[];
  includeCompliancePii?: boolean;
  fingerprintKey?: string;
  /** When set, only spans whose keyed fingerprint matches this value are redacted. */
  targetFingerprint?: string;
}

export interface CustomFieldText {
  fieldKey: string;
  text: string;
  isAdf: boolean;
}

const MAX_CUSTOM_FIELDS = 30;
const MAX_CUSTOM_FIELD_CHARS = 20_000;
const CUSTOM_FIELD_KEY = /^customfield_\d{1,12}$/;

/**
 * Extracts scannable string or Atlassian Document Format (ADF) custom fields
 * from a Jira work item's `fields` object (`customfield_*`). Non-text fields
 * (story points, sprints, dropdown options, user pickers) are skipped cleanly.
 */
export function extractCustomFieldTexts(fields: Record<string, unknown> | undefined): CustomFieldText[] {
  if (!fields || typeof fields !== 'object') return [];
  const out: CustomFieldText[] = [];
  for (const [key, value] of Object.entries(fields)) {
    if (out.length >= MAX_CUSTOM_FIELDS) break;
    if (!CUSTOM_FIELD_KEY.test(key) || value === null || value === undefined) continue;
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if (trimmed.length >= 6) {
        out.push({ fieldKey: key, text: trimmed.slice(0, MAX_CUSTOM_FIELD_CHARS), isAdf: false });
      }
    } else if (typeof value === 'object' && !Array.isArray(value) && (value as { type?: unknown }).type === 'doc') {
      const text = adfToText(value);
      if (text.length >= 6) {
        out.push({ fieldKey: key, text: text.slice(0, MAX_CUSTOM_FIELD_CHARS), isAdf: true });
      }
    }
  }
  return out;
}

/**
 * Surgically replaces detected secret spans in a plain string with
 * `[REDACTED:<RULE_ID>]`. When `targetFingerprint` is provided, only spans
 * matching that exact credential fingerprint are replaced.
 */
export function redactTextByFingerprint(text: string, options: RedactOptions = {}): { text: string; redactedCount: number } {
  if (!text) return { text, redactedCount: 0 };
  const { spans, input } = findSecretSpans(text, {
    allowlist: options.allowlist,
    customPrefixes: options.customPrefixes,
    ...(options.includeCompliancePii ? { includeCompliancePii: true } : {}),
    ...(options.fingerprintKey !== undefined ? { fingerprintKey: options.fingerprintKey } : {}),
  });
  const matched = options.targetFingerprint ? spans.filter((s) => s.fingerprint === options.targetFingerprint) : spans;
  if (matched.length === 0) return { text, redactedCount: 0 };

  let out = '';
  let cursor = 0;
  for (const span of matched) {
    out += input.slice(cursor, span.start);
    out += placeholderTag(span.ruleId);
    cursor = span.end;
  }
  out += input.slice(cursor) + text.slice(input.length);
  return { text: out, redactedCount: matched.length };
}

/**
 * Handles secrets split across adjacent text nodes inside the same container
 * (for example, partial bold formatting) while preserving unaffected sibling nodes.
 */
function redactSplitTextRun(nodes: unknown[], options: RedactOptions): { content: unknown[]; redactedCount: number } {
  let redactedCount = 0;
  const out: unknown[] = [];
  let i = 0;
  while (i < nodes.length) {
    const startIdx = i;
    const run: Array<Record<string, unknown>> = [];
    while (i < nodes.length && isNode(nodes[i]) && (nodes[i] as AdfNode).type === 'text' && typeof (nodes[i] as AdfNode).text === 'string') {
      run.push(nodes[i] as Record<string, unknown>);
      i += 1;
    }
    if (run.length <= 1) {
      if (run.length === 1) out.push(run[0]);
      else {
        out.push(nodes[startIdx]);
        i += 1;
      }
      continue;
    }
    const joined = run.map((n) => String(n.text)).join('');
    const { spans } = findSecretSpans(joined, {
      allowlist: options.allowlist,
      customPrefixes: options.customPrefixes,
      ...(options.includeCompliancePii ? { includeCompliancePii: true } : {}),
      ...(options.fingerprintKey !== undefined ? { fingerprintKey: options.fingerprintKey } : {}),
    });
    const matched = options.targetFingerprint ? spans.filter((s) => s.fingerprint === options.targetFingerprint) : spans;
    if (matched.length === 0) {
      out.push(...run);
      continue;
    }
    redactedCount += matched.length;
    const pieces: Array<{ node: Record<string, unknown>; start: number; end: number }> = [];
    let offset = 0;
    for (const node of run) {
      const len = String(node.text).length;
      pieces.push({ node, start: offset, end: offset + len });
      offset += len;
    }
    for (const piece of pieces) {
      let nextText = String(piece.node.text);
      // Apply overlapping spans from right to left so offsets stay valid within this text node.
      for (let sIdx = matched.length - 1; sIdx >= 0; sIdx -= 1) {
        const span = matched[sIdx]!;
        if (span.end <= piece.start || span.start >= piece.end) continue;
        const localStart = Math.max(0, span.start - piece.start);
        const localEnd = Math.min(nextText.length, span.end - piece.start);
        const replacement = span.start >= piece.start ? placeholderTag(span.ruleId) : '';
        nextText = nextText.slice(0, localStart) + replacement + nextText.slice(localEnd);
      }
      if (nextText.length > 0) out.push({ ...piece.node, text: nextText });
    }
  }
  return { content: out, redactedCount };
}

/**
 * In-place Jira ADF redactor: clones the ADF document preserving all tables,
 * headings, code blocks, lists, and non-secret marks while replacing ONLY
 * matched secret spans (in text nodes, link `href` marks, and smart cards)
 * with `[REDACTED:<RULE_ID>]`.
 */
export function redactAdfDocument(document: unknown, options: RedactOptions = {}): { document: unknown; redactedCount: number } {
  let redactedCount = 0;

  const visit = (node: unknown, depth: number): unknown => {
    if (!isNode(node) || depth > MAX_DEPTH) return node;
    if (Array.isArray(node)) return node.map((child) => visit(child, depth + 1));

    const record = node as Record<string, unknown>;
    const type = typeof record.type === 'string' ? record.type : '';

    if (type === 'text' && typeof record.text === 'string') {
      const textRes = redactTextByFingerprint(record.text, options);
      let nextText = textRes.text;
      let localCount = textRes.redactedCount;
      let nextMarks = record.marks as Array<{ type?: unknown; attrs?: Record<string, unknown> }> | undefined;
      let marksChanged = false;
      if (Array.isArray(nextMarks)) {
        const keptMarks: Array<{ type?: unknown; attrs?: Record<string, unknown> }> = [];
        for (const mark of nextMarks) {
          const href = mark?.attrs?.href;
          if (mark?.type === 'link' && typeof href === 'string') {
            const hrefRes = redactTextByFingerprint(href, options);
            if (hrefRes.redactedCount > 0) {
              marksChanged = true;
              if (localCount === 0) localCount += hrefRes.redactedCount;
              continue;
            }
          }
          keptMarks.push(mark);
        }
        if (marksChanged) nextMarks = keptMarks;
      }
      if (localCount > 0 || marksChanged) {
        redactedCount += localCount;
        const cloned: Record<string, unknown> = { ...record, text: nextText };
        if (marksChanged) {
          if (nextMarks && nextMarks.length > 0) cloned.marks = nextMarks;
          else delete cloned.marks;
        }
        return cloned;
      }
      return node;
    }

    if (type === 'inlineCard' || type === 'blockCard' || type === 'embedCard') {
      const url = (record.attrs as Record<string, unknown> | undefined)?.url;
      if (typeof url === 'string') {
        const urlRes = redactTextByFingerprint(url, options);
        if (urlRes.redactedCount > 0) {
          redactedCount += urlRes.redactedCount;
          if (type === 'inlineCard') return { type: 'text', text: urlRes.text };
          return { type: 'paragraph', content: [{ type: 'text', text: urlRes.text }] };
        }
      }
      return node;
    }

    if (Array.isArray(record.content)) {
      let changed = false;
      let nextContent = record.content.map((child) => {
        const updated = visit(child, depth + 1);
        if (updated !== child) changed = true;
        return updated;
      });
      const splitRes = redactSplitTextRun(nextContent, options);
      if (splitRes.redactedCount > 0) {
        redactedCount += splitRes.redactedCount;
        nextContent = splitRes.content;
        changed = true;
      }
      if (changed) return { ...record, content: nextContent };
    }

    return node;
  };

  const nextDoc = visit(document, 0);
  return { document: nextDoc, redactedCount };
}

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};

function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-f]{1,6}|#[0-9]{1,7}|[a-z]{2,8});/gi, (whole, entity: string) => {
    if (entity[0] === '#') {
      const isHex = entity[1] === 'x' || entity[1] === 'X';
      const code = Number.parseInt(entity.slice(isHex ? 2 : 1), isHex ? 16 : 10);
      return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    return NAMED_ENTITIES[entity.toLowerCase()] ?? whole;
  });
}

/**
 * Confluence storage format → text. CDATA bodies (code / noformat macros) are
 * kept verbatim; attribute values that carry URLs (`href`, `ri:value`) are kept.
 */
export function storageToText(xhtml: string | null | undefined): string {
  if (!xhtml) return '';
  const cdata: string[] = [];
  const sentinel = (index: number) => `\u0000${index}\u0000`;
  let text = xhtml.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_whole, body: string) => {
    cdata.push(body);
    return sentinel(cdata.length - 1);
  });
  // Linear single-pass tag inspection avoids quadratic regex backtracking on malformed `<` runs.
  text = text.replace(/<[^<>]{1,4000}>/g, (tag) => {
    const attr = /\s(?:href|ri:value)=["']([^"']{1,2000})["']/i.exec(tag);
    return attr?.[1] ? `${tag} ${attr[1]} ` : tag;
  });
  text = text
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|h[1-6]|li|tr|td|th|pre|blockquote|ac:structured-macro|table)>/gi, '\n')
    .replace(/<[^>]+>/g, '');
  text = decodeEntities(text);
  // eslint-disable-next-line no-control-regex
  text = text.replace(/\u0000(\d+)\u0000/g, (_whole, index: string) => `\n${cdata[Number(index)] ?? ''}\n`);
  return text.replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}
