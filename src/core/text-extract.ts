/**
 * Turns Jira ADF (Atlassian Document Format) and Confluence storage-format
 * XHTML into plain text for scanning. Link targets are kept, because secrets
 * frequently hide in URLs (webhooks, connection strings, presigned links).
 */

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
