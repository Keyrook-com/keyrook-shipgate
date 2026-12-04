# Forge platform notes (verified 2026-12-04)

Facts checked against developer.atlassian.com on 2026-12-04, before writing any
Phase 1–2 code. Re-check anything marked Preview before the submission.

## Tooling

| Item | Status |
|---|---|
| Node (local) | Homebrew `node@22` 22.22.2 |
| `@forge/cli` latest | 16.0.0, needs Node `^22.23.4 \|\| ^24.22.1 \|\| >=26.12.1` |
| `@forge/cli` installed | 14.2.0 (npm picked the newest that runs on Node 22.22.2) |
| `rovo:mcp` minimum CLI | 13.3.0 |
| `app.rovo` in `forge lint` | **Rejected by CLI 14.2.0** (`app should NOT have additional property 'rovo'`), so CLI 16 is needed |
| Runtime | `nodejs24.x` (recommended), `nodejs22.x`, `nodejs20.x` |
| `@forge/react` | 12.6.0, depends on `react ^18.2.0` (not React 19). It pulls ~1.3 GB of `@atlaskit/*`; installed for Phase 3 on 2026-12-04 together with `@forge/bridge` 7.4 |

## Rovo modules

- **`rovo:mcp`** (Preview): `key`, `name` (≤30 chars), `tools` (action keys, ≤50, each key <64 chars). At most one per app.
  External endpoint `https://mcp.atlassian.com/forge/<appId-uuid>`, OAuth 2.1. It is off by default: a site or org admin
  turns the tools on under Admin → Apps → Sites → Connected apps → app → Tools. Rovo must be active on the site.
- **`app.rovo`**: `tag` (≤8 chars), `description` (≤100), `keywords` (≤50 chars combined).
  It becomes mandatory for apps with `rovo:mcp` or `rovo:skill` from **2027-01-05**. We add it now.
- **`rovo:agent`**: `key`, `name` (≤30), `prompt` (inline or `resource:<key>;<path>`), `description`, `icon`,
  `conversationStarters`, `actions`, `skills` (Preview), `followUpPrompt`.
- **`action`**: `key`, `name`, `function`, `actionVerb` (`GET|CREATE|UPDATE|DELETE|TRIGGER`), `description`, `inputs`
  (`title`, `type` = `string|integer|number|boolean`, `required`, `description`). The handler is `(payload, context)`. The return value is a string or JSON (≤5 MB).
  Take `accountId` for authorization from the context, never from the inputs, because the LLM fills the inputs.
  Agents started by Automation never call `CREATE/UPDATE/DELETE/TRIGGER` actions.
- **`rovo:skill`** (Preview): `key`, `source.dir` (a folder with `SKILL.md`), `dependencies.tools` (same-app action keys).
  SKILL.md frontmatter: `name` (≤55 chars, must equal the folder name), `description` (≤1024), `allowed-tools`
  (must include every dependency). The body is ≤500 lines; scripts are not supported. An agent opts in through `skills:`.
  → We use **one folder** `skills/shipgate-preflight/` both as the Forge `rovo:skill` and as the open-source skill for Claude Code, Cursor and Kiro.

## Teamwork Graph (Preview)

- Backend call: `api.asUser().requestTeamworkGraph(query, variables, …)` from `@forge/api`. It runs **as the user only**; there is no `asApp`.
- It works only for apps installed in Jira or Confluence. **Installing an app with TWG scopes needs an org admin.**
- Scopes are per object type: `read:graph:issue:jira`, `read:graph:project:jira`, `read:graph:user:atlassian`,
  `read:graph:team:atlassian`, `read:graph:page:confluence`, `read:graph:space:confluence`, … A missing scope returns **empty data, not an error**.
- Raw `cypherQuery` is closed to new apps. The two options:
  - **Curated queries** (no registration step, endpoint `/gateway/api/graphql/twg`): e.g. `confluencePageOwners(id)`,
    `confluencePageCreator(id)`, `jiraWorkItemLinkedExternalPullRequests(id)`, `jiraWorkItemComments(id)`,
    `atlassianUserAssignedJiraWorkItems(userId)`, `jiraSpaceWorkItems(spaceAri)`, `atlassianTeamMembers(teamAri)`. `first` ≤ 25.
  - **Persisted Cypher** (`POST /gateway/api/twg/cypher-queries`): owned by the `appId`, takes about a minute to propagate. The docs **do not state**
    whether one registration covers every installation, so it is a risk on a judge's fresh site.
- **No curated query covers work item → Confluence page.** Design decision: get linked pages from Jira REST (remote links and issue links),
  then enrich them through TWG (owners/creator of each page, linked PRs, comments). The source of every signal stays visible in the UI (`twg` / `rest`).
- ARIs: issue `ari:cloud:jira:{cloudId}:issue/{id}`, user `ari:cloud:identity::user/{accountId}`.
- The docs give no query rate limits and do not say whether free dev sites are supported, so this has to be tested live in Phase 4.

## Events, storage, UI

- Jira triggers: `avi:jira:created:issue`, `avi:jira:updated:issue`, `avi:jira:commented:issue` (scope `read:jira-work`).
- Confluence triggers: `avi:confluence:created:page`, `avi:confluence:updated:page` (scope `read:confluence-content.summary`).
  The payload carries only `content.id/title/space`, so the page body has to be fetched separately.
- `trigger.filter.ignoreSelf: true` stops the app's own label or comment writes from triggering it again. Events can take up to 3 minutes to arrive.
  `forge lint` rejects `ignoreSelf` on Confluence events ("works only with Jira events"). ShipGate never writes pages, so it needs none there.

## Limits enforced by `forge lint` (CLI 14.2, read from `@forge/manifest`)

- `function.key` is at most 23 characters (`modules-validator.js`, `functionKeyLength`).
- `action.description` is at most 255 characters (the manifest schema).
- `rovo:skill`: SKILL.md `name` is 1–64 characters; `description` is 50–1024 characters; `compatibility` is at most 500 characters; the body is at most 500 lines;
  and every `dependencies.tools` key must appear in the body as a whole word (otherwise lint warns).
- Scope names are checked against `scopes/shipyard-scopes.json`. All nine ShipGate scopes are valid, including
  `read:page:confluence` and `read:graph:pull-request:external`. The trigger events map to `read:jira-work` and
  `read:confluence-content.summary` (`mapping/product-event-to-scope-mapping.json`, "current").
- Without `app.id`, lint stops at the schema check and does not validate modules, so lint only proves something once the app is registered.
- `@forge/kvs`: `kvs.get/set/query().where('key', WhereConditions.beginsWith(...))`. Secrets go through `kvs.setSecret/getSecret/deleteSecret`
  (they cannot be queried), which fits the per-installation HMAC key. Scope `storage:app`.
- UI Kit modules use `render: native` + `resource` + `resolver.function`: `jira:issuePanel` (title and icon required),
  `jira:projectPage`, `confluence:contentBylineItem` (`viewportContainer: modal|popup`, `dynamicProperties`).
- UI Kit components used: DynamicTable, Lozenge, Badge, SectionMessage, ProgressBar, EmptyState, Modal, Form, Select,
  Textfield, Tabs, Stack/Inline/Box/xcss, Heading/Text, DonutChart/BarChart, Tag, Tooltip, User.
- Verified against the installed types (`@atlaskit/forge-react-types`): `DynamicTable.emptyView` must be an element, not a string;
  `Link` takes `href` and `openNewTab`; `User` takes `accountId`; charts (`DonutChart`) take `data` plus `colorAccessor`,
  `valueAccessor` and `labelAccessor`; `showFlag` and `invoke` come from `@forge/bridge`.
- Module icons may be `resource:<resource key>;<file>.svg` (the form the CLI checks for global modules), so ShipGate ships its own
  `static/icons/shipgate.svg` and does not hot-link an external image. Resource keys are at most 23 characters.
- `@forge/resolver` calls `getDefinitions()` as `({ call: { functionKey, payload }, context }, { principal })` and copies
  `principal.accountId` into `context.accountId`. The tests call the resolver this way.

## Open questions to settle live (Phase 4)

1. Can the free Codegeist dev site use Rovo, `rovo:mcp` external access and TWG curated queries?
2. Does a TWG curated query return data on a brand-new site (where the graph may be sparse)? The REST fallback must cover the case where it does not.
3. The Devpost rule pages (codegeist2026.devpost.com) return 403 to automated fetches. The exact bonus-prize criteria must be confirmed in a browser or through the Devpost MCP bridge.
4. The UI Kit bundles are only built by `forge deploy`/`forge build`, which upload to Atlassian, so the three frontends are typechecked but not yet bundled. Check the first deploy's bundler output and render each surface once.
