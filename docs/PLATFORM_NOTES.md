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
| CLI 16 setup (2026-12-04) | `brew upgrade node@22` is not usable here: macOS 14 is a Homebrew Tier 3 configuration with no bottles, so it would build Node, cmake and two Pythons from source. Instead, the official `node-v22.23.5-darwin-arm64.tar.xz` (SHA-256 checked against nodejs.org's SHASUMS256.txt) lives in `~/.local/node-v22.23.5`, with CLI 16.0.0 installed into it. Run Forge with `export PATH="$HOME/.local/node-v22.23.5/bin:$PATH"`. Homebrew Node 22.22.2 still runs the tests. |
| CLI 16 login | CLI 16 does not reuse CLI 14.2's stored login, and even `forge lint` needs one. Run `forge login` again under the new PATH. |
| CLI 16 result | `app.rovo` restored; `forge lint` clean; version 2.4.0 deployed to development and accepted by the server; MCP still connected. CLI 14.2 was then removed from Homebrew's global modules, so always use the PATH above (`npx forge` no longer finds a CLI). |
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
   Rovo: yes. MCP: the switch exists but is off (see below). TWG: no, every query is denied (see below).
2. Does a TWG curated query return data on a brand-new site (where the graph may be sparse)? The REST fallback must cover the case where it does not.
   Not testable yet: the demo site denies every query, so only the REST fallback has run live.
3. The Devpost rule pages (codegeist2026.devpost.com) return 403 to automated fetches. The exact bonus-prize criteria must be confirmed in a browser or through the Devpost MCP bridge.
4. The UI Kit bundles are only built by `forge deploy`/`forge build`, which upload to Atlassian, so the three frontends are typechecked but not yet bundled. Check the first deploy's bundler output and render each surface once.
   Done: the bundler needs `outDir` (not `noEmit`) in tsconfig.json, and all three surfaces render.

## Phase 4 live results (development environment, 2026-12-04)

Site `one-atlas-hmrg.atlassian.net` (a Forge demo site), installed in Jira and Confluence from the development environment.

| Surface or flow | Result |
|---|---|
| `jira:projectPage` | Renders. Create demo work item, scan, stat cards, donut chart and all four tabs work. |
| `jira:issuePanel` | Renders under "View app actions" → ShipGate. Shows masked findings only. |
| Demo seed → scan → label | 3 findings (2 critical, 1 high), score 5/100 "Blocked: leaked secrets", label `shipgate-secret-alert` applied. |
| Mark rotated ×3 | Score 75/100 "Needs sign-off". |
| Approve gate | "Gate approved" modal shows the gate id and the `sg1.` receipt once; score 85/100 "Ship ready". |
| Revoke gate with reason | Gate state `revoked`, flag "Gate revoked", score drops back to "Needs sign-off". |
| Audit trail | "Audit chain verified" over 6 events (detected, 3× rotated, approved, revoked with the reason). |
| `confluence:contentBylineItem` | "ShipGate (Development)" byline opens the popup; a clean page shows "No exposed secrets". |
| `rovo:agent` | "ShipGate Guardian" is listed in the Rovo agent picker with its description and conversation starters. Asked "Is PLAT-33510 safe to ship right now?", it called `evaluate-release-readiness` and answered with the verdict, the score, the revoked gate and next steps. |
| `rovo:mcp` | Off by default. The switch is Admin → (site) Connected apps → keyrook-shipgate → Details → **Tools: "Expose tools to MCP-compatible apps" → Enable tools** (a confirm dialog follows). It is not on the org-level "Atlassian MCP server" page. Turned on for the dev installation on 2026-12-04 with the site owner's approval; it stays "Enabled" after a reload. The switch is **per installation**: Jira and Confluence each have one, and external calls only worked once the Confluence one was on too. Claude Code then connects and lists all 7 tools. See "rovo:mcp from an external client" below. |
| Teamwork Graph | Live on Production 3.5.0+ once a Confluence page is linked to a Jira work item (`confluencePageOwners` returned the real owner + avatar; badge shows `Teamwork Graph: connected`). See the next section for the earlier dev-site note. |

### Teamwork Graph on the demo site (resolved on Production 3.5.0+)

- Earlier development testing on 2026-12-04 saw intermittent HTTP 200 GraphQL responses with
  `User is not permitted to query this organization` when no Confluence page was linked yet. ShipGate keeps one automatic
  retry for that transient error and degrades cleanly to Jira and Confluence REST whenever the graph is unavailable.
- **Verified live on Production `3.5.0` (2026-12-08):** Once a real Confluence runbook (`Checkout Service v2.4 Production Runbook`,
  page `4194305`) was linked onto `PLAT-33510`, `confluencePageOwners` succeeded live in Production, resolving the real owner
  (`Phuong Ngo`) and lighting up **`Teamwork Graph: connected`** in the Context tab (`Signal source: Teamwork Graph + REST`).
- In Production `3.6.0`, ShipGate also falls back to `confluencePageCreator` when `confluencePageOwners` returns empty, using
  the same `read:graph:page:confluence` and `read:graph:user:atlassian` scopes.

### rovo:mcp from an external client

- Discovery works as the MCP spec says: an unauthenticated `POST` returns 401 with
  `resource_metadata="https://mcp.atlassian.com/.well-known/oauth-protected-resource/forge/<appId>"`, which names the
  authorization server `https://auth.atlassian.com/<issuer-path>` (DCR at `<issuer>/dcr/register`, PKCE S256, public clients).
- **Claude Code works** (the client the Forge hello-world tutorial uses):
  `claude mcp add --transport http shipgate-dev https://mcp.atlassian.com/forge/<appId>`, then `/mcp` → Authenticate → consent.
- A hand-written OAuth client (DCR + PKCE + `resource` + localhost callback) reaches the consent screen, but after Accept
  `POST /authorize/resume` redirects to `invalid_request: Incorrect request parameters`. Dropping `prompt`, adding the
  `refresh_token` grant and requesting only app-declared scopes did not change it. The docs list no required parameters, so
  the demo and the README should tell users to connect with a supported client (Claude Code, etc.), not a custom one.
- **Tool names carry the environment**: `evaluate-release-readiness_development`, … (production presumably has no suffix; check
  after the production deploy). SKILL.md and README examples must not hard-code the suffix.
- Read-only calls work: `evaluate-release-readiness` and `review-project-release-hygiene` return the same JSON as the Rovo actions.

### Storage is per installation (blocking bug found over MCP)

- Over MCP, PLAT-33510 showed 3 **open** secrets, no gates, and `verify-release-gate` returned NOT_FOUND for a gate approved and
  revoked minutes earlier in the Jira panel. A sequential hygiene call then saw only what the MCP calls themselves had written.
  So every MCP call shares one storage, and it is **not** the Jira installation's storage. The calls run in the Confluence
  installation (external calls only worked after its tool switch was turned on).
- Docs: storage overview "Automatically scope data per installation"; rovo:mcp "App-based tools can access only the data in the
  workspace where the app is installed". Our manifest has no `app.compatibility`, so Jira and Confluence are two installations
  (different installation ids) with two KVS stores and two HMAC keys.
- Effect: a gate approved in Jira cannot be verified or consumed by an external agent, and audit trails split by product.
- **Fixed (2026-12-04, app version 2.3.0)**: the manifest declares a multi-product app,
  `app.compatibility: { jira: { required: true }, confluence: { required: false } }`. Docs: "The installation ID of your app is
  shared across both the required and optional Atlassian apps"; cross-app storage calls need `@forge/api` ≥ 5.1.1 (we have 8.5.1).
  CLI 14.2 already validates `app.compatibility` (its only rule: `*:fullPage` must match the required product), so no CLI upgrade was needed.
- Migration steps that worked (dev): docs require "The app must not have any existing installations in non-required Atlassian apps",
  so `forge uninstall -i <confluence installation id>` first (its storage held only test data), then `forge lint`,
  `forge deploy -e development`, `forge install -s <site> -p Confluence -e development --non-interactive --confirm-scopes`.
  `forge install list` then shows **one** installation, "Jira (required)" + "Confluence". The Jira installation and its storage were kept.
- Verified live after the fix: over MCP, `verify-release-gate` returns the Jira-approved gate as `REVOKED` with the reason typed
  in the Jira panel, and the hygiene tool returns the full Jira audit trail. The Confluence byline still renders and scans.
  The MCP tool switch kept working without a new admin toggle.
- For the Marketplace listing: multi-product apps "can only be listed on Marketplace as paid apps; free listings are not supported",
  and adding an optional product with new scopes for it is a major version. Plan the production deploy and listing around this.

## Personal data reporting (added 2026-12-04, app version 3.0.0)

- Atlassian's Forge user privacy guide asks apps that store personal data, including account IDs, to report them to
  `POST /app/report-accounts/` with the scope `report:personal-data`. The default cycle is 7 days, a request holds at most 90 accounts,
  and `updatedAt` is when the data was retrieved, in RFC 3339 format. A `closed` status means the app must erase the data; `updated` means
  a cached copy is stale. A 429 carries `Retry-After`.
- `@forge/api` 8.5.1 ships `privacy.reportPersonalData(accounts)`. It splits the list into batches of 90, treats 204 as no updates,
  and rejects with the HTTP response on any other status. It does not expose the `Cycle-Period` response header, so ShipGate uses
  the 7-day default.
- Implementation: a `scheduledTrigger` with `interval: day` calls `index.onPersonalDataSchedule` (`timeoutSeconds: 300`). A KVS
  record `privacy:report` keeps it to one report per 7 days, which also absorbs duplicate trigger invocations. A failed report saves
  no state, so the next day retries. The scheduled-trigger docs say the first run comes "about 5 minutes after app deployment".
- **Verified live (dev, 2026-12-04).** With `interval: day`, the function had no invocations 35 minutes after deploy and upgrade.
  The developer console's invocation metrics listed other functions but not `privacy-report-fn`, so the first daily run can come
  later than 5 minutes. With `interval: fiveMinute` (temporary, version 3.1.0), the first run came about 7 minutes after deploy.
  It logged `1 account(s) reported, 0 closed, 0 record(s) erased, 0 gate(s) revoked`, so the real `report-accounts` call worked with
  the new scope. The trigger was then redeployed with `interval: day`; the saved state holds the next report for 7 days.
- The run sweeps every record that can hold an account ID. When Atlassian reports an account as closed, the run replaces that ID with
  `erased-account`. Erased audit events get `erasedAt`: `verifyAuditChain` still checks their links but skips recomputing their hash.
  An erased gate gets `erasedAt` and is revoked if still in force. `verifyGate` skips the signature check for erased gates, and they can
  never return `VALID`. Each affected audit scope gets an `ACCOUNT_DATA_ERASED` event that records counts only.
- Adding the scope is a major version change. `forge lint` reports it as the approval `MAJOR_VERSION_RULE`, and
  `forge deploy --approve MAJOR_VERSION_RULE` deployed development 3.0.0. `forge install --upgrade -e development --site <site>
  --product jira --non-interactive` upgraded the single Jira + Confluence installation. Production must be redeployed before the
  installation link is shared.

## Release-review features (added 2026-12-05, development 3.3.0)

- Gate request denial, live gate and receipt checks in the issue panel, the project-wide approval queue, the per-project policy, the MCP & agents tab and per-detector remediation were added without any new scope or module. `forge deploy -e development` produced **3.3.0**, a minor version, and reported it eligible for Runs on Atlassian. Installed sites take minor versions without an upgrade prompt.
- The only new stored record is `policy:<PROJECT>`. Its `updatedBy` account ID is covered by the personal data sweep (`policy:` prefix in `src/services/privacy.ts`). `GATE_DENIED` and `POLICY_UPDATED` audit details hold no account IDs.
- ShipGate ignores documentation placeholders on purpose (`isPlaceholder` in `src/core/secret-scanner.ts`), so AWS's example key `AKIAIOSFODNN7EXAMPLE` is not a finding. The README drift step uses a made-up generic token instead, and `test/gate-review.test.ts` runs that exact step.

## Production 3.4.0 to 3.8.0 upgrades (2026-12-08, zero new scopes)

- **JQL entity properties (`jira:entityProperty`):** Bare `searchAlias` names (`shipgateVerdict`, `shipgateScore`, `shipgateOpenSecrets`, `shipgateActiveGates`) work at top level in Jira JQL without an `issue.` prefix. Verified live on `one-atlas-hmrg.atlassian.net` (`project = "PLAT" AND shipgateOpenSecrets > 0`).
- **Jira Dashboard Gadget (`jira:dashboardGadget`):** UI Kit 2 view + edit modes using `listProjects` dropdown and `view.submit({ projectKey })`.
- **Always-visible right sidebar (`jira:issueContext`), inline `Sanitize & comment`, audited false-positive `Dismiss`, auto-unlabel `shipgate-secret-alert`, and enterprise policy (`requireSeparateApprover` four-eyes + `blockOnMediumSecrets`):** All shipped in Production `3.5.0` with 0 new scopes and verified eligible for Runs on Atlassian.
- **Confluence Native Macro (`macro`, `render: native`, `config: true`) & Dynamic Byline (`dynamicProperties`):** Shipped in `3.6.0`/`3.7.0` and expanded to Dual-Mode (work item key `PLAT-33510` OR project key `PLAT`) in `3.8.0`. Live Platform Rule discovered in `3.6.0`: `ForgeReconciler.addConfig(<MacroConfig />)` rejects `<Stack>` wrappers (`"Stack components are not supported in macro config"`), so macro config must return a flat React fragment `<> <Label/> <Textfield/> </>`.
- **Jira Automation (`automation:actionProvider`) with UI Kit 2 config form:** Live QA in `3.7.0` revealed two platform behaviors: (1) Jira Automation's action search filters by `action.name`, so prefixing action names with `ShipGate:` makes all 4 actions instantly discoverable when searching "ShipGate"; (2) clicking `Next` in the Automation Flow Builder requires an interactive `config: { resource: automation-config, render: native }` UI Kit 2 resource that binds `events.on('AUTOMATION_ACTION_VALIDATE_RULE_EVENT')` and calls `view.submit(...)`. Live QA in `3.8.0` verified all 4 `ShipGate:` actions searchable, UI Kit 2 config form saving `{{issue.key}}`, and downstream Smart Value Picker exposing typed `{{fetchedShipgateReadiness.*}}` (`actionVerb: GET` prefixes outputContext with `fetched`). Helper copy synced to `fetchedShipgateReadiness` / `fetchedShipgateSanitized` in `3.9.0`.
- **Production `3.10.0`–`3.11.0` hardening & practical workflow upgrades (0 new scopes, 252 tests / 20 suites):** Auto-detects valid project issue type via Jira `createmeta` so `Create demo work item` works on Scrum, JSM, custom-template, and non-English Jira projects; adds Confluence page read-permission checks on cross-product finding rotation/dismissal; deduplicates concurrent `SECRET_DETECTED` triggers with atomic KVS `FAIL_IF_EXISTS` markers; excludes drifted gates from release attestations and flags `likelyDrifted` on Project Page; expands to 48 detectors (`Authorization: Basic`/`Bearer`, `curl -u`, Sentry, Resend, Telegram); adds non-regex Project Policy literal allowlist, bulk **Mark all rotated**, **Inspect & approve** in Pending Queue, and RFC-4180 **Audit log (CSV)** compliance export. Live QA on `3.10.0` caught an `@forge/react` 12.6.0 `useForm` quirk where `<TextArea>` bridge events lacking `event.target.type` are saved as raw objects; switched all `TextArea`/receipt inputs in `3.11.0` to `defaultValue` + `useRef` (`inputValue`) for zero keystroke loss and instant reads.

