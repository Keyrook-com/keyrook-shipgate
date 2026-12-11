/**
 * Jira project page: the project's secret hygiene, release gates and the
 * tamper-evident audit trail, plus a one-click backfill scan and demo seed.
 */
import React, { useEffect, useRef, useState } from 'react';
import ForgeReconciler, {
  BarChart,
  Box,
  Button,
  ButtonGroup,
  Code,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Label,
  LineChart,
  Link,
  Lozenge,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalTitle,
  ModalTransition,
  PieChart,
  ProgressBar,
  SectionMessage,
  SectionMessageAction,
  Select,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
  Textfield,
  Toggle,
  Tooltip,
  xcss,
} from '@forge/react';
import type { ReleaseAttestation } from '../core/attestation';
import type { AuditEvent } from '../core/audit';
import type { ProjectPolicy } from '../core/policy';
import type { SanitizeResult } from '../core/sanitizer';
import type { JiraVersion, ProjectScanMode } from '../services/atlassian';
import type { ApproveGateResult, PolicySimulationResult, ReleaseTrainEvaluation, issuePanelState, projectOverview } from '../services/shipgate';
import {
  AttestationModal,
  DETECTOR_COUNT,
  FindingStatus,
  GateLozenge,
  LoadError,
  Loading,
  MASKED_NOTE,
  Person,
  ReasonModal,
  RotationSteps,
  SCOPE_OPTIONS,
  SeverityLozenge,
  VerdictLozenge,
  call,
  escapeJqlString,
  flag,
  formatDurationCompact,
  inputValue,
  messageOf,
  relativeTime,
  scopeLabel,
  useMutation,
  useResolverData,
} from './shared';

type Overview = Awaited<ReturnType<typeof projectOverview>>;
type Pending = Overview['pending'][number];
type IssueInspectState = Awaited<ReturnType<typeof issuePanelState>>;

const GATES_TAB = 2;

const card = xcss({
  padding: 'space.200',
  borderRadius: 'border.radius',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
  minWidth: '180px',
});

const chartCard = xcss({
  padding: 'space.200',
  borderRadius: 'border.radius',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
  flexGrow: 1,
  minWidth: '300px',
});

const AUDIT_LABEL: Record<AuditEvent['type'], string> = {
  SCAN_COMPLETED: 'Scan completed',
  SECRET_DETECTED: 'Secret detected',
  SECRET_ROTATED: 'Secret marked rotated',
  SECRET_DISMISSED: 'Secret dismissed (false positive)',
  SECRET_REDACTED_IN_JIRA: 'Secret redacted in Jira',
  SANITIZED_COMMENT_POSTED: 'Sanitized comment posted',
  GATE_REQUESTED: 'Gate requested',
  GATE_COSIGNED: 'Gate co-signed (quorum)',
  GATE_APPROVED: 'Gate approved',
  GATE_VERIFIED: 'Gate verified',
  GATE_CONSUMED: 'Gate used',
  GATE_REJECTED: 'Gate check failed',
  GATE_REVOKED: 'Gate revoked',
  GATE_DENIED: 'Gate request denied',
  RELEASE_DECISION_SIGNED: 'Release decision signed',
  POLICY_UPDATED: 'Policy updated',
  ACCOUNT_DATA_ERASED: 'Closed account erased',
};

type AuditCategory = 'all' | 'secrets' | 'gates' | 'policy';
const AUDIT_FILTER_OPTIONS: ReadonlyArray<{ label: string; value: AuditCategory }> = [
  { label: 'All events', value: 'all' },
  { label: 'Secrets & sanitizer', value: 'secrets' },
  { label: 'Release gates', value: 'gates' },
  { label: 'Policy & privacy', value: 'policy' },
];

function matchesAuditCategory(type: AuditEvent['type'], category: AuditCategory): boolean {
  if (category === 'all') return true;
  if (category === 'secrets') {
    return (
      type === 'SECRET_DETECTED' ||
      type === 'SECRET_ROTATED' ||
      type === 'SECRET_DISMISSED' ||
      type === 'SECRET_REDACTED_IN_JIRA' ||
      type === 'SANITIZED_COMMENT_POSTED'
    );
  }
  if (category === 'gates') return type.startsWith('GATE_') || type === 'RELEASE_DECISION_SIGNED';
  return type === 'POLICY_UPDATED' || type === 'ACCOUNT_DATA_ERASED' || type === 'SCAN_COMPLETED';
}

function IssueLink({ issueKey }: { issueKey: string }) {
  return <Link href={`/browse/${issueKey}`}>{issueKey}</Link>;
}

function Stat({ label, value, children }: { label: string; value: string; children?: React.ReactNode }) {
  return (
    <Box xcss={card}>
      <Stack space="space.075">
        <Text color="color.text.subtle" size="small">
          {label}
        </Text>
        <Heading size="large">{value}</Heading>
        {children}
      </Stack>
    </Box>
  );
}

function auditDetail(event: AuditEvent): string {
  const d = event.detail;
  switch (event.type) {
    case 'GATE_REQUESTED':
      return typeof d.scope === 'string'
        ? `${scopeLabel(d.scope)}${d.requiredApprovals === 2 ? ' (2/2 quorum)' : ''}`
        : '';
    case 'GATE_COSIGNED':
      return `${typeof d.scope === 'string' ? scopeLabel(d.scope) : 'Production'} (${typeof d.approvals === 'number' ? d.approvals : 1}/${typeof d.requiredApprovals === 'number' ? d.requiredApprovals : 2} co-signed)`;
    case 'GATE_APPROVED':
      return typeof d.scope === 'string'
        ? `${scopeLabel(d.scope)}${d.quorum === '2/2' ? ' (2/2 quorum)' : ''}`
        : '';
    case 'RELEASE_DECISION_SIGNED':
      return `${typeof d.versionName === 'string' ? d.versionName : ''} · #${typeof d.decisionNumber === 'number' ? d.decisionNumber : 1}${typeof d.outcome === 'string' ? ` (${d.outcome})` : ''}`;
    case 'GATE_REJECTED':
    case 'GATE_VERIFIED':
      return typeof d.verdict === 'string' ? d.verdict : '';
    case 'GATE_CONSUMED':
      return typeof d.remainingUses === 'number' ? `${d.remainingUses} use${d.remainingUses === 1 ? '' : 's'} left` : '';
    case 'GATE_REVOKED':
    case 'GATE_DENIED':
    case 'SECRET_DISMISSED':
      return typeof d.reason === 'string' ? d.reason : '';
    case 'SECRET_REDACTED_IN_JIRA':
      return typeof d.occurrences === 'number'
        ? `${d.occurrences} occurrence${d.occurrences === 1 ? '' : 's'} redacted in ${typeof d.locationKind === 'string' ? d.locationKind : 'Jira'}`
        : '';
    case 'SANITIZED_COMMENT_POSTED':
      return typeof d.occurrencesScrubbed === 'number'
        ? `${d.occurrencesScrubbed} secret${d.occurrencesScrubbed === 1 ? '' : 's'} scrubbed before posting`
        : '';
    case 'POLICY_UPDATED':
      return typeof d.changes === 'string' ? d.changes : '';
    case 'ACCOUNT_DATA_ERASED':
      return typeof d.records === 'number' ? `${d.records} record${d.records === 1 ? '' : 's'} updated` : '';
    case 'SECRET_DETECTED':
      return typeof d.count === 'number'
        ? `${d.count} new${typeof d.highestSeverity === 'string' ? `, highest ${d.highestSeverity.toLowerCase()}` : ''}`
        : '';
    case 'SECRET_ROTATED':
      return d.bulk === true && typeof d.count === 'number' ? `${d.count} rotated in bulk` : '';
    default:
      return '';
  }
}

// ─────────────────────────────── Policy ───────────────────────────────

type NumberOption = { label: string; value: number };
const numberOptions = (values: readonly number[], unit = '') => values.map((value) => ({ label: `${value}${unit}`, value }));
const pick = (options: NumberOption[], value: number) => options.find((o) => o.value === value) ?? options[0]!;

function PolicyField({ id, label, help, children }: { id: string; label: string; help: string; children: React.ReactNode }) {
  return (
    <Stack space="space.050">
      <Label labelFor={id}>{label}</Label>
      {children}
      <Text size="small" color="color.text.subtlest">
        {help}
      </Text>
    </Stack>
  );
}

function parseAllowlistText(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function PolicySimulator({
  getAllowlist,
  getCustomPrefixes,
  blockOnMediumSecrets,
  detectCompliancePii,
}: {
  getAllowlist: () => string[];
  getCustomPrefixes: () => string[];
  blockOnMediumSecrets: boolean;
  detectCompliancePii: boolean;
}) {
  const { busy, run } = useMutation();
  const sampleRef = useRef('');
  const [result, setResult] = useState<PolicySimulationResult | null>(null);

  const simulate = async () => {
    const text = sampleRef.current.trim();
    if (!text) return;
    const res = await run('simulate-policy', () =>
      call<PolicySimulationResult>('testPolicyDraft', {
        text,
        allowlist: getAllowlist(),
        customPrefixes: getCustomPrefixes(),
        blockOnMediumSecrets,
        detectCompliancePii,
      }),
    );
    if (res) setResult(res);
  };

  return (
    <Box xcss={card}>
      <Stack space="space.150">
        <Stack space="space.050">
          <Heading size="small">Test draft policy (in-memory dry run)</Heading>
          <Text size="small" color="color.text.subtle">
            Paste a sample snippet to see whether your unsaved allowlist, custom enterprise token prefixes, and Medium-severity toggle would block or allow it. Nothing is saved.
          </Text>
        </Stack>
        <TextArea
          id="policy-simulator-input"
          isMonospaced
          minimumRows={3}
          spellCheck={false}
          placeholder="Paste a synthetic token, custom internal prefix (e.g. acme_sk_...), internal mock URI, or Kubernetes Secret YAML snippet…"
          onChange={(e) => {
            sampleRef.current = inputValue(e);
          }}
        />
        <Inline space="space.100" alignBlock="center" shouldWrap>
          <Button appearance="subtle" isDisabled={busy !== null} onClick={() => void simulate()}>
            {busy === 'simulate-policy' ? 'Testing…' : 'Test against draft policy'}
          </Button>
          {result ? (
            <Lozenge appearance={result.wouldBlock ? 'removed' : 'success'} isBold>
              {result.wouldBlock ? `Would block (${result.blockingCount} blocking)` : 'Would pass'}
            </Lozenge>
          ) : null}
          {result && result.ignoredByAllowlist > 0 ? (
            <Lozenge appearance="inprogress">{`${result.ignoredByAllowlist} suppressed by allowlist`}</Lozenge>
          ) : null}
        </Inline>
        {result && (result.rejectedAllowlistEntries.length > 0 || result.rejectedCustomPrefixes.length > 0) ? (
          <SectionMessage appearance="warning" title="Draft policy entries rejected by safety rules">
            <Stack space="space.050">
              {result.rejectedAllowlistEntries.length > 0 ? (
                <Text size="small">
                  {`Unsafe or invalid allowlist entries ignored: ${result.rejectedAllowlistEntries.join(', ')} (real credential prefixes like ghp_ or AKIA cannot be allowlisted).`}
                </Text>
              ) : null}
              {result.rejectedCustomPrefixes.length > 0 ? (
                <Text size="small">
                  {`Invalid custom prefixes ignored: ${result.rejectedCustomPrefixes.join(', ')} (must be 4-24 chars ending with "_" or "-", e.g. acme_sk_).`}
                </Text>
              ) : null}
            </Stack>
          </SectionMessage>
        ) : null}
        {result && result.totalFindings > 0 ? (
          <Stack space="space.075">
            <Text size="small" color="color.text.subtle">
              {`Matched ${result.totalFindings} finding${result.totalFindings === 1 ? '' : 's'} under the draft policy:`}
            </Text>
            <CodeBlock language="text" text={result.sanitizedText} shouldWrapLongLines />
          </Stack>
        ) : result ? (
          <Text size="small" color="color.text.subtle">
            {result.ignoredByAllowlist > 0
              ? `All ${result.ignoredByAllowlist} match${result.ignoredByAllowlist === 1 ? '' : 'es'} matched your Safe literal allowlist and would be ignored.`
              : `No secrets matched across all ${DETECTOR_COUNT} built-in detectors or custom prefixes.`}
          </Text>
        ) : null}
      </Stack>
    </Box>
  );
}

function PolicyTab({ data, onSaved }: { data: Overview; onSaved: () => void }) {
  const { busy, run } = useMutation();
  const [draft, setDraft] = useState<ProjectPolicy>({
    minShipScore: data.policy.minShipScore,
    requireRunbook: data.policy.requireRunbook,
    defaultTtlMinutes: data.policy.defaultTtlMinutes,
    defaultMaxUses: data.policy.defaultMaxUses,
    autoCommentOnLeak: data.policy.autoCommentOnLeak,
    requireSeparateApprover: data.policy.requireSeparateApprover,
    blockOnMediumSecrets: data.policy.blockOnMediumSecrets,
    invalidateOnScopeChange: data.policy.invalidateOnScopeChange,
    requireDualProdApproval: data.policy.requireDualProdApproval,
    detectCompliancePii: data.policy.detectCompliancePii,
    allowlist: [...data.policy.allowlist],
    customPrefixes: [...data.policy.customPrefixes],
  });
  const [allowlistEdited, setAllowlistEdited] = useState(false);
  const [customPrefixesEdited, setCustomPrefixesEdited] = useState(false);
  const allowlistRef = useRef(data.policy.allowlist.join(', '));
  const customPrefixesRef = useRef(data.policy.customPrefixes.join(', '));
  const scoreOptions = numberOptions(data.policyOptions.minShipScore);
  const ttlOptions = numberOptions(data.policyOptions.defaultTtlMinutes, ' minutes');
  const usesOptions = numberOptions(data.policyOptions.defaultMaxUses);
  const readOnly = !data.canApprove;
  const changed =
    allowlistEdited ||
    customPrefixesEdited ||
    draft.minShipScore !== data.policy.minShipScore ||
    draft.requireRunbook !== data.policy.requireRunbook ||
    draft.defaultTtlMinutes !== data.policy.defaultTtlMinutes ||
    draft.defaultMaxUses !== data.policy.defaultMaxUses ||
    draft.autoCommentOnLeak !== data.policy.autoCommentOnLeak ||
    draft.requireSeparateApprover !== data.policy.requireSeparateApprover ||
    draft.blockOnMediumSecrets !== data.policy.blockOnMediumSecrets ||
    draft.invalidateOnScopeChange !== data.policy.invalidateOnScopeChange ||
    draft.requireDualProdApproval !== data.policy.requireDualProdApproval ||
    draft.detectCompliancePii !== data.policy.detectCompliancePii;

  const save = async () => {
    const allowlist = parseAllowlistText(allowlistRef.current);
    const customPrefixes = parseAllowlistText(customPrefixesRef.current);
    const result = await run(
      'save-policy',
      () => call<{ changed: boolean }>('saveProjectPolicy', { policy: { ...draft, allowlist, customPrefixes } }),
      'Policy saved',
    );
    if (result) {
      setAllowlistEdited(false);
      setCustomPrefixesEdited(false);
      onSaved();
    }
  };

  return (
    <Stack space="space.250">
      <Text color="color.text.subtle">
        How ShipGate decides for this project. Scoring weights stay the same everywhere, so verdicts remain comparable across projects.
      </Text>
      {readOnly ? (
        <SectionMessage appearance="information" title="Read only">
          <Text>Only project admins can change the policy.</Text>
        </SectionMessage>
      ) : null}
      <Inline space="space.400" shouldWrap>
        <Stack space="space.250">
          <PolicyField id="policy-min-score" label="Minimum Ship Confidence" help="Lowest score that still earns Ship ready once a gate is approved.">
            <Select
              inputId="policy-min-score"
              isDisabled={readOnly}
              options={scoreOptions}
              value={pick(scoreOptions, draft.minShipScore)}
              onChange={(o: NumberOption | null) => o && setDraft({ ...draft, minShipScore: o.value as ProjectPolicy['minShipScore'] })}
            />
          </PolicyField>
          <PolicyField id="policy-runbook" label="Require a linked runbook" help="When off, a work item without a linked runbook or ADR loses no points.">
            <Toggle
              id="policy-runbook"
              label="Require a linked runbook"
              isDisabled={readOnly}
              isChecked={draft.requireRunbook}
              onChange={() => setDraft({ ...draft, requireRunbook: !draft.requireRunbook })}
            />
          </PolicyField>
          <PolicyField
            id="policy-auto-comment"
            label="Auto-comment alert on new leaks"
            help="When on, ShipGate posts a redacted Jira comment with rotation steps when a new high or critical secret appears. Raw secrets are never echoed."
          >
            <Toggle
              id="policy-auto-comment"
              label="Auto-comment alert on new leaks"
              isDisabled={readOnly}
              isChecked={draft.autoCommentOnLeak}
              onChange={() => setDraft({ ...draft, autoCommentOnLeak: !draft.autoCommentOnLeak })}
            />
          </PolicyField>
          <PolicyField
            id="policy-scope-drift"
            label="Invalidate gates on scope drift (Scope-Drift Guard)"
            help="When on, editing a work item's description or changing its Fix Versions after approval triggers DRIFT_DETECTED automatically."
          >
            <Toggle
              id="policy-scope-drift"
              label="Invalidate gates on scope drift"
              isDisabled={readOnly}
              isChecked={draft.invalidateOnScopeChange}
              onChange={() => setDraft({ ...draft, invalidateOnScopeChange: !draft.invalidateOnScopeChange })}
            />
          </PolicyField>
          <PolicyField
            id="policy-compliance-pii"
            label="Compliance PII & PCI detectors (Luhn cards, SSN, IBAN)"
            help="Opt-in pack adding Luhn-validated payment cards, contextual US SSNs, and ISO Mod-97 IBANs alongside the 54 built-in secret rules."
          >
            <Toggle
              id="policy-compliance-pii"
              label="Compliance PII & PCI detectors"
              isDisabled={readOnly}
              isChecked={draft.detectCompliancePii}
              onChange={() => setDraft({ ...draft, detectCompliancePii: !draft.detectCompliancePii })}
            />
          </PolicyField>
        </Stack>
        <Stack space="space.250">
          <PolicyField id="policy-ttl" label="Default gate lifetime" help="Used when a person or agent requests a gate without a lifetime.">
            <Select
              inputId="policy-ttl"
              isDisabled={readOnly}
              options={ttlOptions}
              value={pick(ttlOptions, draft.defaultTtlMinutes)}
              onChange={(o: NumberOption | null) => o && setDraft({ ...draft, defaultTtlMinutes: o.value as ProjectPolicy['defaultTtlMinutes'] })}
            />
          </PolicyField>
          <PolicyField id="policy-uses" label="Default uses per gate" help="Used when a request does not set how many deploys or merges it allows.">
            <Select
              inputId="policy-uses"
              isDisabled={readOnly}
              options={usesOptions}
              value={pick(usesOptions, draft.defaultMaxUses)}
              onChange={(o: NumberOption | null) => o && setDraft({ ...draft, defaultMaxUses: o.value as ProjectPolicy['defaultMaxUses'] })}
            />
          </PolicyField>
          <PolicyField
            id="policy-four-eyes"
            label="Require separate approver (four-eyes)"
            help="When on, a project admin cannot approve a gate they requested or self-approve a work item assigned to them."
          >
            <Toggle
              id="policy-four-eyes"
              label="Require separate approver (four-eyes)"
              isDisabled={readOnly}
              isChecked={draft.requireSeparateApprover}
              onChange={() => setDraft({ ...draft, requireSeparateApprover: !draft.requireSeparateApprover })}
            />
          </PolicyField>
          <PolicyField
            id="policy-block-medium"
            label="Block shipping on Medium secrets"
            help="When on, Medium severity findings (such as generic secret variable assignments) also produce BLOCKED_SECRETS."
          >
            <Toggle
              id="policy-block-medium"
              label="Block shipping on Medium secrets"
              isDisabled={readOnly}
              isChecked={draft.blockOnMediumSecrets}
              onChange={() => setDraft({ ...draft, blockOnMediumSecrets: !draft.blockOnMediumSecrets })}
            />
          </PolicyField>
          <PolicyField
            id="policy-dual-prod"
            label="Dual-approver quorum for Production gates (2-of-2)"
            help="When on, Production release gates require two distinct project administrators to co-sign before the signed sg1 receipt is minted."
          >
            <Toggle
              id="policy-dual-prod"
              label="Dual-approver quorum for Production gates"
              isDisabled={readOnly}
              isChecked={draft.requireDualProdApproval}
              onChange={() => setDraft({ ...draft, requireDualProdApproval: !draft.requireDualProdApproval })}
            />
          </PolicyField>
        </Stack>
      </Inline>
      <PolicyField
        id="policy-allowlist"
        label="Safe literal allowlist (optional, non-regex)"
        help="Comma- or newline-separated literal prefixes or internal mock hosts to ignore (4–48 chars each, max 10 entries, e.g. staging.mock.internal, TEST_DUMMY_). Matched as plain case-insensitive substrings (zero regex / zero ReDoS) and audited on every change."
      >
        <TextArea
          id="policy-allowlist"
          isDisabled={readOnly}
          isMonospaced
          minimumRows={2}
          defaultValue={data.policy.allowlist.join(', ')}
          placeholder="staging.mock.internal, TEST_DUMMY_"
          onChange={(e) => {
            allowlistRef.current = inputValue(e);
            if (!allowlistEdited) setAllowlistEdited(true);
          }}
        />
      </PolicyField>
      <PolicyField
        id="policy-custom-prefixes"
        label="Custom enterprise token prefixes (optional, non-regex)"
        help="Detect organization-specific secrets alongside the 54 built-in rules (4–24 chars ending with '_' or '-', max 10 entries, e.g. acme_sk_, corp_live_). Linear zero-ReDoS prefix scan applied across Jira, Confluence, Pre-paste Sanitizer, and In-place Redaction."
      >
        <TextArea
          id="policy-custom-prefixes"
          isDisabled={readOnly}
          isMonospaced
          minimumRows={2}
          defaultValue={data.policy.customPrefixes.join(', ')}
          placeholder="acme_sk_, corp_live_, internal_pat_"
          onChange={(e) => {
            customPrefixesRef.current = inputValue(e);
            if (!customPrefixesEdited) setCustomPrefixesEdited(true);
          }}
        />
      </PolicyField>
      <Inline space="space.150" alignBlock="center" shouldWrap>
        {readOnly ? null : (
          <Button appearance="primary" isDisabled={busy !== null || !changed} onClick={() => void save()}>
            {busy === 'save-policy' ? 'Saving…' : 'Save policy'}
          </Button>
        )}
        {data.policy.updatedAt && data.policy.updatedBy ? (
          <Inline space="space.050" alignBlock="center">
            <Text size="small" color="color.text.subtlest">{`Last changed ${relativeTime(data.policy.updatedAt)} by`}</Text>
            <Person accountId={data.policy.updatedBy} />
          </Inline>
        ) : (
          <Text size="small" color="color.text.subtlest">
            Using ShipGate's defaults. Every change is recorded in the audit trail.
          </Text>
        )}
      </Inline>
      <PolicySimulator
        getAllowlist={() => parseAllowlistText(allowlistRef.current)}
        getCustomPrefixes={() => parseAllowlistText(customPrefixesRef.current)}
        blockOnMediumSecrets={draft.blockOnMediumSecrets}
        detectCompliancePii={draft.detectCompliancePii}
      />
      <SectionMessage appearance="discovery" title="Native Jira workflow enforcement">
        <Text>
          Want Jira itself to block unsafe transitions? In Project settings → Workflows, edit any transition (for example, Ready for Release or
          Done) and add a validator: either ShipGate: Block Exposed Secrets or ShipGate: Require Ship Ready & Approved Gate.
        </Text>
      </SectionMessage>
    </Stack>
  );
}

// ───────────────────────── Pre-paste sanitizer ─────────────────────────

function ProjectSanitizeForm({
  initialText,
  busy,
  hasResult,
  onSanitize,
  onLoadSample,
  onClear,
}: {
  initialText: string;
  busy: string | null;
  hasResult: boolean;
  onSanitize: (text: string) => void;
  onLoadSample: () => void;
  onClear: () => void;
}) {
  const textRef = useRef(initialText);
  return (
    <Stack space="space.100">
      <Label labelFor="shipgate-sanitize-input">Draft text to sanitize</Label>
      <TextArea
        id="shipgate-sanitize-input"
        isMonospaced
        minimumRows={6}
        resize="vertical"
        spellCheck={false}
        defaultValue={initialText}
        placeholder="Paste a deployment log, stack trace, or config snippet here…"
        onChange={(e) => {
          textRef.current = inputValue(e);
        }}
      />
      <ButtonGroup label="Sanitizer actions">
        <Button
          appearance="primary"
          isDisabled={busy !== null}
          onClick={() => {
            if (textRef.current.trim().length > 0) onSanitize(textRef.current);
          }}
        >
          {busy === 'sanitize' ? 'Sanitizing…' : 'Sanitize text'}
        </Button>
        <Button appearance="subtle" isDisabled={busy !== null} onClick={onLoadSample}>
          {busy === 'sample' ? 'Loading…' : 'Load synthetic sample'}
        </Button>
        <Button appearance="subtle" isDisabled={busy !== null || (!initialText && !hasResult)} onClick={onClear}>
          Clear
        </Button>
      </ButtonGroup>
    </Stack>
  );
}

function SanitizeTab() {
  const { busy, run } = useMutation();
  const [seed, setSeed] = useState({ epoch: 0, text: '' });
  const [result, setResult] = useState<SanitizeResult | null>(null);

  const sanitize = async (text: string) => {
    const out = await run('sanitize', () => call<SanitizeResult>('sanitizeDraft', { text }));
    if (out) setResult(out);
  };

  const loadSample = async () => {
    const out = await run('sample', () => call<{ sample: string }>('getSanitizeSample'));
    if (out) {
      setSeed((prev) => ({ epoch: prev.epoch + 1, text: out.sample }));
      setResult(null);
    }
  };

  const clear = () => {
    setSeed((prev) => ({ epoch: prev.epoch + 1, text: '' }));
    setResult(null);
  };

  return (
    <Stack space="space.200">
      <SectionMessage appearance="information" title="Scrub secrets before you paste">
        <Text>
          Paste logs, stack traces, or .env snippets here before posting them to Jira or Confluence. ShipGate replaces every detected secret
          with a safe placeholder in memory only: nothing is saved to Forge storage or written to Jira.
        </Text>
      </SectionMessage>
      <ProjectSanitizeForm
        key={seed.epoch}
        initialText={seed.text}
        busy={busy}
        hasResult={result !== null}
        onSanitize={(text) => void sanitize(text)}
        onLoadSample={() => void loadSample()}
        onClear={clear}
      />

      {result ? (
        <Stack space="space.150">
          {result.findingsCount === 0 ? (
            <SectionMessage appearance="success" title="No secrets detected">
              <Text>{`Checked ${result.scannedChars} characters across all ${DETECTOR_COUNT} secret detectors. Safe to paste into Jira or Confluence.`}</Text>
            </SectionMessage>
          ) : (
            <SectionMessage
              appearance="warning"
              title={`Scrubbed ${result.totalOccurrences} secret occurrence${result.totalOccurrences === 1 ? '' : 's'} (${result.findingsCount} distinct)`}
            >
              <Text>
                Copy the redacted snippet below instead of the original text.
                {result.truncated ? ' Input exceeded 50,000 characters and was truncated before scanning.' : ''}
              </Text>
            </SectionMessage>
          )}

          {result.findingsCount > 0 ? (
            <>
              <Stack space="space.075">
                <Heading size="small">Safe to paste</Heading>
                <CodeBlock language="text" text={result.sanitizedText} shouldWrapLongLines />
              </Stack>
              <DynamicTable
                head={{
                  cells: [
                    { key: 'severity', content: 'Severity' },
                    { key: 'rule', content: 'Detector' },
                    { key: 'value', content: 'Masked value' },
                    { key: 'line', content: 'Line' },
                    { key: 'hits', content: 'Occurrences' },
                  ],
                }}
                rows={result.findings.map((f) => ({
                  key: f.id,
                  cells: [
                    { key: 'severity', content: <SeverityLozenge severity={f.severity} /> },
                    { key: 'rule', content: f.ruleName },
                    { key: 'value', content: <Code>{f.maskedPreview}</Code> },
                    { key: 'line', content: String(f.line) },
                    { key: 'hits', content: String(f.occurrences) },
                  ],
                }))}
              />
              <RotationSteps findings={result.findings.map((f) => ({ ...f, status: 'OPEN' as const }))} />
            </>
          ) : null}
        </Stack>
      ) : null}
    </Stack>
  );
}

// ───────────────────────────── MCP & agents ─────────────────────────────

const MCP_URL = 'https://mcp.atlassian.com/forge/117ce2f5-4439-43e0-a658-e4bd1fbd51d0';
const SKILL_URL = 'https://github.com/Keyrook-com/keyrook-shipgate/tree/main/skills/shipgate-preflight';

const ACCESS = {
  read: { label: 'Read only', appearance: 'default' },
  request: { label: 'Asks a human', appearance: 'inprogress' },
  use: { label: 'Uses a valid gate', appearance: 'moved' },
  revoke: { label: 'Kill switch', appearance: 'removed' },
} as const;

const MCP_TOOLS: ReadonlyArray<{ name: string; does: string; access: keyof typeof ACCESS }> = [
  { name: 'evaluate-release-readiness', does: 'Rescans the work item and its linked pages; returns score, verdict, masked findings and next steps', access: 'read' },
  { name: 'evaluate-release-version', does: 'Evaluates every work item in a Jira Fix Version (release train) for a fail-closed Go / No-Go verdict and compliance packet', access: 'read' },
  { name: 'scan-issue-and-docs', does: 'Live secret scan of a work item or a single Confluence page', access: 'read' },
  { name: 'request-release-gate', does: 'Files a gate request that grants nothing until a project admin approves it', access: 'request' },
  { name: 'verify-release-gate', does: 'Checks signature, revocation, expiry, uses and context drift without using the gate', access: 'read' },
  { name: 'consume-release-gate', does: 'Uses one allowed deploy or merge, only when the gate verifies', access: 'use' },
  { name: 'revoke-release-gate', does: 'Revokes a gate at once; allowed for its approver or a project admin', access: 'revoke' },
  { name: 'review-project-release-hygiene', does: 'Project hygiene, active gates, pending requests and recent audit events', access: 'read' },
  { name: 'sanitize-before-post', does: 'Scrubs leaked credentials from logs or snippets in memory before posting to Jira or Confluence; stores nothing', access: 'read' },
  { name: 'export-release-attestation', does: 'Builds a copy-ready Markdown + JSON release attestation for a work item or compliance snapshot for a project', access: 'read' },
];

function McpTab() {
  return (
    <Stack space="space.300">
      <SectionMessage appearance="discovery" title="Agents ask. Humans approve.">
        <Text>
          Approval is intentionally not an MCP tool. Coding agents and Rovo can evaluate work, request a gate, verify it and use it, but only
          a Jira project admin can approve one, in the ShipGate panel. Every call runs as the signed-in Atlassian user, never as an
          identity the agent claims.
        </Text>
      </SectionMessage>

      <Stack space="space.100">
        <Heading size="small">1. Turn on MCP access (site admin, once)</Heading>
        <Text>Atlassian Administration → Connected apps → keyrook-shipgate → Details → Tools → Enable tools.</Text>
      </Stack>

      <Stack space="space.100">
        <Heading size="small">2. Connect your coding agent</Heading>
        <Text>Claude Code: run this, then /mcp → shipgate → Authenticate, and pick your site.</Text>
        <CodeBlock language="bash" text={`claude mcp add --transport http shipgate ${MCP_URL}`} shouldWrapLongLines />
        <Text>Cursor, Kiro and other clients: add a remote MCP server (streamable HTTP) with this URL and sign in with Atlassian.</Text>
        <CodeBlock language="text" text={MCP_URL} shouldWrapLongLines />
      </Stack>

      <Stack space="space.100">
        <Heading size="small">3. Give it the release preflight</Heading>
        <Text>
          Copy the open-source <Link href={SKILL_URL} openNewTab>shipgate-preflight skill</Link> (MIT) into your agent's skills folder. The agent
          then evaluates the work item before every deploy or merge, stops on leaked secrets or blockers, requests a gate when sign-off is
          missing, and ships only when consume-release-gate returns allowed: true.
        </Text>
      </Stack>

      <Stack space="space.100">
        <Heading size="small">Ten tools, one trust boundary</Heading>
        <DynamicTable
          head={{
            cells: [
              { key: 'tool', content: 'Tool' },
              { key: 'does', content: 'What it does' },
              { key: 'access', content: 'Access' },
            ],
          }}
          rows={MCP_TOOLS.map((tool) => ({
            key: tool.name,
            cells: [
              { key: 'tool', content: <Code>{tool.name}</Code> },
              { key: 'does', content: tool.does },
              { key: 'access', content: <Lozenge appearance={ACCESS[tool.access].appearance}>{ACCESS[tool.access].label}</Lozenge> },
            ],
          }))}
        />
        <Text size="small" color="color.text.subtlest">
          Rovo users get the same tools through the ShipGate Guardian agent (Ask Rovo → ShipGate Guardian). Development installs add an
          environment suffix to tool names, such as _development.
        </Text>
      </Stack>
    </Stack>
  );
}

// ───────────────────────────── Release trains ─────────────────────────────

function releaseVerdictAppearance(verdict: ReleaseTrainEvaluation['report']['verdict']) {
  if (verdict === 'GO') return 'success' as const;
  if (verdict === 'NEEDS_SIGNOFF') return 'warning' as const;
  if (verdict === 'EMPTY') return 'information' as const;
  return 'error' as const;
}

function releaseVerdictTitle(verdict: ReleaseTrainEvaluation['report']['verdict']) {
  if (verdict === 'GO') return 'GO: release train is ship ready';
  if (verdict === 'NEEDS_SIGNOFF') return 'HOLD: work items awaiting human sign-off';
  if (verdict === 'EMPTY') return 'No work items in this Fix Version';
  if (verdict === 'NO_GO_DEPENDENCY') return 'NO-GO: unresolved blocking dependencies';
  return 'NO-GO: leaked secrets in release train';
}

function InspectReleaseItemModal({
  item,
  canApprove,
  policy,
  onChanged,
  onClose,
}: {
  item: ReleaseTrainEvaluation['report']['items'][number];
  canApprove: boolean;
  policy: ProjectPolicy;
  onChanged: () => void;
  onClose: () => void;
}) {
  const { busy, run } = useMutation();
  const [state, setState] = useState<IssueInspectState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<{ gateId: string; scope: string; receipt: string } | null>(null);
  const [scope, setScope] = useState<(typeof SCOPE_OPTIONS)[number]>(SCOPE_OPTIONS[1] ?? SCOPE_OPTIONS[0]!);
  const [ttl, setTtl] = useState(String(policy.defaultTtlMinutes));
  const [uses, setUses] = useState(String(policy.defaultMaxUses));

  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const res = await call<IssueInspectState>('getIssueState', { issueKey: item.issueKey });
        if (alive) setState(res);
      } catch (e) {
        if (alive) setError(messageOf(e));
      }
    })();
    return () => {
      alive = false;
    };
  }, [item.issueKey]);

  const effectiveCanApprove = state ? state.canApprove : canApprove;
  const blocked = state ? state.assessment.verdict === 'BLOCKED_SECRETS' || state.assessment.verdict === 'BLOCKED_DEPENDENCY' : true;
  const openCount = state ? state.findings.filter((f) => f.status === 'OPEN').length : item.openSecrets;
  const latestPending = state?.pending[0];
  const fourEyesPendingBlocked = Boolean(
    latestPending && state?.policy.requireSeparateApprover && latestPending.requestedBy === state.viewerAccountId,
  );
  const fourEyesDirectBlocked = Boolean(
    !latestPending && state?.policy.requireSeparateApprover && state.issue.assigneeAccountId === state.viewerAccountId,
  );
  const alreadyCosignedPending = Boolean(
    latestPending?.approvals?.some((a) => a.accountId === state?.viewerAccountId),
  );
  const activeValidGates = state ? state.gates.filter((g) => g.check.valid).length : item.activeGates;

  const approve = async () => {
    const payload = latestPending
      ? { issueKey: item.issueKey, pendingGateId: latestPending.gateId }
      : { issueKey: item.issueKey, scope: scope.value, ttlMinutes: Number(ttl), maxUses: Number(uses) };
    const result = await run('approve-release-item', () => call<ApproveGateResult>('approveGate', payload));
    if (result) {
      if (result.status === 'AWAITING_SECOND_APPROVER') {
        flag(
          'info',
          `Co-signature recorded for ${item.issueKey} (${result.approvalsCount}/${result.requiredApprovals})`,
          'A second distinct project administrator must co-sign this production gate before the receipt is minted.',
        );
        onChanged();
        onClose();
      } else {
        flag('success', `Release gate approved for ${item.issueKey}`);
        setReceipt({ gateId: result.gate.gateId, scope: result.gate.scope, receipt: result.receipt });
        onChanged();
      }
    }
  };

  const request = async () => {
    const result = await run(
      'request-release-item',
      () => call('requestGate', { issueKey: item.issueKey, scope: scope.value, ttlMinutes: Number(ttl), maxUses: Number(uses) }),
      `Gate request sent for ${item.issueKey}`,
    );
    if (result) {
      onChanged();
      onClose();
    }
  };

  return (
    <Modal onClose={onClose} width="medium">
      <ModalHeader>
        <ModalTitle>
          {receipt
            ? `Gate approved for ${item.issueKey}`
            : effectiveCanApprove && !blocked
              ? `Inspect & approve ${item.issueKey}`
              : `Inspect ${item.issueKey}`}
        </ModalTitle>
      </ModalHeader>
      <ModalBody>
        {receipt ? (
          <Stack space="space.150">
            <Text>
              Gate <Code>{receipt.gateId}</Code> is active. Share this one-time signed receipt with your CI pipeline (not shown again):
            </Text>
            <CodeBlock language="text" text={receipt.receipt} shouldWrapLongLines />
            <CodeBlock
              language="bash"
              text={`node tools/inspect-receipt.mjs --issue ${item.issueKey} --scope ${receipt.scope} "${receipt.receipt}"`}
              shouldWrapLongLines
            />
          </Stack>
        ) : error ? (
          <LoadError message={error} />
        ) : !state ? (
          <Loading label={`Evaluating ${item.issueKey} live…`} />
        ) : (
          <Stack space="space.150">
            <Inline spread="space-between" alignBlock="center" shouldWrap>
              <Inline space="space.100" alignBlock="baseline">
                <Heading size="medium">{`${state.assessment.score} / 100`}</Heading>
                <Text color="color.text.subtle">Ship Confidence</Text>
              </Inline>
              <VerdictLozenge verdict={state.assessment.verdict} />
            </Inline>
            <Text>{state.issue.summary}</Text>
            <Inline space="space.075" shouldWrap>
              <Lozenge appearance={openCount > 0 ? 'removed' : 'success'}>{`${openCount} open secrets`}</Lozenge>
              <Lozenge appearance={state.assessment.counts.unresolvedBlockers > 0 ? 'removed' : 'default'}>
                {`${state.assessment.counts.unresolvedBlockers} blockers`}
              </Lozenge>
              <Lozenge appearance={activeValidGates > 0 ? 'success' : 'default'}>{`${activeValidGates} active gates`}</Lozenge>
            </Inline>

            {state.assessment.reasons.length > 0 ? (
              <SectionMessage appearance={blocked ? 'error' : 'information'} title="Live context summary">
                <Stack space="space.050">
                  {state.assessment.reasons.map((r) => (
                    <Text key={r}>• {r}</Text>
                  ))}
                </Stack>
              </SectionMessage>
            ) : null}

            {blocked ? (
              <Text size="small" color="color.text.subtle">
                Gates are locked until blocking secrets are rotated or dependencies are resolved.{' '}
                <Link href={`/browse/${item.issueKey}`}>Open {item.issueKey} in Jira</Link>.
              </Text>
            ) : latestPending ? (
              <SectionMessage appearance={fourEyesPendingBlocked ? 'warning' : 'discovery'} title="Pending gate request ready">
                <Stack space="space.050">
                  <Text>
                    {`${scopeLabel(latestPending.scope)} · ${latestPending.ttlMinutes} min · ${latestPending.maxUses} use${latestPending.maxUses === 1 ? '' : 's'}`}
                  </Text>
                  {fourEyesPendingBlocked ? (
                    <Text>Four-eyes policy is on: another project administrator must approve a gate you requested.</Text>
                  ) : null}
                </Stack>
              </SectionMessage>
            ) : (
              <Stack space="space.100">
                {fourEyesDirectBlocked ? (
                  <SectionMessage appearance="warning" title="Four-eyes policy enabled">
                    <Text>
                      This work item is assigned to you, so another project admin must approve the gate. You can request one now for a
                      teammate to sign off.
                    </Text>
                  </SectionMessage>
                ) : null}
                <Inline space="space.150" alignBlock="end" shouldWrap>
                  <Stack space="space.050">
                    <Label labelFor="shipgate-rt-scope">Scope</Label>
                    <Select
                      inputId="shipgate-rt-scope"
                      options={SCOPE_OPTIONS}
                      value={scope}
                      onChange={(opt: (typeof SCOPE_OPTIONS)[number] | null) => opt && setScope(opt)}
                    />
                  </Stack>
                  <Stack space="space.050">
                    <Label labelFor="shipgate-rt-ttl">Valid for (min)</Label>
                    <Textfield id="shipgate-rt-ttl" type="number" min={5} max={1440} width={110} value={ttl} onChange={(e) => setTtl(inputValue(e))} />
                  </Stack>
                  <Stack space="space.050">
                    <Label labelFor="shipgate-rt-uses">Uses</Label>
                    <Textfield id="shipgate-rt-uses" type="number" min={1} max={10} width={80} value={uses} onChange={(e) => setUses(inputValue(e))} />
                  </Stack>
                </Inline>
              </Stack>
            )}
          </Stack>
        )}
      </ModalBody>
      <ModalFooter>
        {receipt ? (
          <Button appearance="primary" onClick={onClose}>
            Done
          </Button>
        ) : (
          <ButtonGroup label="Release train item actions">
            <Button appearance="subtle" onClick={onClose}>
              Close
            </Button>
            {state && !blocked && effectiveCanApprove && !fourEyesDirectBlocked ? (
              <Button
                appearance="primary"
                isDisabled={fourEyesPendingBlocked || alreadyCosignedPending || busy !== null}
                onClick={() => void approve()}
              >
                {busy === 'approve-release-item'
                  ? 'Saving…'
                  : alreadyCosignedPending
                    ? 'Awaiting 2nd admin'
                    : latestPending
                      ? latestPending.requiredApprovals === 2
                        ? `Co-sign gate (${(latestPending.approvals?.length ?? 0) + 1}/2)`
                        : 'Approve pending gate'
                      : 'Approve release gate'}
              </Button>
            ) : state && !blocked && (!effectiveCanApprove || fourEyesDirectBlocked) && !latestPending ? (
              <Button appearance="primary" isDisabled={busy !== null} onClick={() => void request()}>
                {busy === 'request-release-item' ? 'Requesting…' : 'Request release gate'}
              </Button>
            ) : null}
          </ButtonGroup>
        )}
      </ModalFooter>
    </Modal>
  );
}

function SignReleaseDecisionModal({
  report,
  onSigned,
  onClose,
}: {
  report: ReleaseTrainEvaluation['report'];
  onSigned: () => void;
  onClose: () => void;
}) {
  const { busy, run } = useMutation();
  const rationaleRef = useRef('');
  const risksRef = useRef('');
  const isConditional = report.verdict !== 'GO';

  const sign = async () => {
    const acknowledgedRisks = risksRef.current.trim();
    if (isConditional && acknowledgedRisks.length < 5) {
      flag('warning', 'Risk acknowledgement required', 'Enter at least 5 characters explaining the accepted risk for a Conditional Go decision.');
      return;
    }
    const res = await run('sign-decision', () =>
      call<{ decision: { decisionNumber: number; outcome: string } }>('signReleaseDecision', {
        versionName: report.versionName,
        rationale: rationaleRef.current.trim(),
        acknowledgedRisks,
      }),
    );
    if (res) {
      flag(
        'success',
        `Release decision #${res.decision.decisionNumber} signed`,
        `Immutable HMAC-SHA256 snapshot (${res.decision.outcome}) recorded in the audit chain.`,
      );
      onSigned();
      onClose();
    }
  };

  return (
    <Modal onClose={onClose} width="medium">
      <ModalHeader>
        <ModalTitle>{`Lock & sign release decision: ${report.versionName}`}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        <Stack space="space.150">
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Lozenge appearance={isConditional ? 'moved' : 'success'} isBold>
              {isConditional ? 'CONDITIONAL_GO' : 'APPROVED_GO'}
            </Lozenge>
            <Text size="small" color="color.text.subtle">
              {`${report.counts.shipReady}/${report.totalIssues} Ship ready · ${report.readinessScore}/100 confidence · 0 blocking secrets`}
            </Text>
          </Inline>
          <Text size="small">
            Creates an immutable, numbered Release-Train Decision Record signed with HMAC-SHA256 and linked to the project's SHA-256 audit
            chain for SOC 2 (CC8.1) and ISO 27001 (A.8.32) change-advisory evidence.
          </Text>
          <Stack space="space.050">
            <Label labelFor="shipgate-decision-rationale">Release rationale (optional)</Label>
            <TextArea
              id="shipgate-decision-rationale"
              minimumRows={2}
              placeholder="e.g. All checkout-service tickets reviewed, runbook verified, ready for Friday release window."
              onChange={(e) => {
                rationaleRef.current = inputValue(e);
              }}
            />
          </Stack>
          {isConditional ? (
            <Stack space="space.050">
              <Label labelFor="shipgate-decision-risks">Acknowledged risks (required for Conditional Go)</Label>
              <TextArea
                id="shipgate-decision-risks"
                minimumRows={2}
                placeholder="e.g. PLAT-14 awaits non-blocking doc update; canary rollout capped at 10% traffic."
                onChange={(e) => {
                  risksRef.current = inputValue(e);
                }}
              />
            </Stack>
          ) : null}
        </Stack>
      </ModalBody>
      <ModalFooter>
        <ButtonGroup label="Sign release decision actions">
          <Button appearance="subtle" onClick={onClose}>
            Cancel
          </Button>
          <Button appearance="primary" isDisabled={busy !== null} onClick={() => void sign()}>
            {busy === 'sign-decision' ? 'Signing…' : isConditional ? 'Sign Conditional Go' : 'Lock & Sign Approved Go'}
          </Button>
        </ButtonGroup>
      </ModalFooter>
    </Modal>
  );
}

function ReleasesTab({
  projectKey,
  canApprove,
  policy,
  onEvaluated,
}: {
  projectKey: string;
  canApprove: boolean;
  policy: ProjectPolicy;
  onEvaluated: () => void;
}) {
  const { busy, run } = useMutation();
  const [versions, setVersions] = useState<JiraVersion[]>([]);
  const [loadingVersions, setLoadingVersions] = useState(true);
  const [selectedVersion, setSelectedVersion] = useState('');
  const manualVersionRef = useRef('');
  const [evaluation, setEvaluation] = useState<ReleaseTrainEvaluation | null>(null);
  const [packetOpen, setPacketOpen] = useState(false);
  const [signingDecision, setSigningDecision] = useState(false);
  const [inspectingItem, setInspectingItem] = useState<ReleaseTrainEvaluation['report']['items'][number] | null>(null);

  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const list = await call<JiraVersion[]>('listProjectReleases');
        if (!alive) return;
        setVersions(list);
        if (list[0]) setSelectedVersion(list[0].name);
      } catch {
        // Leave empty so user can still enter a version name manually.
      } finally {
        if (alive) setLoadingVersions(false);
      }
    })();
    return () => {
      alive = false;
    };
  }, [projectKey]);

  const versionOptions = versions.map((v) => ({
    label: `${v.name}${v.released ? ' (Released)' : ' (Unreleased)'}${v.releaseDate ? ` · ${v.releaseDate}` : ''}`,
    value: v.name,
  }));

  const evaluateVersion = async (overrideVersion?: string) => {
    const chosen = overrideVersion ?? (selectedVersion || manualVersionRef.current.trim());
    const res = await run('eval-release', () =>
      call<ReleaseTrainEvaluation>('evaluateReleaseVersion', chosen ? { versionName: chosen } : {}),
    );
    if (res) {
      setEvaluation(res);
      onEvaluated();
    }
  };

  const report = evaluation?.report;

  return (
    <Stack space="space.200">
      <SectionMessage appearance="information" title="Release Train Gate (Jira Fix Version)">
        <Text>
          Evaluate every work item in a Jira Fix Version and its linked Confluence runbooks in one pass. ShipGate fails closed if any item
          has an unrotated secret, unresolved blocker, drifted gate, or missing human sign-off.
        </Text>
      </SectionMessage>

      {loadingVersions ? (
        <Loading label={`Loading Fix Versions in ${projectKey}…`} />
      ) : (
        <Inline space="space.150" alignBlock="end" shouldWrap>
          {versionOptions.length > 0 ? (
            <Stack space="space.075">
              <Label labelFor="shipgate-release-select">Jira Fix Version</Label>
              <Select
                inputId="shipgate-release-select"
                options={versionOptions}
                value={versionOptions.find((o) => o.value === selectedVersion) ?? null}
                placeholder="Select a Fix Version"
                onChange={(opt: { label: string; value: string } | null) => {
                  if (opt) setSelectedVersion(opt.value);
                }}
              />
            </Stack>
          ) : (
            <Stack space="space.075">
              <Label labelFor="shipgate-release-manual">Fix Version name</Label>
              <Textfield
                id="shipgate-release-manual"
                placeholder="e.g. v2.4.0 (create in Jira → Releases first)"
                onChange={(e) => {
                  manualVersionRef.current = inputValue(e);
                }}
              />
            </Stack>
          )}
          <Button appearance="primary" isDisabled={busy !== null} onClick={() => void evaluateVersion()}>
            {busy === 'eval-release' ? 'Evaluating release…' : 'Evaluate release train'}
          </Button>
          {evaluation ? (
            <Button appearance="subtle" isDisabled={busy !== null} onClick={() => setPacketOpen(true)}>
              Export release packet
            </Button>
          ) : null}
          {report && canApprove && report.verdict !== 'EMPTY' ? (
            report.verdict === 'NO_GO_SECRETS' ? (
              <Tooltip content="Rotate all blocking secrets before locking a release decision">
                <Button appearance="subtle" isDisabled>
                  Lock &amp; sign decision
                </Button>
              </Tooltip>
            ) : (
              <Button appearance="subtle" isDisabled={busy !== null} onClick={() => setSigningDecision(true)}>
                Lock &amp; sign decision
              </Button>
            )
          ) : null}
        </Inline>
      )}

      {!loadingVersions && versionOptions.length === 0 ? (
        <Text size="small" color="color.text.subtlest">
          No Fix Versions found in {projectKey} yet. Create a version under Jira → Releases (for example v2.4.0) and assign work items to
          it, or run evaluate-release-version from Rovo / Atlassian MCP.
        </Text>
      ) : null}

      {report ? (
        <Stack space="space.200">
          <SectionMessage appearance={releaseVerdictAppearance(report.verdict)} title={`${report.versionName} · ${releaseVerdictTitle(report.verdict)}`}>
            <Stack space="space.050">
              {report.blockingReasons.map((reason) => (
                <Text key={reason}>• {reason}</Text>
              ))}
              {report.nextSteps.map((step) => (
                <Text key={step} color="color.text.subtle">
                  Next: {step}
                </Text>
              ))}
            </Stack>
          </SectionMessage>

          <Inline space="space.150" shouldWrap alignBlock="stretch">
            <Stat label="Release confidence" value={`${report.readinessScore}/100`}>
              <ProgressBar
                value={report.readinessScore / 100}
                appearance={report.verdict === 'GO' ? 'success' : 'default'}
                ariaLabel={`Release confidence ${report.readinessScore} out of 100`}
              />
            </Stat>
            <Stat label="Work items ready" value={`${report.counts.shipReady} / ${report.totalIssues}`}>
              <Text size="small" color="color.text.subtlest">
                {`${report.counts.needsSignoff} needs sign-off, ${report.counts.blockedSecrets + report.counts.blockedDependency} blocked`}
              </Text>
            </Stat>
            <Stat label="Open secrets" value={String(report.counts.openSecrets)}>
              <Text size="small" color="color.text.subtlest">
                {`${report.counts.blockingSecrets} blocking release`}
              </Text>
            </Stat>
            <Stat label="Active gates" value={String(report.counts.activeGates)}>
              <Text size="small" color="color.text.subtlest">
                {`${report.counts.driftedGates} drifted, ${report.counts.pendingGates} waiting`}
              </Text>
            </Stat>
          </Inline>

          <DynamicTable
            head={{
              cells: [
                { key: 'issue', content: 'Work item' },
                { key: 'summary', content: 'Summary' },
                { key: 'verdict', content: 'Verdict' },
                { key: 'score', content: 'Score' },
                { key: 'secrets', content: 'Open secrets' },
                { key: 'gates', content: 'Active gates' },
                { key: 'action', content: '' },
              ],
            }}
            rows={report.items.map((item) => ({
              key: item.issueKey,
              cells: [
                { key: 'issue', content: <IssueLink issueKey={item.issueKey} /> },
                { key: 'summary', content: item.summary },
                { key: 'verdict', content: <VerdictLozenge verdict={item.verdict} /> },
                { key: 'score', content: `${item.score}/100` },
                { key: 'secrets', content: String(item.openSecrets) },
                {
                  key: 'gates',
                  content:
                    item.driftedGates > 0 ? `${item.activeGates} (${item.driftedGates} drifted)` : String(item.activeGates),
                },
                {
                  key: 'action',
                  content: (
                    <Button
                      spacing="compact"
                      appearance={item.verdict === 'NEEDS_SIGNOFF' ? 'primary' : 'subtle'}
                      isDisabled={busy !== null}
                      onClick={() => setInspectingItem(item)}
                    >
                      {item.verdict === 'NEEDS_SIGNOFF'
                        ? canApprove
                          ? 'Inspect & approve'
                          : 'Inspect & request'
                        : 'Inspect'}
                    </Button>
                  ),
                },
              ],
            }))}
            emptyView={<Text>No work items are assigned to this Fix Version yet.</Text>}
          />

          {evaluation && evaluation.decisions.length > 0 ? (
            <Stack space="space.100">
              <Heading size="small">Signed Release Decisions (HMAC-SHA256 immutable snapshots)</Heading>
              <DynamicTable
                head={{
                  cells: [
                    { key: 'num', content: '#' },
                    { key: 'outcome', content: 'Outcome' },
                    { key: 'score', content: 'Score' },
                    { key: 'by', content: 'Signed by' },
                    { key: 'when', content: 'Signed' },
                    { key: 'integrity', content: 'Integrity' },
                    { key: 'rationale', content: 'Rationale' },
                  ],
                }}
                rows={evaluation.decisions.map((d) => ({
                  key: d.decisionId,
                  cells: [
                    { key: 'num', content: `#${d.decisionNumber}` },
                    {
                      key: 'outcome',
                      content: (
                        <Lozenge appearance={d.outcome === 'APPROVED_GO' ? 'success' : 'moved'} isBold>
                          {d.outcome}
                        </Lozenge>
                      ),
                    },
                    { key: 'score', content: `${d.readinessScore}/100` },
                    { key: 'by', content: <Person accountId={d.signedBy} /> },
                    { key: 'when', content: relativeTime(d.signedAt) },
                    {
                      key: 'integrity',
                      content: d.verified ? (
                        <Lozenge appearance="success">HMAC verified</Lozenge>
                      ) : (
                        <Lozenge appearance="removed">{d.erasedAt ? 'Signer erased' : 'Invalid'}</Lozenge>
                      ),
                    },
                    {
                      key: 'rationale',
                      content: d.acknowledgedRisks ? `${d.rationale} (Risk: ${d.acknowledgedRisks})` : d.rationale,
                    },
                  ],
                }))}
                rowsPerPage={5}
              />
            </Stack>
          ) : null}

          <Inline spread="space-between" alignBlock="center" shouldWrap>
            <Text size="small" color="color.text.subtlest">
              Embed this live release card in Confluence Release Notes using the ShipGate: Release Readiness macro with target{' '}
              <Code>{`${projectKey}@${report.versionName}`}</Code>.
            </Text>
            <Link
              href={`/issues/?jql=${encodeURIComponent(`project = "${projectKey}" AND fixVersion = "${escapeJqlString(report.versionName)}"`)}`}
              openNewTab
            >
              Open Fix Version in Jira (JQL)
            </Link>
          </Inline>
        </Stack>
      ) : null}

      <ModalTransition>
        {inspectingItem ? (
          <InspectReleaseItemModal
            item={inspectingItem}
            canApprove={canApprove}
            policy={policy}
            onChanged={() => void evaluateVersion(report?.versionName)}
            onClose={() => setInspectingItem(null)}
          />
        ) : null}
        {signingDecision && report ? (
          <SignReleaseDecisionModal
            report={report}
            onSigned={() => void evaluateVersion(report.versionName)}
            onClose={() => setSigningDecision(false)}
          />
        ) : null}
        {packetOpen && evaluation ? (
          <AttestationModal
            title={`Release train packet: ${evaluation.report.projectKey} @ ${evaluation.report.versionName}`}
            subtitle="Copy into Confluence Release Notes, a GitHub Release body, or a change advisory board ticket."
            attestation={evaluation.attestation}
            onClose={() => setPacketOpen(false)}
          />
        ) : null}
      </ModalTransition>
    </Stack>
  );
}

// ───────────────────────────── Release gates ─────────────────────────────

function InspectPendingModal({
  pending,
  onApproved,
  onClose,
}: {
  pending: Pending;
  onApproved: () => void;
  onClose: () => void;
}) {
  const { busy, run } = useMutation();
  const [state, setState] = useState<IssueInspectState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<{ gateId: string; scope: string; receipt: string } | null>(null);

  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const res = await call<IssueInspectState>('getIssueState', { issueKey: pending.issueKey });
        if (alive) setState(res);
      } catch (e) {
        if (alive) setError(messageOf(e));
      }
    })();
    return () => {
      alive = false;
    };
  }, [pending.issueKey]);

  const blocked = state ? state.assessment.verdict === 'BLOCKED_SECRETS' || state.assessment.verdict === 'BLOCKED_DEPENDENCY' : true;
  const fourEyesBlocked = Boolean(state?.policy.requireSeparateApprover && pending.requestedBy === state.viewerAccountId);
  const alreadyCosigned = Boolean(pending.approvals?.some((a) => a.accountId === state?.viewerAccountId));
  const needsQuorum = pending.requiredApprovals === 2 || Boolean(state?.policy.requireDualProdApproval && pending.scope === 'prod-release');
  const openCount = state ? state.findings.filter((f) => f.status === 'OPEN').length : 0;

  const approve = async () => {
    const result = await run('approve-pending', () =>
      call<ApproveGateResult>('approveGate', { issueKey: pending.issueKey, pendingGateId: pending.gateId }),
    );
    if (result) {
      if (result.status === 'AWAITING_SECOND_APPROVER') {
        flag(
          'info',
          `Co-signature recorded (${result.approvalsCount}/${result.requiredApprovals})`,
          'A second distinct project administrator must co-sign this production gate before the receipt is minted.',
        );
        onApproved();
        onClose();
      } else {
        flag('success', `Release gate approved for ${pending.issueKey}`);
        setReceipt({ gateId: result.gate.gateId, scope: result.gate.scope, receipt: result.receipt });
        onApproved();
      }
    }
  };

  return (
    <Modal onClose={onClose} width="medium">
      <ModalHeader>
        <ModalTitle>{receipt ? `Gate approved for ${pending.issueKey}` : `Inspect ${pending.issueKey} before approving`}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        {receipt ? (
          <Stack space="space.150">
            <Text>
              Gate <Code>{receipt.gateId}</Code> is now active. Share this one-time signed receipt with your CI pipeline (not shown again):
            </Text>
            <CodeBlock language="text" text={receipt.receipt} shouldWrapLongLines />
            <CodeBlock
              language="bash"
              text={`node tools/inspect-receipt.mjs --issue ${pending.issueKey} --scope ${receipt.scope} "${receipt.receipt}"`}
              shouldWrapLongLines
            />
          </Stack>
        ) : error ? (
          <LoadError message={error} />
        ) : !state ? (
          <Loading label={`Evaluating ${pending.issueKey} live…`} />
        ) : (
          <Stack space="space.150">
            <Inline spread="space-between" alignBlock="center" shouldWrap>
              <Inline space="space.100" alignBlock="baseline">
                <Heading size="medium">{`${state.assessment.score} / 100`}</Heading>
                <Text color="color.text.subtle">Ship Confidence</Text>
              </Inline>
              <VerdictLozenge verdict={state.assessment.verdict} />
            </Inline>
            <Text>{state.issue.summary}</Text>
            <Inline space="space.075" shouldWrap>
              <Lozenge appearance={openCount > 0 ? 'removed' : 'success'}>{`${openCount} open secrets`}</Lozenge>
              <Lozenge appearance={state.assessment.counts.unresolvedBlockers > 0 ? 'removed' : 'default'}>
                {`${state.assessment.counts.unresolvedBlockers} blockers`}
              </Lozenge>
              <Lozenge appearance="inprogress">{`${scopeLabel(pending.scope)} · ${pending.ttlMinutes}m · ${pending.maxUses} use${pending.maxUses === 1 ? '' : 's'}`}</Lozenge>
            </Inline>
            {state.assessment.reasons.length > 0 ? (
              <SectionMessage appearance={blocked ? 'error' : 'information'} title="Live context summary">
                <Stack space="space.050">
                  {state.assessment.reasons.map((r) => (
                    <Text key={r}>• {r}</Text>
                  ))}
                </Stack>
              </SectionMessage>
            ) : null}
            {fourEyesBlocked ? (
              <SectionMessage appearance="warning" title="Four-eyes policy enabled">
                <Text>Another project administrator must approve a release gate you requested.</Text>
              </SectionMessage>
            ) : null}
            {alreadyCosigned ? (
              <SectionMessage appearance="warning" title="Awaiting second administrator (1/2 signed)">
                <Text>You already co-signed this production gate. A second distinct project administrator must complete the 2-of-2 quorum.</Text>
              </SectionMessage>
            ) : null}
          </Stack>
        )}
      </ModalBody>
      <ModalFooter>
        {receipt ? (
          <Button appearance="primary" onClick={onClose}>
            Done
          </Button>
        ) : (
          <ButtonGroup label="Inspect pending actions">
            <Button appearance="subtle" onClick={onClose}>
              Cancel
            </Button>
            <Button
              appearance="primary"
              isDisabled={!state || blocked || fourEyesBlocked || alreadyCosigned || busy !== null}
              onClick={() => void approve()}
            >
              {busy === 'approve-pending'
                ? 'Saving…'
                : alreadyCosigned
                  ? 'Awaiting 2nd admin'
                  : needsQuorum
                    ? `Co-sign gate (${(pending.approvals?.length ?? 0) + 1}/2)`
                    : 'Approve gate'}
            </Button>
          </ButtonGroup>
        )}
      </ModalFooter>
    </Modal>
  );
}

function PendingQueue({ data, onChanged }: { data: Overview; onChanged: () => void }) {
  const { busy, run } = useMutation();
  const [denying, setDenying] = useState<Pending | null>(null);
  const [inspecting, setInspecting] = useState<Pending | null>(null);
  if (data.pending.length === 0) return null;

  const deny = async (reason: string) => {
    if (!denying) return;
    const result = await run('deny', () => call('denyGate', { issueKey: denying.issueKey, pendingGateId: denying.gateId, reason }), 'Gate request denied');
    if (result) {
      setDenying(null);
      onChanged();
    }
  };

  return (
    <Stack space="space.100">
      <Heading size="small">{`Waiting for approval (${data.pending.length})`}</Heading>
      <DynamicTable
        head={{
          cells: [
            { key: 'issue', content: 'Work item' },
            { key: 'scope', content: 'Scope' },
            { key: 'terms', content: 'Terms' },
            { key: 'by', content: 'Requested by' },
            { key: 'when', content: 'Requested' },
            { key: 'action', content: '' },
          ],
        }}
        rows={data.pending.map((p) => ({
          key: p.gateId,
          cells: [
            { key: 'issue', content: <IssueLink issueKey={p.issueKey} /> },
            {
              key: 'scope',
              content:
                p.requiredApprovals === 2 ? (
                  <Inline space="space.050" alignBlock="center" shouldWrap>
                    <Text>{scopeLabel(p.scope)}</Text>
                    <Lozenge appearance="inprogress">{`${p.approvals?.length ?? 0}/2 signed`}</Lozenge>
                  </Inline>
                ) : (
                  scopeLabel(p.scope)
                ),
            },
            { key: 'terms', content: `${p.ttlMinutes} min, ${p.maxUses} use${p.maxUses === 1 ? '' : 's'}` },
            { key: 'by', content: <Person accountId={p.requestedBy} /> },
            { key: 'when', content: relativeTime(p.requestedAt) },
            {
              key: 'action',
              content: data.canApprove ? (
                <ButtonGroup label="Pending gate actions">
                  <Button appearance="primary" spacing="compact" isDisabled={busy !== null} onClick={() => setInspecting(p)}>
                    Inspect &amp; approve
                  </Button>
                  <Button spacing="compact" isDisabled={busy !== null} onClick={() => setDenying(p)}>
                    Deny
                  </Button>
                </ButtonGroup>
              ) : (
                <Text color="color.text.subtle">Waiting for an admin</Text>
              ),
            },
          ],
        }))}
        rowsPerPage={5}
      />
      <ModalTransition>
        {inspecting ? (
          <InspectPendingModal pending={inspecting} onApproved={onChanged} onClose={() => setInspecting(null)} />
        ) : null}
        {denying ? (
          <ReasonModal
            title={`Deny the ${scopeLabel(denying.scope).toLowerCase()} request on ${denying.issueKey}?`}
            body="The request is removed and can no longer be approved. The requester, person or agent, has to ask again."
            confirmLabel="Deny request"
            busyLabel="Denying…"
            busy={busy === 'deny'}
            disabled={busy !== null}
            onConfirm={(reason) => void deny(reason)}
            onClose={() => setDenying(null)}
          />
        ) : null}
      </ModalTransition>
    </Stack>
  );
}

const BACKFILL_MODE_OPTIONS: Array<{ label: string; value: ProjectScanMode }> = [
  { label: 'Last 90 days (up to 50 work items)', value: 'backfill-90d' },
  { label: 'Custom project-scoped JQL filter (up to 50 work items)', value: 'custom-jql' },
];

function BackfillScanModal({
  projectKey,
  onScanned,
  onClose,
}: {
  projectKey: string;
  onScanned: () => void;
  onClose: () => void;
}) {
  const { busy, run } = useMutation();
  const [mode, setMode] = useState<ProjectScanMode>('backfill-90d');
  const jqlRef = useRef('');

  const runBackfill = async () => {
    const customJql = mode === 'custom-jql' ? jqlRef.current.trim() : undefined;
    if (mode === 'custom-jql' && !customJql) {
      flag('warning', 'JQL filter required', 'Enter a Jira JQL predicate (for example: status != Done AND updated >= -180d).');
      return;
    }
    const result = await run('backfill-scan', () =>
      call<{ scannedIssues: number; newFindings: number; mode: ProjectScanMode }>('scanProject', {
        mode,
        ...(customJql ? { customJql } : {}),
      }),
    );
    if (result) {
      flag(
        result.newFindings > 0 ? 'warning' : 'success',
        'Historical backfill finished',
        `${result.scannedIssues} work items scanned in ${projectKey}, ${result.newFindings} new secret${result.newFindings === 1 ? '' : 's'} found.`,
      );
      onScanned();
      onClose();
    }
  };

  return (
    <Modal onClose={onClose} width="medium">
      <ModalHeader>
        <ModalTitle>{`Historical JQL backfill: ${projectKey}`}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        <Stack space="space.150">
          <Text size="small" color="color.text.subtle">
            Scan historical Jira work items (summary, description, comments, and custom text fields) in {projectKey} using your own Jira
            permissions.
          </Text>
          <Stack space="space.050">
            <Label labelFor="shipgate-backfill-mode">Backfill scope</Label>
            <Select
              inputId="shipgate-backfill-mode"
              options={BACKFILL_MODE_OPTIONS}
              value={BACKFILL_MODE_OPTIONS.find((o) => o.value === mode) ?? BACKFILL_MODE_OPTIONS[0]}
              onChange={(opt: { label: string; value: ProjectScanMode } | null) => opt && setMode(opt.value)}
            />
          </Stack>
          {mode === 'custom-jql' ? (
            <Stack space="space.050">
              <Label labelFor="shipgate-backfill-jql">Additional JQL filter (project scope added automatically)</Label>
              <Textfield
                id="shipgate-backfill-jql"
                placeholder='e.g. status != Done AND updated >= -180d'
                onChange={(e) => {
                  jqlRef.current = inputValue(e);
                }}
              />
              <Text size="small" color="color.text.subtlest">
                {`Wrapped safely as project = "${projectKey}" AND (<your filter>) ORDER BY updated DESC. Do not include ORDER BY.`}
              </Text>
            </Stack>
          ) : null}
        </Stack>
      </ModalBody>
      <ModalFooter>
        <ButtonGroup label="Historical backfill actions">
          <Button appearance="subtle" onClick={onClose}>
            Cancel
          </Button>
          <Button appearance="primary" isDisabled={busy !== null} onClick={() => void runBackfill()}>
            {busy === 'backfill-scan' ? 'Scanning…' : 'Run backfill scan'}
          </Button>
        </ButtonGroup>
      </ModalFooter>
    </Modal>
  );
}

function ProjectPage() {
  const { data, error, loading, reload } = useResolverData<Overview>('getProjectOverview');
  const { busy, run } = useMutation();
  const [confirmSeed, setConfirmSeed] = useState(false);
  const [backfillOpen, setBackfillOpen] = useState(false);
  const [seededIssue, setSeededIssue] = useState<{ issueKey: string; findings: number } | null>(null);
  const [attestation, setAttestation] = useState<ReleaseAttestation | null>(null);
  const [auditFilter, setAuditFilter] = useState<AuditCategory>('all');
  const [tab, setTab] = useState(0);

  if (!data) return loading ? <Loading label="Loading project hygiene…" /> : <LoadError message={error ?? 'No data'} />;
  const { summary } = data;
  const refresh = () => void reload();
  const open = summary.openFindings;
  const totalOpen = open.CRITICAL + open.HIGH + open.MEDIUM;

  const scan = async () => {
    const result = await run('scan', () => call<{ scannedIssues: number; newFindings: number }>('scanProject'));
    if (!result) return;
    flag(
      result.newFindings > 0 ? 'warning' : 'success',
      'Scan finished',
      `${result.scannedIssues} work items scanned, ${result.newFindings} new secret${result.newFindings === 1 ? '' : 's'} found.`,
    );
    refresh();
  };

  const seed = async () => {
    const result = await run('seed', () => call<{ issueKey: string; findings: number }>('seedDemo'));
    setConfirmSeed(false);
    if (result) {
      setSeededIssue(result);
      flag('success', `Demo work item ${result.issueKey} created`, `${result.findings} synthetic secrets detected immediately.`);
      refresh();
    }
  };

  const exportCompliance = async () => {
    const result = await run('attest-project', () => call<ReleaseAttestation>('getProjectAttestation'));
    if (result) setAttestation(result);
  };

  const chartData = [
    { severity: 'Critical', count: open.CRITICAL },
    { severity: 'High', count: open.HIGH },
    { severity: 'Medium', count: open.MEDIUM },
  ].filter((d) => d.count > 0);

  const showPostureChart = summary.issuesScanned > 0 || data.gates.length > 0 || data.pending.length > 0;
  const postureData = [
    { metric: 'Clean items', count: Math.max(0, summary.issuesScanned - summary.issuesWithOpenFindings) },
    { metric: 'Exposed items', count: summary.issuesWithOpenFindings },
    { metric: 'Rotated secrets', count: summary.rotatedFindings },
    { metric: 'Active gates', count: summary.gates.ACTIVE },
    { metric: 'Pending gates', count: summary.gates.pending },
  ];

  const trendPoints = data.trend ?? [];
  const trendData = trendPoints.flatMap((p) => [
    { date: p.date.slice(5), series: 'Hygiene score (%)', value: p.hygieneScore },
    { date: p.date.slice(5), series: 'Open secrets', value: p.openSecrets },
  ]);

  return (
    <Stack space="space.300">
      <Inline spread="space-between" alignBlock="center" shouldWrap>
        <Text color="color.text.subtle">Secret hygiene and release gates for {summary.projectKey}</Text>
        <ButtonGroup label="Project actions">
          <Button appearance="subtle" iconBefore="add" isDisabled={busy !== null} onClick={() => setConfirmSeed(true)}>
            Create demo work item
          </Button>
          <Tooltip content="Scan up to 50 historical work items from the last 90 days or a custom JQL filter">
            <Button appearance="subtle" isDisabled={busy !== null} onClick={() => setBackfillOpen(true)}>
              Historical backfill
            </Button>
          </Tooltip>
          <Tooltip content="Scans the 20 most recently updated work items">
            <Button appearance="primary" iconBefore="search" isDisabled={busy !== null} onClick={() => void scan()}>
              {busy === 'scan' ? 'Scanning…' : 'Scan recent work items'}
            </Button>
          </Tooltip>
        </ButtonGroup>
      </Inline>

      {error ? <LoadError message={error} /> : null}
      {seededIssue ? (
        <SectionMessage
          appearance="success"
          title={`Demo work item ${seededIssue.issueKey} ready (${seededIssue.findings} synthetic secrets detected)`}
          actions={[
            <SectionMessageAction key="open" href={`/browse/${seededIssue.issueKey}`}>
              {`Open ${seededIssue.issueKey}`}
            </SectionMessageAction>,
            <SectionMessageAction key="dismiss" onClick={() => setSeededIssue(null)}>
              Dismiss
            </SectionMessageAction>,
          ]}
        >
          <Text>
            Open the work item to inspect the ShipGate panel, right-sidebar release readiness, rotation steps, Sanitize &amp; comment, and
            release gate approval flow.
          </Text>
        </SectionMessage>
      ) : null}
      {data.pending.length > 0 ? (
        <SectionMessage
          appearance="warning"
          title={`${data.pending.length} release gate request${data.pending.length === 1 ? '' : 's'} waiting for approval`}
          actions={[
            <SectionMessageAction key="review" onClick={() => setTab(GATES_TAB)}>
              Review requests
            </SectionMessageAction>,
          ]}
        >
          <Text>
            {data.canApprove
              ? 'People or agents asked to ship. Open each work item to inspect it and approve, or deny the request.'
              : 'People or agents asked to ship. A project admin needs to approve or deny each request.'}
          </Text>
        </SectionMessage>
      ) : null}
      {summary.sla.overdueOpen > 0 ? (
        <SectionMessage
          appearance="error"
          title={`${summary.sla.overdueOpen} open secret${summary.sla.overdueOpen === 1 ? '' : 's'} past rotation SLA`}
        >
          <Text>
            {`${summary.sla.overdueBySeverity.CRITICAL} critical (>1h), ${summary.sla.overdueBySeverity.HIGH} high (>24h), ${summary.sla.overdueBySeverity.MEDIUM} medium (>72h). Oldest unresolved exposure: ${formatDurationCompact(summary.sla.oldestOpenMs)}.`}
          </Text>
        </SectionMessage>
      ) : null}
      {summary.issuesScanned === 0 ? (
        <SectionMessage appearance="information" title="Nothing scanned yet">
          <Text>
            ShipGate scans work items automatically when they are created, edited or commented on. Scan recent work items to backfill
            this project now.
          </Text>
        </SectionMessage>
      ) : null}

      <Inline space="space.200" shouldWrap alignBlock="stretch">
        <Stat label="Hygiene score" value={`${summary.hygieneScore}%`}>
          <ProgressBar
            value={summary.hygieneScore / 100}
            appearance={summary.hygieneScore >= 90 ? 'success' : 'default'}
            ariaLabel={`Hygiene score ${summary.hygieneScore} percent`}
          />
          <Text size="small" color="color.text.subtlest">
            Work items without open secrets
          </Text>
        </Stat>
        <Stat label="Open secrets" value={String(totalOpen)}>
          <Inline space="space.050" shouldWrap>
            <Lozenge appearance="removed" isBold>{`${open.CRITICAL} critical`}</Lozenge>
            <Lozenge appearance="removed">{`${open.HIGH} high`}</Lozenge>
            <Lozenge appearance="moved">{`${open.MEDIUM} medium`}</Lozenge>
            {summary.sla.overdueOpen > 0 ? (
              <Lozenge appearance="removed" isBold>{`${summary.sla.overdueOpen} SLA overdue`}</Lozenge>
            ) : null}
          </Inline>
          <Text size="small" color="color.text.subtlest">
            {summary.sla.rotatedSampleCount > 0
              ? `Rotation MTTR: ${formatDurationCompact(summary.sla.meanTimeToRotateMs)} (${summary.sla.rotatedSampleCount} rotated)`
              : 'SLA: 1h critical, 24h high'}
          </Text>
        </Stat>
        <Stat label="Work items scanned" value={String(summary.issuesScanned)}>
          <Text size="small" color="color.text.subtlest">
            {`${summary.issuesWithOpenFindings} with open secrets, ${summary.rotatedFindings} rotated${summary.dismissedFindings > 0 ? `, ${summary.dismissedFindings} dismissed` : ''}`}
          </Text>
        </Stat>
        <Stat label="Active gates" value={String(summary.gates.ACTIVE)}>
          <Text size="small" color="color.text.subtlest">
            {`${summary.gates.pending} waiting for approval, ${summary.gates.REVOKED} revoked`}
          </Text>
        </Stat>
      </Inline>

      <Tabs id="shipgate-project-tabs" selected={tab} onChange={(index: number) => setTab(index)}>
        <TabList>
          <Tab>Overview</Tab>
          <Tab>{totalOpen > 0 ? `Findings (${totalOpen} open)` : 'Findings'}</Tab>
          <Tab>
            {summary.gates.pending > 0
              ? `Release gates (${summary.gates.pending} waiting)`
              : summary.gates.ACTIVE > 0
                ? `Release gates (${summary.gates.ACTIVE} active)`
                : 'Release gates'}
          </Tab>
          <Tab>Release trains</Tab>
          <Tab>Pre-paste sanitizer</Tab>
          <Tab>Audit trail</Tab>
          <Tab>Policy</Tab>
          <Tab>MCP & agents</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlock="space.150">
            <Stack space="space.200">
              {showPostureChart || chartData.length >= 2 ? (
                <Inline space="space.200" shouldWrap alignBlock="stretch">
                  {showPostureChart ? (
                    <Box xcss={chartCard}>
                      <BarChart
                        title="Project release posture"
                        subtitle="Live secret hygiene and release gate activity"
                        data={postureData}
                        xAccessor="metric"
                        yAccessor="count"
                        colorAccessor="metric"
                        height={240}
                      />
                    </Box>
                  ) : null}
                  {chartData.length >= 2 ? (
                    <Box xcss={chartCard}>
                      <PieChart
                        title="Open secrets by severity"
                        subtitle="Exposed credentials awaiting rotation"
                        data={chartData}
                        colorAccessor="severity"
                        valueAccessor="count"
                        labelAccessor="severity"
                        showMarkLabels
                        height={240}
                      />
                    </Box>
                  ) : null}
                </Inline>
              ) : null}

              {showPostureChart && trendPoints.length >= 2 ? (
                <Box xcss={chartCard}>
                  <LineChart
                    title="30-day hygiene & secret burn-down"
                    subtitle={`Daily UTC snapshots (${trendPoints.length} days tracked)`}
                    data={trendData}
                    xAccessor="date"
                    yAccessor="value"
                    colorAccessor="series"
                    height={220}
                  />
                </Box>
              ) : null}

              <Stack space="space.150">
                <Inline spread="space-between" alignBlock="center" shouldWrap>
                  <Heading size="small">Riskiest work items</Heading>
                  <Inline space="space.150" alignBlock="center" shouldWrap>
                    <Text size="small" weight="bold">
                      Quick JQL filters:
                    </Text>
                    <Link href={`/issues/?jql=${encodeURIComponent(`project = "${summary.projectKey}" AND shipgateVerdict = "BLOCKED_SECRETS"`)}`}>
                      Blocked by secrets
                    </Link>
                    <Link href={`/issues/?jql=${encodeURIComponent(`project = "${summary.projectKey}" AND shipgateVerdict = "NEEDS_SIGNOFF"`)}`}>
                      Needs sign-off
                    </Link>
                    <Link href={`/issues/?jql=${encodeURIComponent(`project = "${summary.projectKey}" AND shipgateVerdict = "SHIP_READY"`)}`}>
                      Ship ready
                    </Link>
                    <Link href={`/issues/?jql=${encodeURIComponent(`project = "${summary.projectKey}" AND shipgateOpenSecrets > 0`)}`}>
                      Open secrets &gt; 0
                    </Link>
                  </Inline>
                </Inline>
                <DynamicTable
                  head={{
                    cells: [
                      { key: 'issue', content: 'Work item' },
                      { key: 'summary', content: 'Summary' },
                      { key: 'critical', content: 'Critical' },
                      { key: 'high', content: 'High' },
                      { key: 'medium', content: 'Medium' },
                    ],
                  }}
                  rows={summary.riskiestIssues.map((i) => ({
                    key: i.issueKey,
                    cells: [
                      { key: 'issue', content: <IssueLink issueKey={i.issueKey} /> },
                      { key: 'summary', content: i.summary },
                      { key: 'critical', content: String(i.open.CRITICAL) },
                      { key: 'high', content: String(i.open.HIGH) },
                      { key: 'medium', content: String(i.open.MEDIUM) },
                    ],
                  }))}
                  emptyView={<Text>No work item has open secrets.</Text>}
                />
                <Text size="small" color="color.text.subtlest">
                  Search across Jira using <Code>shipgateVerdict</Code>, <Code>shipgateScore</Code>,{' '}
                  <Code>shipgateOpenSecrets</Code>, and <Code>shipgateActiveGates</Code>, or pin the ShipGate: Secret &amp; Release Hygiene
                  gadget to any Jira Dashboard.
                </Text>
              </Stack>
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.150">
            <Stack space="space.100">
              <DynamicTable
                head={{
                  cells: [
                    { key: 'issue', content: 'Work item' },
                    { key: 'severity', content: 'Severity' },
                    { key: 'rule', content: 'Detector' },
                    { key: 'value', content: 'Masked value' },
                    { key: 'status', content: 'Status' },
                    { key: 'seen', content: 'First seen' },
                  ],
                }}
                rows={summary.recentFindings.map((f, index) => ({
                  key: `${f.issueKey}-${index}`,
                  cells: [
                    { key: 'issue', content: <IssueLink issueKey={f.issueKey} /> },
                    { key: 'severity', content: <SeverityLozenge severity={f.severity} /> },
                    { key: 'rule', content: f.ruleName },
                    { key: 'value', content: <Code>{f.maskedPreview}</Code> },
                    { key: 'status', content: <FindingStatus finding={{ status: f.status, presentInText: f.presentInText, dismissReason: f.dismissReason }} /> },
                    { key: 'seen', content: relativeTime(f.firstSeenAt) },
                  ],
                }))}
                emptyView={<Text>No secrets found in this project yet.</Text>}
              />
              <Text size="small" color="color.text.subtlest">
                {MASKED_NOTE}
              </Text>
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.150">
            <Stack space="space.250">
              <PendingQueue data={data} onChanged={refresh} />
              <DynamicTable
                head={{
                  cells: [
                    { key: 'issue', content: 'Work item' },
                    { key: 'scope', content: 'Scope' },
                    { key: 'state', content: 'State' },
                    { key: 'uses', content: 'Used' },
                    { key: 'issued', content: 'Approved' },
                    { key: 'approver', content: 'Approved by' },
                  ],
                }}
                rows={data.gates.map((g) => ({
                  key: g.gateId,
                  cells: [
                    { key: 'issue', content: <IssueLink issueKey={g.issueKey} /> },
                    { key: 'scope', content: scopeLabel(g.scope) },
                    {
                      key: 'state',
                      content:
                        g.lifecycle === 'ACTIVE' && g.likelyDrifted ? (
                          <Tooltip content="A new secret was detected after approval; open the work item to inspect or re-approve">
                            <Lozenge appearance="moved">drift: re-approve</Lozenge>
                          </Tooltip>
                        ) : (
                          <GateLozenge lifecycle={g.lifecycle} />
                        ),
                    },
                    { key: 'uses', content: `${g.usesConsumed} / ${g.maxUses}` },
                    { key: 'issued', content: relativeTime(g.issuedAt) },
                    {
                      key: 'approver',
                      content: g.coApproverAccountId ? (
                        <Inline space="space.050" alignBlock="center" shouldWrap>
                          <Person accountId={g.approverAccountId} />
                          <Person accountId={g.coApproverAccountId} />
                          <Lozenge appearance="inprogress">2/2 quorum</Lozenge>
                        </Inline>
                      ) : (
                        <Person accountId={g.approverAccountId} />
                      ),
                    },
                  ],
                }))}
                rowsPerPage={10}
                emptyView={<Text>No release gates yet. Approve one from the ShipGate panel on a work item.</Text>}
              />
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.150">
            <ReleasesTab projectKey={summary.projectKey} canApprove={data.canApprove} policy={data.policy} onEvaluated={refresh} />
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.150">
            <SanitizeTab />
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.150">
            <Stack space="space.150">
              <Inline spread="space-between" alignBlock="center" shouldWrap>
                <Text color="color.text.subtle">Tamper-evident SHA-256 hash chain for {summary.projectKey}</Text>
                <Inline space="space.100" alignBlock="center" shouldWrap>
                  <Select
                    inputId="shipgate-audit-filter"
                    options={AUDIT_FILTER_OPTIONS as Array<{ label: string; value: AuditCategory }>}
                    value={AUDIT_FILTER_OPTIONS.find((o) => o.value === auditFilter) ?? AUDIT_FILTER_OPTIONS[0]}
                    onChange={(opt: { label: string; value: AuditCategory } | null) => opt && setAuditFilter(opt.value)}
                  />
                  <Button appearance="subtle" isDisabled={busy !== null} onClick={() => void exportCompliance()}>
                    {busy === 'attest-project' ? 'Building…' : 'Export compliance report'}
                  </Button>
                </Inline>
              </Inline>
              {data.auditChain.ok ? (
                <SectionMessage appearance="success" title="Audit chain verified">
                  <Text>
                    {`The latest ${data.audit.length} events link to each other by SHA-256 hash, so none was edited or removed.`}
                    {data.auditChain.erased
                      ? ` ${data.auditChain.erased} of them name a closed Atlassian account that was erased; their links still verify.`
                      : ''}
                  </Text>
                </SectionMessage>
              ) : (
                <SectionMessage appearance="error" title="Audit chain broken">
                  <Text>{`Event ${data.auditChain.brokenAtSeq} does not match the chain (${data.auditChain.reason}). Treat this trail as tampered.`}</Text>
                </SectionMessage>
              )}
              <DynamicTable
                head={{
                  cells: [
                    { key: 'seq', content: '#' },
                    { key: 'when', content: 'When' },
                    { key: 'type', content: 'Event' },
                    { key: 'actor', content: 'By' },
                    { key: 'issue', content: 'Work item' },
                    { key: 'detail', content: 'Detail' },
                  ],
                }}
                rows={data.audit
                  .filter((e) => matchesAuditCategory(e.type, auditFilter))
                  .map((e) => ({
                  key: String(e.seq),
                  cells: [
                    { key: 'seq', content: String(e.seq) },
                    { key: 'when', content: relativeTime(e.at) },
                    { key: 'type', content: AUDIT_LABEL[e.type] ?? e.type },
                    {
                      key: 'actor',
                      content: <Person accountId={e.actor} />,
                    },
                    { key: 'issue', content: e.issueKey ? <IssueLink issueKey={e.issueKey} /> : <Text>-</Text> },
                    { key: 'detail', content: auditDetail(e) },
                  ],
                }))}
                rowsPerPage={10}
                emptyView={<Text>No audit events yet.</Text>}
              />
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.150">
            <PolicyTab key={`${data.policy.updatedAt ?? 'default'}`} data={data} onSaved={refresh} />
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.150">
            <McpTab />
          </Box>
        </TabPanel>
      </Tabs>

      <ModalTransition>
        {backfillOpen ? (
          <BackfillScanModal projectKey={summary.projectKey} onScanned={refresh} onClose={() => setBackfillOpen(false)} />
        ) : null}
        {confirmSeed ? (
          <Modal onClose={() => setConfirmSeed(false)} width="small">
            <ModalHeader>
              <ModalTitle>Create a demo work item?</ModalTitle>
            </ModalHeader>
            <ModalBody>
              <Text>
                {`ShipGate creates a work item in ${summary.projectKey} with three synthetic credentials (random values never issued by any provider), so you can watch it block a release. Delete the work item when you are done.`}
              </Text>
            </ModalBody>
            <ModalFooter>
              <ButtonGroup label="Create demo work item">
                <Button appearance="subtle" onClick={() => setConfirmSeed(false)}>
                  Cancel
                </Button>
                <Button appearance="primary" isDisabled={busy !== null} onClick={() => void seed()}>
                  {busy === 'seed' ? 'Creating…' : 'Create demo work item'}
                </Button>
              </ButtonGroup>
            </ModalFooter>
          </Modal>
        ) : null}
        {attestation ? (
          <AttestationModal
            title={`Compliance snapshot: ${summary.projectKey}`}
            subtitle="Copy into a Confluence audit page, release summary, or compliance evidence packet."
            attestation={attestation}
            onClose={() => setAttestation(null)}
          />
        ) : null}
      </ModalTransition>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <ProjectPage />
  </React.StrictMode>,
);
