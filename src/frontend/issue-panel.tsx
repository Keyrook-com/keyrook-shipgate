/**
 * Jira issue panel: Ship Confidence, leaked secrets on the work item and its
 * linked docs, and the human side of release gates (approve, revoke).
 */
import React, { useRef, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  Code,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Label,
  Link,
  Lozenge,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalTitle,
  ModalTransition,
  ProgressBar,
  SectionMessage,
  Select,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
  Textfield,
  Tooltip,
  User,
  xcss,
} from '@forge/react';
import type { ReleaseAttestation } from '../core/attestation';
import type { SanitizeResult } from '../core/sanitizer';
import type { ApproveGateResult, inspectGate, issuePanelState } from '../services/shipgate';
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
  emitIssueUpdated,
  flag,
  formatDate,
  inputValue,
  locationLabel,
  relativeTime,
  scopeLabel,
  useIssueSync,
  useMutation,
  useResolverData,
  verdictLabel,
  verdictMessageAppearance,
} from './shared';

type PanelState = Awaited<ReturnType<typeof issuePanelState>>;
type Finding = PanelState['findings'][number];
type Gate = PanelState['gates'][number];
type Pending = PanelState['pending'][number];
type Inspection = Awaited<ReturnType<typeof inspectGate>>;

const scoreCard = xcss({
  padding: 'space.200',
  borderRadius: 'border.radius',
  backgroundColor: 'color.background.neutral.subtle',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
});

const receiptField = xcss({ flexGrow: 1, minWidth: '240px' });

function ScoreSummary({ state }: { state: PanelState }) {
  const { assessment } = state;
  return (
    <Box xcss={scoreCard}>
      <Stack space="space.150">
        <Inline spread="space-between" alignBlock="center">
          <Inline space="space.100" alignBlock="baseline">
            <Heading size="large">{String(assessment.score)}</Heading>
            <Text color="color.text.subtle">/ 100 Ship Confidence</Text>
          </Inline>
          <VerdictLozenge verdict={assessment.verdict} />
        </Inline>
        <ProgressBar
          value={assessment.score / 100}
          appearance={assessment.verdict === 'SHIP_READY' ? 'success' : 'default'}
          ariaLabel={`Ship Confidence ${assessment.score} out of 100`}
        />
        {assessment.reasons.length > 0 ? (
          <SectionMessage appearance={verdictMessageAppearance(assessment.verdict)} title={verdictLabel(assessment.verdict)}>
            <Stack space="space.050">
              {assessment.reasons.map((reason) => (
                <Text key={reason}>• {reason}</Text>
              ))}
            </Stack>
          </SectionMessage>
        ) : null}
      </Stack>
    </Box>
  );
}

function SecretsTab({ state, onChanged }: { state: PanelState; onChanged: () => void }) {
  const { busy, run } = useMutation();
  const [dismissing, setDismissing] = useState<Finding | null>(null);
  const [redacting, setRedacting] = useState<Finding | null>(null);
  const [confirmRotateAll, setConfirmRotateAll] = useState(false);
  const openCount = state.findings.filter((f) => f.status === 'OPEN').length;
  const docTitle = (pageId: string) => state.docs.find((d) => d.pageId === pageId)?.title ?? `page ${pageId}`;
  const where = (f: Finding) =>
    f.location.kind === 'confluence-page'
      ? `${docTitle(f.location.ref)}, line ${f.line}`
      : f.location.kind === 'jira-custom-field'
        ? `${locationLabel(f.location.kind)} (${f.location.ref}), line ${f.line}`
        : `${locationLabel(f.location.kind)}, line ${f.line}`;

  const rotate = async (f: Finding) => {
    const done = await run(
      `rotate:${f.id}`,
      () =>
        call('markRotated', {
          findingId: f.id,
          ...(f.location.kind === 'confluence-page' ? { locationRef: f.location.ref } : {}),
        }),
      'Marked as rotated',
    );
    if (done) onChanged();
  };

  const rotateEverywhere = async (f: Finding) => {
    const res = await run(`rotate-blast:${f.id}`, () =>
      call<{ rotated: boolean; count: number; issuesRotated: string[]; pagesRotated: string[] }>('markRotatedEverywhere', {
        findingId: f.id,
        ...(f.location.kind === 'confluence-page' ? { locationRef: f.location.ref } : {}),
      }),
    );
    if (res) {
      flag(
        'success',
        `Rotated across ${res.count} location${res.count === 1 ? '' : 's'}`,
        `Updated ${res.issuesRotated.length} Jira work item${res.issuesRotated.length === 1 ? '' : 's'} and ${res.pagesRotated.length} Confluence page${res.pagesRotated.length === 1 ? '' : 's'} sharing this HMAC fingerprint.`,
      );
      onChanged();
    }
  };

  const blastEntries = Object.values(state.blastRadius ?? {});
  const blastTooltip = (f: Finding) => {
    const r = state.blastRadius?.[f.id];
    if (!r) return '';
    const parts = [
      ...r.otherIssues.map((i) => i.issueKey),
      ...r.otherPages.map((p) => `Confluence: ${p.title}`),
    ];
    return `Also exposed in ${parts.slice(0, 6).join(', ')}${parts.length > 6 ? `, and ${parts.length - 6} more` : ''} (matched via keyed HMAC fingerprint)`;
  };

  const rotateAll = async () => {
    const res = await run('rotate-all', () => call<{ rotated: boolean; count: number }>('markAllRotated'));
    setConfirmRotateAll(false);
    if (res) {
      flag('success', `Marked ${res.count} finding${res.count === 1 ? '' : 's'} rotated`, 'Ship Confidence and JQL posture updated.');
      onChanged();
    }
  };

  const dismiss = async (reason: string) => {
    if (!dismissing) return;
    const done = await run(
      'dismiss',
      () =>
        call('dismissFinding', {
          findingId: dismissing.id,
          reason,
          ...(dismissing.location.kind === 'confluence-page' ? { locationRef: dismissing.location.ref } : {}),
        }),
      'Finding dismissed as false positive',
    );
    if (done) {
      setDismissing(null);
      onChanged();
    }
  };

  const redactInJira = async () => {
    if (!redacting) return;
    const res = await run('redact-jira', () =>
      call<{ redacted: boolean; occurrences: number }>('redactInJira', { findingId: redacting.id }),
    );
    if (res) {
      setRedacting(null);
      flag(
        'success',
        'Redacted in Jira',
        `Replaced ${res.occurrences} occurrence${res.occurrences === 1 ? '' : 's'} with a safe placeholder so Rovo and teammates can no longer read it. Rotate the key at its issuer, then click Mark rotated.`,
      );
      onChanged();
    }
  };

  const canDismiss = (f: Finding) => f.status === 'OPEN' && (f.severity === 'MEDIUM' || state.canApprove);
  const canRedactInJira = (f: Finding) =>
    f.status === 'OPEN' && f.presentInText && f.location.kind !== 'confluence-page' && f.location.kind !== 'text';

  const rows = state.findings.map((f) => {
    const radius = state.blastRadius?.[f.id];
    return {
      key: f.id,
      cells: [
        { key: 'severity', content: <SeverityLozenge severity={f.severity} /> },
        {
          key: 'rule',
          content:
            f.status === 'OPEN' && f.remediation ? (
              <Tooltip content={f.remediation}>
                <Text>{f.ruleName}</Text>
              </Tooltip>
            ) : (
              f.ruleName
            ),
        },
        { key: 'value', content: <Code>{f.maskedPreview}</Code> },
        { key: 'where', content: where(f) },
        { key: 'seen', content: relativeTime(f.firstSeenAt) },
        {
          key: 'status',
          content: (
            <Inline space="space.050" shouldWrap>
              <FindingStatus finding={f} />
              {radius && radius.totalLocations > 1 ? (
                <Tooltip content={blastTooltip(f)}>
                  <Lozenge appearance="removed">{`Blast · ${radius.totalLocations} places`}</Lozenge>
                </Tooltip>
              ) : null}
            </Inline>
          ),
        },
        {
          key: 'action',
          content:
            f.status === 'OPEN' ? (
              <ButtonGroup label="Finding actions">
                <Tooltip content="Confirm the credential was revoked at its issuer and replaced">
                  <Button spacing="compact" isDisabled={busy !== null} onClick={() => void rotate(f)}>
                    {busy === `rotate:${f.id}` ? 'Saving…' : 'Mark rotated'}
                  </Button>
                </Tooltip>
                {radius && radius.openLocations > 1 ? (
                  <Tooltip content={blastTooltip(f)}>
                    <Button
                      appearance="warning"
                      spacing="compact"
                      isDisabled={busy !== null}
                      onClick={() => void rotateEverywhere(f)}
                    >
                      {busy === `rotate-blast:${f.id}` ? 'Saving…' : `Rotate all (${radius.openLocations})`}
                    </Button>
                  </Tooltip>
                ) : null}
                {canRedactInJira(f) ? (
                  <Tooltip content="Replace this exposed secret in Jira text with [REDACTED] while preserving formatting (requires your Jira edit permission)">
                    <Button
                      appearance="subtle"
                      spacing="compact"
                      isDisabled={busy !== null}
                      onClick={() => setRedacting(f)}
                    >
                      {busy === 'redact-jira' && redacting?.id === f.id ? 'Redacting…' : 'Redact in Jira'}
                    </Button>
                  </Tooltip>
                ) : null}
                {canDismiss(f) ? (
                  <Tooltip content="Dismiss as a false positive (for example, a synthetic test fixture) with an audited reason">
                    <Button appearance="subtle" spacing="compact" isDisabled={busy !== null} onClick={() => setDismissing(f)}>
                      Dismiss
                    </Button>
                  </Tooltip>
                ) : null}
              </ButtonGroup>
            ) : (
              ''
            ),
        },
      ],
    };
  });

  return (
    <Stack space="space.150">
      {blastEntries.length > 0 ? (
        <SectionMessage appearance="warning" title="Credential reuse blast radius detected">
          <Text>
            One or more exposed credentials on this work item also appear in other Jira work items or Confluence pages (matched privately
            by keyed HMAC fingerprint, never raw secrets). Rotate once at the issuer, then click Rotate all to mark every copy rotated.
          </Text>
        </SectionMessage>
      ) : null}
      {openCount > 1 ? (
        <Inline spread="space-between" alignBlock="center" shouldWrap>
          <Text size="small" color="color.text.subtle">
            {`${openCount} open secrets awaiting rotation`}
          </Text>
          <Tooltip content="Confirm all exposed credentials on this work item and linked pages were rotated at their issuers">
            <Button spacing="compact" isDisabled={busy !== null} onClick={() => setConfirmRotateAll(true)}>
              {busy === 'rotate-all' ? 'Saving…' : `Mark all rotated (${openCount})`}
            </Button>
          </Tooltip>
        </Inline>
      ) : null}
      <DynamicTable
        head={{
          cells: [
            { key: 'severity', content: 'Severity' },
            { key: 'rule', content: 'Detector' },
            { key: 'value', content: 'Masked value' },
            { key: 'where', content: 'Where' },
            { key: 'seen', content: 'First seen' },
            { key: 'status', content: 'Status' },
            { key: 'action', content: '' },
          ],
        }}
        rows={rows}
        rowsPerPage={10}
        emptyView={<Text>No secrets found. ShipGate rescans on every edit and comment.</Text>}
      />
      <RotationSteps findings={state.findings} />
      <Text color="color.text.subtlest" size="small">
        {MASKED_NOTE} Removing a value from the text does not un-leak it: rotate it, then mark it rotated. False positives can be dismissed
        with an audited reason.
      </Text>
      <ModalTransition>
        {confirmRotateAll ? (
          <Modal onClose={() => setConfirmRotateAll(false)} width="small">
            <ModalHeader>
              <ModalTitle appearance="warning">{`Mark all ${openCount} findings rotated?`}</ModalTitle>
            </ModalHeader>
            <ModalBody>
              <Text>
                Confirm every exposed credential on {state.issue.key} (and its linked Confluence pages) has already been revoked and
                replaced at its issuer. This action is recorded in the SHA-256 audit chain.
              </Text>
            </ModalBody>
            <ModalFooter>
              <ButtonGroup label="Confirm bulk rotation">
                <Button appearance="subtle" onClick={() => setConfirmRotateAll(false)}>
                  Cancel
                </Button>
                <Button appearance="warning" isDisabled={busy !== null} onClick={() => void rotateAll()}>
                  {busy === 'rotate-all' ? 'Saving…' : `Mark all ${openCount} rotated`}
                </Button>
              </ButtonGroup>
            </ModalFooter>
          </Modal>
        ) : null}
        {redacting ? (
          <Modal onClose={() => setRedacting(null)} width="small">
            <ModalHeader>
              <ModalTitle appearance="warning">{`Redact ${redacting.ruleName} in Jira?`}</ModalTitle>
            </ModalHeader>
            <ModalBody>
              <Stack space="space.100">
                <Text>
                  {`ShipGate will replace the exposed ${redacting.maskedPreview} inside ${locationLabel(redacting.location.kind)} on ${state.issue.key} with [REDACTED:${redacting.ruleId.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}] while preserving all Jira formatting, tables, and code blocks.`}
                </Text>
                <Text size="small" color="color.text.subtle">
                  This runs with your own Jira edit permission and is recorded in the SHA-256 audit chain so Rovo and coworkers can no longer
                  read the raw secret. Removing text does not revoke the key: the finding stays open until you rotate it at its issuer and
                  click Mark rotated.
                </Text>
              </Stack>
            </ModalBody>
            <ModalFooter>
              <ButtonGroup label="Confirm Jira redaction">
                <Button appearance="subtle" onClick={() => setRedacting(null)}>
                  Cancel
                </Button>
                <Button appearance="warning" isDisabled={busy !== null} onClick={() => void redactInJira()}>
                  {busy === 'redact-jira' ? 'Redacting…' : 'Redact in Jira'}
                </Button>
              </ButtonGroup>
            </ModalFooter>
          </Modal>
        ) : null}
        {dismissing ? (
          <ReasonModal
            title={`Dismiss ${dismissing.ruleName} as false positive?`}
            body="Records this finding as a false positive in the SHA-256 audit chain so it no longer lowers Ship Confidence or blocks transitions."
            confirmLabel="Dismiss finding"
            busyLabel="Dismissing…"
            tone="warning"
            placeholder="e.g. Synthetic unit test fixture"
            busy={busy === 'dismiss'}
            disabled={busy !== null}
            onConfirm={(reason) => void dismiss(reason)}
            onClose={() => setDismissing(null)}
          />
        ) : null}
      </ModalTransition>
    </Stack>
  );
}

const STEP_LOZENGE = {
  passed: { appearance: 'success', label: 'passed' },
  failed: { appearance: 'removed', label: 'failed' },
  'not-checked': { appearance: 'default', label: 'not checked' },
} as const;

function GateCheckModal({ result, onClose }: { result: Inspection; onClose: () => void }) {
  return (
    <Modal onClose={onClose} width="medium">
      <ModalHeader>
        <ModalTitle appearance={result.valid ? undefined : 'warning'}>{result.valid ? 'Gate is valid' : 'This gate would be rejected'}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        <Stack space="space.150">
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Lozenge appearance={result.valid ? 'success' : 'removed'} isBold>
              {result.verdict}
            </Lozenge>
            <Text>{result.message}</Text>
          </Inline>
          <Text color="color.text.subtle">{result.explanation}</Text>
          {result.drift && result.drift.summary.length > 0 ? (
            <SectionMessage appearance="warning" title="What changed since approval">
              <Stack space="space.050">
                {result.drift.summary.map((line) => (
                  <Text key={line}>• {line}</Text>
                ))}
              </Stack>
            </SectionMessage>
          ) : null}
          <DynamicTable
            head={{
              cells: [
                { key: 'check', content: 'Check, in the order ShipGate runs it' },
                { key: 'result', content: 'Result' },
              ],
            }}
            rows={result.steps.map((step) => ({
              key: step.id,
              cells: [
                { key: 'check', content: step.label },
                { key: 'result', content: <Lozenge appearance={STEP_LOZENGE[step.status].appearance}>{STEP_LOZENGE[step.status].label}</Lozenge> },
              ],
            }))}
          />
          {result.gate ? (
            <Text size="small" color="color.text.subtlest">
              {`${scopeLabel(result.gate.scope)} gate ${result.gate.gateId}: ${result.remainingUses ?? 0} use${result.remainingUses === 1 ? '' : 's'} left, ${
                result.gate.lifecycle === 'ACTIVE' ? `expires ${relativeTime(result.gate.expiresAt)}` : result.gate.lifecycle.toLowerCase()
              }.`}
            </Text>
          ) : null}
          <Text size="small" color="color.text.subtlest">
            Checked against the live work item without using the gate. The check is recorded in the audit trail.
          </Text>
        </Stack>
      </ModalBody>
      <ModalFooter>
        <Button appearance="primary" onClick={onClose}>
          Done
        </Button>
      </ModalFooter>
    </Modal>
  );
}

function ReceiptVerifyForm({ busy, onVerify }: { busy: string | null; onVerify: (receipt: string) => void }) {
  const receiptRef = useRef('');
  return (
    <Inline space="space.100" alignBlock="end">
      <Box xcss={receiptField}>
        <Textfield
          id="shipgate-receipt"
          aria-label="Gate receipt"
          placeholder="sg1.…"
          defaultValue=""
          onChange={(e) => {
            receiptRef.current = inputValue(e);
          }}
        />
      </Box>
      <Button
        isDisabled={busy !== null}
        onClick={() => {
          const trimmed = receiptRef.current.trim();
          if (trimmed.length > 0) onVerify(trimmed);
        }}
      >
        {busy === 'check:receipt' ? 'Verifying…' : 'Verify receipt'}
      </Button>
    </Inline>
  );
}

function GatesTab({ state, onChanged }: { state: PanelState; onChanged: () => void }) {
  const { busy, run } = useMutation();
  const [scope, setScope] = useState(SCOPE_OPTIONS[0]!);
  const [ttl, setTtl] = useState(String(state.policy.defaultTtlMinutes));
  const [uses, setUses] = useState(String(state.policy.defaultMaxUses));
  const [receipt, setReceipt] = useState<{ gateId: string; scope: string; receipt: string } | null>(null);
  const [revoking, setRevoking] = useState<Gate | null>(null);
  const [denying, setDenying] = useState<Pending | null>(null);
  const [checked, setChecked] = useState<Inspection | null>(null);

  const blocked = state.assessment.verdict === 'BLOCKED_SECRETS' || state.assessment.verdict === 'BLOCKED_DEPENDENCY';
  const request = { scope: scope.value, ttlMinutes: Number.parseInt(ttl, 10), maxUses: Number.parseInt(uses, 10) };

  const approve = async (pending?: Pending) => {
    const result = await run(
      pending ? `approve:${pending.gateId}` : 'approve-new',
      () => call<ApproveGateResult>('approveGate', pending ? { pendingGateId: pending.gateId } : request),
    );
    if (result) {
      if (result.status === 'AWAITING_SECOND_APPROVER') {
        flag(
          'info',
          `Co-signature recorded (${result.approvalsCount}/${result.requiredApprovals})`,
          result.resetDueToDrift
            ? 'Context changed since the first signature, so quorum restarted at 1/2. A second distinct project admin must co-sign to mint this production gate.'
            : 'A second distinct project administrator must co-sign this production release gate before the HMAC receipt is minted.',
        );
      } else {
        flag('success', 'Release gate approved');
        setReceipt({ gateId: result.gate.gateId, scope: result.gate.scope, receipt: result.receipt });
      }
      onChanged();
    }
  };

  const requestGate = async () => {
    const result = await run('request', () => call('requestGate', request), 'Request sent to project admins');
    if (result) onChanged();
  };

  const revoke = async (reason: string) => {
    if (!revoking) return;
    const result = await run('revoke', () => call('revokeGate', { gateId: revoking.gateId, reason }), 'Gate revoked');
    if (result) {
      setRevoking(null);
      onChanged();
    }
  };

  const deny = async (reason: string) => {
    if (!denying) return;
    const result = await run('deny', () => call('denyGate', { pendingGateId: denying.gateId, reason }), 'Gate request denied');
    if (result) {
      setDenying(null);
      onChanged();
    }
  };

  const inspect = async (id: string, payload: { gateId: string } | { receipt: string }) => {
    const result = await run(id, () => call<Inspection>('verifyReceipt', payload));
    if (result) {
      setChecked(result);
      onChanged();
    }
  };

  const canRevoke = (g: Gate) =>
    g.lifecycle === 'ACTIVE' &&
    (state.canApprove || g.approverAccountId === state.viewerAccountId || g.coApproverAccountId === state.viewerAccountId);

  const gateRows = state.gates.map((g) => ({
    key: g.gateId,
    cells: [
      { key: 'scope', content: scopeLabel(g.scope) },
      {
        key: 'state',
        content:
          g.lifecycle === 'ACTIVE' && !g.check.valid ? (
            <Tooltip content={g.check.message}>
              <Lozenge appearance="moved">{g.check.verdict === 'DRIFT_DETECTED' ? 'drift: re-approve' : g.check.verdict.toLowerCase()}</Lozenge>
            </Tooltip>
          ) : (
            <GateLozenge lifecycle={g.lifecycle} />
          ),
      },
      { key: 'uses', content: `${g.usesConsumed} / ${g.maxUses}` },
      { key: 'expires', content: g.lifecycle === 'ACTIVE' ? relativeTime(g.expiresAt) : '' },
      {
        key: 'approver',
        content: g.coApproverAccountId ? (
          <Inline space="space.050" alignBlock="center" shouldWrap>
            <Person accountId={g.approverAccountId} />
            <Person accountId={g.coApproverAccountId} />
            <Tooltip content="Dual-approver 2-of-2 production quorum satisfied">
              <Lozenge appearance="inprogress">2/2 quorum</Lozenge>
            </Tooltip>
          </Inline>
        ) : (
          <Person accountId={g.approverAccountId} />
        ),
      },
      {
        key: 'action',
        content: (
          <ButtonGroup label="Gate actions">
            <Tooltip content="Verify the signature, expiry, uses and live context without using the gate">
              <Button spacing="compact" isDisabled={busy !== null} onClick={() => void inspect(`check:${g.gateId}`, { gateId: g.gateId })}>
                {busy === `check:${g.gateId}` ? 'Checking…' : 'Check'}
              </Button>
            </Tooltip>
            {canRevoke(g) ? (
              <Button spacing="compact" appearance="danger" isDisabled={busy !== null} onClick={() => setRevoking(g)}>
                Revoke
              </Button>
            ) : null}
          </ButtonGroup>
        ),
      },
    ],
  }));

  const pendingRows = state.pending.map((p) => {
    const needsQuorum = p.requiredApprovals === 2 || (state.policy.requireDualProdApproval && p.scope === 'prod-release');
    const signedCount = p.approvals?.length ?? 0;
    const alreadyCosigned = Boolean(p.approvals?.some((a) => a.accountId === state.viewerAccountId));
    const approveLabel = needsQuorum ? (signedCount >= 1 ? 'Co-sign (2/2)' : 'Co-sign (1/2)') : 'Approve';
    return {
      key: p.gateId,
      cells: [
        { key: 'by', content: <Person accountId={p.requestedBy} /> },
        {
          key: 'scope',
          content: needsQuorum ? (
            <Inline space="space.050" alignBlock="center" shouldWrap>
              <Text>{scopeLabel(p.scope)}</Text>
              <Lozenge appearance="inprogress">{`${signedCount}/2 signed`}</Lozenge>
            </Inline>
          ) : (
            scopeLabel(p.scope)
          ),
        },
        { key: 'terms', content: `${p.ttlMinutes} min, ${p.maxUses} use${p.maxUses === 1 ? '' : 's'}` },
        { key: 'when', content: relativeTime(p.requestedAt) },
        {
          key: 'action',
          content: state.canApprove ? (
            <ButtonGroup label="Gate request actions">
              {alreadyCosigned ? (
                <Tooltip content="You already co-signed (1/2). A second distinct project administrator must complete the 2-of-2 quorum.">
                  <Button spacing="compact" appearance="primary" isDisabled>
                    Awaiting 2nd admin
                  </Button>
                </Tooltip>
              ) : state.policy.requireSeparateApprover && p.requestedBy === state.viewerAccountId ? (
                <Tooltip content="Four-eyes policy is enabled: another project admin must approve a gate you requested">
                  <Button spacing="compact" appearance="primary" isDisabled>
                    {approveLabel}
                  </Button>
                </Tooltip>
              ) : (
                <Button spacing="compact" appearance="primary" isDisabled={busy !== null || blocked} onClick={() => void approve(p)}>
                  {busy === `approve:${p.gateId}` ? 'Saving…' : approveLabel}
                </Button>
              )}
              <Button spacing="compact" isDisabled={busy !== null} onClick={() => setDenying(p)}>
                Deny
              </Button>
            </ButtonGroup>
          ) : (
            <Text color="color.text.subtle">Waiting for an admin</Text>
          ),
        },
      ],
    };
  });

  return (
    <Stack space="space.250">
      {blocked ? (
        <SectionMessage appearance="error" title="Gates are locked">
          <Text>No gate can be approved while the work item is {verdictLabel(state.assessment.verdict).toLowerCase()}.</Text>
        </SectionMessage>
      ) : null}

      {state.pending.length > 0 ? (
        <Stack space="space.100">
          <Heading size="small">Waiting for approval</Heading>
          <DynamicTable
            head={{
              cells: [
                { key: 'by', content: 'Requested by' },
                { key: 'scope', content: 'Scope' },
                { key: 'terms', content: 'Terms' },
                { key: 'when', content: 'Requested' },
                { key: 'action', content: '' },
              ],
            }}
            rows={pendingRows}
          />
        </Stack>
      ) : null}

      <Stack space="space.100">
        <Heading size="small">{state.canApprove ? 'Approve a release gate' : 'Request a release gate'}</Heading>
        <Text color="color.text.subtle">
          A gate is a signed, time-boxed permission that a deploy pipeline or coding agent must verify and use right before it ships.
          It stops working if a new secret or blocker appears.
        </Text>
        <Inline space="space.150" alignBlock="end" shouldWrap>
          <Stack space="space.050">
            <Label labelFor="shipgate-scope">Scope</Label>
            <Select
              inputId="shipgate-scope"
              options={SCOPE_OPTIONS}
              value={scope}
              onChange={(option: (typeof SCOPE_OPTIONS)[number] | null) => option && setScope(option)}
            />
          </Stack>
          <Stack space="space.050">
            <Label labelFor="shipgate-ttl">Valid for (minutes)</Label>
            <Textfield id="shipgate-ttl" type="number" min={5} max={1440} width={120} value={ttl} onChange={(e) => setTtl(inputValue(e))} />
          </Stack>
          <Stack space="space.050">
            <Label labelFor="shipgate-uses">Uses</Label>
            <Textfield id="shipgate-uses" type="number" min={1} max={10} width={80} value={uses} onChange={(e) => setUses(inputValue(e))} />
          </Stack>
          {state.canApprove ? (
            <Button appearance="primary" isDisabled={busy !== null || blocked} onClick={() => void approve()}>
              {busy === 'approve-new' ? 'Approving…' : 'Approve gate'}
            </Button>
          ) : (
            <Button appearance="primary" isDisabled={busy !== null} onClick={() => void requestGate()}>
              {busy === 'request' ? 'Sending…' : 'Request gate'}
            </Button>
          )}
        </Inline>
        <Text color="color.text.subtlest" size="small">
          Defaults come from the project's ShipGate policy.
          {state.policy.requireSeparateApprover
            ? ' Four-eyes policy is on: a separate project admin must approve gates you request or work items assigned to you.'
            : ''}
          {state.policy.requireDualProdApproval
            ? ' Dual-approver quorum (2-of-2) is on for Production release gates.'
            : ''}
          {state.policy.invalidateOnScopeChange
            ? ' Scope-Drift Guard is on: editing description or Fix Versions invalidates active gates.'
            : ''}
        </Text>
      </Stack>

      <Stack space="space.100">
        <Heading size="small">Gates</Heading>
        <DynamicTable
          head={{
            cells: [
              { key: 'scope', content: 'Scope' },
              { key: 'state', content: 'State' },
              { key: 'uses', content: 'Used' },
              { key: 'expires', content: 'Expires' },
              { key: 'approver', content: 'Approved by' },
              { key: 'action', content: '' },
            ],
          }}
          rows={gateRows}
          rowsPerPage={5}
          emptyView={<Text>No gates yet for this work item.</Text>}
        />
      </Stack>

      <Stack space="space.100">
        <Heading size="small">Verify a gate receipt</Heading>
        <Text color="color.text.subtle">
          Paste the signed sg1 receipt a pipeline or agent holds. ShipGate checks its HMAC signature, the stored gate and the live risk
          context, without using the gate.
        </Text>
        <ReceiptVerifyForm busy={busy} onVerify={(value) => void inspect('check:receipt', { receipt: value })} />
      </Stack>

      <ModalTransition>
        {receipt ? (
          <Modal onClose={() => setReceipt(null)} width="medium">
            <ModalHeader>
              <ModalTitle>Gate approved</ModalTitle>
            </ModalHeader>
            <ModalBody>
              <Stack space="space.150">
                <Text>
                  Gate <Code>{receipt.gateId}</Code> is active. Agents in Rovo or over MCP can use it with the work item key and gate id.
                  Pipelines that are not connected to Atlassian can use this signed receipt instead:
                </Text>
                <CodeBlock text={receipt.receipt} language="text" shouldWrapLongLines />
                <Stack space="space.050">
                  <Text size="small" weight="bold">
                    Quick handoff (CI / offline check)
                  </Text>
                  <CodeBlock
                    text={`node tools/inspect-receipt.mjs --issue ${state.issue.key} --scope ${receipt.scope} "${receipt.receipt}"`}
                    language="bash"
                    shouldWrapLongLines
                  />
                </Stack>
                <Text color="color.text.subtle" size="small">
                  The receipt is a capability for this gate only: it cannot read data, and revoking the gate or any new secret or blocker
                  invalidates it. It is not shown again.
                </Text>
              </Stack>
            </ModalBody>
            <ModalFooter>
              <Button appearance="primary" onClick={() => setReceipt(null)}>
                Done
              </Button>
            </ModalFooter>
          </Modal>
        ) : null}
        {revoking ? (
          <ReasonModal
            title={`Revoke ${scopeLabel(revoking.scope).toLowerCase()} gate?`}
            body="Every later check of this gate fails immediately. This cannot be undone; approve a new gate to ship again."
            confirmLabel="Revoke gate"
            busyLabel="Revoking…"
            busy={busy === 'revoke'}
            disabled={busy !== null}
            onConfirm={(reason) => void revoke(reason)}
            onClose={() => setRevoking(null)}
          />
        ) : null}
        {denying ? (
          <ReasonModal
            title={`Deny ${scopeLabel(denying.scope).toLowerCase()} request?`}
            body="The request is removed and can no longer be approved. The requester, person or agent, has to ask again."
            confirmLabel="Deny request"
            busyLabel="Denying…"
            busy={busy === 'deny'}
            disabled={busy !== null}
            onConfirm={(reason) => void deny(reason)}
            onClose={() => setDenying(null)}
          />
        ) : null}
        {checked ? <GateCheckModal result={checked} onClose={() => setChecked(null)} /> : null}
      </ModalTransition>
    </Stack>
  );
}

function ContextTab({ state }: { state: PanelState }) {
  const { assessment } = state;
  const twg =
    assessment.twgStatus === 'ok'
      ? 'Teamwork Graph: connected'
      : assessment.twgStatus === 'empty'
        ? 'Teamwork Graph: no extra context yet'
        : 'Teamwork Graph: unavailable, using Jira and Confluence data';
  const twgDocs = state.docs.filter((d) => d.source === 'twg' || d.source === 'twg+rest').length;

  return (
    <Stack space="space.250">
      <Box xcss={scoreCard}>
        <Stack space="space.100">
          <Inline spread="space-between" alignBlock="center" shouldWrap>
            <Heading size="small">Context provenance</Heading>
            <Lozenge appearance={assessment.twgStatus === 'ok' ? 'success' : 'default'} isBold>
              {twg}
            </Lozenge>
          </Inline>
          <Inline space="space.075" shouldWrap>
            <Lozenge appearance="inprogress">{`Jira REST · ${state.issue.key}`}</Lozenge>
            <Lozenge appearance={state.docs.length > 0 ? 'success' : 'default'}>
              {`Confluence · ${state.docs.length} doc${state.docs.length === 1 ? '' : 's'}${twgDocs > 0 ? ' (TWG)' : ''}`}
            </Lozenge>
            <Lozenge appearance={state.pullRequests.length > 0 ? 'success' : 'default'}>
              {`TWG Pull requests · ${state.pullRequests.length}`}
            </Lozenge>
            {state.ownerWorkload ? (
              <Lozenge appearance="success">
                {`TWG Owner load · ${state.ownerWorkload.assignedWorkItems}${state.ownerWorkload.hasMore ? '+' : ''} assigned`}
              </Lozenge>
            ) : null}
          </Inline>
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Text size="small" color="color.text.subtlest">
              Context digest (bound to HMAC release gates):
            </Text>
            <Code>{assessment.contextHash.slice(0, 16)}</Code>
            {state.policy.invalidateOnScopeChange && state.scopeBinding ? (
              <Tooltip content={`Bound to description digest ${state.scopeBinding.descriptionDigest} and Fix Versions [${state.scopeBinding.fixVersions.join(', ') || 'none'}]`}>
                <Lozenge appearance="inprogress">Scope-Drift Guard · active</Lozenge>
              </Tooltip>
            ) : null}
          </Inline>
        </Stack>
      </Box>

      <Stack space="space.100">
        <Heading size="small">How the score was built</Heading>
        <DynamicTable
          head={{
            cells: [
              { key: 'factor', content: 'Factor' },
              { key: 'delta', content: 'Impact' },
              { key: 'detail', content: 'Detail' },
            ],
          }}
          rows={assessment.factors.map((f) => ({
            key: f.id,
            cells: [
              { key: 'factor', content: f.label },
              { key: 'delta', content: <Lozenge appearance="removed">{String(f.delta)}</Lozenge> },
              { key: 'detail', content: f.detail },
            ],
          }))}
          emptyView={<Text>Nothing lowered the score.</Text>}
        />
      </Stack>

      <Stack space="space.100">
        <Inline spread="space-between" alignBlock="center">
          <Heading size="small">Linked runbooks and docs</Heading>
          <Lozenge appearance={assessment.twgStatus === 'ok' ? 'success' : 'default'}>{twg}</Lozenge>
        </Inline>
        <DynamicTable
          head={{
            cells: [
              { key: 'page', content: 'Page' },
              { key: 'owners', content: 'Owners' },
              { key: 'source', content: 'Signal source' },
              { key: 'updated', content: 'Last updated' },
              { key: 'secrets', content: 'Open secrets' },
            ],
          }}
          rows={state.docs.map((d) => ({
            key: d.pageId,
            cells: [
              { key: 'page', content: d.url ? <Link href={d.url} openNewTab>{d.title || d.pageId}</Link> : d.title || d.pageId },
              {
                key: 'owners',
                content:
                  d.owners.length > 0 ? (
                    <Inline space="space.050" shouldWrap>
                      {d.owners.slice(0, 3).map((id) => (
                        <User key={id} accountId={id} />
                      ))}
                    </Inline>
                  ) : (
                    <Lozenge appearance="moved">no owner</Lozenge>
                  ),
              },
              {
                key: 'source',
                content:
                  d.source === 'twg+rest' ? (
                    <Lozenge appearance="success">Teamwork Graph + REST</Lozenge>
                  ) : d.source === 'twg' ? (
                    <Lozenge appearance="success">Teamwork Graph</Lozenge>
                  ) : (
                    <Lozenge appearance="default">Confluence REST</Lozenge>
                  ),
              },
              { key: 'updated', content: d.accessible ? formatDate(d.lastUpdated) : 'no access' },
              { key: 'secrets', content: String(d.openFindings) },
            ],
          }))}
          emptyView={<Text>No Confluence page is linked. Link the runbook or ADR for this change.</Text>}
        />
      </Stack>

      <Text color="color.text.subtle">
        {state.pullRequests.length === 0
          ? 'No linked pull requests found.'
          : `${state.pullRequests.length} linked pull request${state.pullRequests.length === 1 ? '' : 's'} found through Teamwork Graph.`}
      </Text>
    </Stack>
  );
}

function SanitizeCommentForm({
  issueKey,
  initialText,
  busy,
  onPostClean,
  onPreview,
  onLoadSample,
}: {
  issueKey: string;
  initialText: string;
  busy: string | null;
  onPostClean: (text: string) => void;
  onPreview: (text: string) => void;
  onLoadSample: () => void;
}) {
  const textRef = useRef(initialText);
  return (
    <Stack space="space.075">
      <Label labelFor="shipgate-issue-sanitize-input">Draft comment</Label>
      <TextArea
        id="shipgate-issue-sanitize-input"
        isMonospaced
        minimumRows={5}
        resize="vertical"
        spellCheck={false}
        placeholder="Paste a deployment log or stack trace to scrub before commenting…"
        defaultValue={initialText}
        onChange={(e) => {
          textRef.current = inputValue(e);
        }}
      />
      <ButtonGroup label="Sanitize comment actions">
        <Button
          appearance="primary"
          isDisabled={busy !== null}
          onClick={() => {
            if (textRef.current.trim().length > 0) onPostClean(textRef.current);
          }}
        >
          {busy === 'post-clean' ? 'Posting clean comment…' : `Post clean comment to ${issueKey}`}
        </Button>
        <Button
          isDisabled={busy !== null}
          onClick={() => {
            if (textRef.current.trim().length > 0) onPreview(textRef.current);
          }}
        >
          {busy === 'preview-sanitize' ? 'Scrubbing…' : 'Preview redacted'}
        </Button>
        <Button appearance="subtle" isDisabled={busy !== null} onClick={onLoadSample}>
          {busy === 'sample' ? 'Loading…' : 'Load synthetic sample'}
        </Button>
      </ButtonGroup>
    </Stack>
  );
}

function SanitizeCommentTab({ issueKey, onPosted }: { issueKey: string; onPosted: () => void }) {
  const { busy, run } = useMutation();
  const [seed, setSeed] = useState({ epoch: 0, text: '' });
  const [preview, setPreview] = useState<SanitizeResult | null>(null);

  const previewRedacted = async (text: string) => {
    const out = await run('preview-sanitize', () => call<SanitizeResult>('sanitizeDraft', { text }));
    if (out) setPreview(out);
  };

  const loadSample = async () => {
    const out = await run('sample', () => call<{ sample: string }>('getSanitizeSample'));
    if (out) {
      setSeed((prev) => ({ epoch: prev.epoch + 1, text: out.sample }));
      setPreview(null);
    }
  };

  const postClean = async (text: string) => {
    const out = await run('post-clean', () =>
      call<{ posted: boolean; findingsScrubbed: number; totalOccurrences: number }>('postSanitizedComment', { text }),
    );
    if (!out) return;
    flag(
      'success',
      'Clean comment posted',
      out.totalOccurrences > 0
        ? `Scrubbed ${out.totalOccurrences} secret occurrence${out.totalOccurrences === 1 ? '' : 's'} in memory before posting to ${issueKey}.`
        : `Posted to ${issueKey} with zero secrets detected.`,
    );
    setSeed((prev) => ({ epoch: prev.epoch + 1, text: '' }));
    setPreview(null);
    onPosted();
  };

  return (
    <Stack space="space.150">
      <SectionMessage appearance="information" title="Scrub & post safely to this work item">
        <Text>
          Paste deployment logs, stack traces, or .env blocks here. ShipGate redacts every secret in memory and posts only the clean
          comment as you, so raw credentials never touch Jira or edit history.
        </Text>
      </SectionMessage>
      <SanitizeCommentForm
        key={seed.epoch}
        issueKey={issueKey}
        initialText={seed.text}
        busy={busy}
        onPostClean={(text) => void postClean(text)}
        onPreview={(text) => void previewRedacted(text)}
        onLoadSample={() => void loadSample()}
      />
      {preview ? (
        <Stack space="space.100">
          {preview.findingsCount === 0 ? (
            <SectionMessage appearance="success" title="No secrets detected">
              <Text>{`Checked ${preview.scannedChars} characters across all ${DETECTOR_COUNT} detectors. Safe to post as-is.`}</Text>
            </SectionMessage>
          ) : (
            <SectionMessage
              appearance="warning"
              title={`Will scrub ${preview.totalOccurrences} secret occurrence${preview.totalOccurrences === 1 ? '' : 's'} (${preview.findingsCount} distinct)`}
            >
              <Text>Only the redacted comment below will be posted to Jira.</Text>
            </SectionMessage>
          )}
          <CodeBlock language="text" text={preview.sanitizedText} shouldWrapLongLines />
        </Stack>
      ) : null}
    </Stack>
  );
}

function IssuePanel() {
  const { data, error, loading, reload } = useResolverData<PanelState>('getIssueState');
  const { busy, run } = useMutation();
  const [attestation, setAttestation] = useState<ReleaseAttestation | null>(null);
  useIssueSync('panel', () => void reload());
  if (!data) return loading ? <Loading label="Scanning this work item…" /> : <LoadError message={error ?? 'No data'} />;

  const openCount = data.findings.filter((f) => f.status === 'OPEN').length;
  const activeGates = data.gates.filter((g) => g.lifecycle === 'ACTIVE' && g.check.valid).length;
  const driftedGates = data.gates.filter((g) => g.lifecycle === 'ACTIVE' && !g.check.valid).length;
  const refresh = () => {
    emitIssueUpdated(data.issue.key, 'panel');
    void reload();
  };

  const exportAttestation = async () => {
    const result = await run('attest', () => call<ReleaseAttestation>('getIssueAttestation'));
    if (result) setAttestation(result);
  };

  return (
    <Stack space="space.200">
      <ScoreSummary state={data} />
      {data.promptInjectionWarnings && data.promptInjectionWarnings.length > 0 ? (
        <SectionMessage appearance="warning" title="Indirect prompt-injection signal detected">
          <Stack space="space.050">
            <Text size="small">
              Untrusted text in this work item, its comments, custom fields, or linked Confluence docs contains patterns often used to hijack
              AI coding agents or exfiltrate secrets:
            </Text>
            {data.promptInjectionWarnings.map((warning) => (
              <Text key={warning} size="small">
                • {warning}
              </Text>
            ))}
            <Text size="small" color="color.text.subtle">
              ShipGate surfaces these warnings to both reviewers and MCP/Rovo agents; gate approval remains structurally excluded from MCP.
            </Text>
          </Stack>
        </SectionMessage>
      ) : null}
      <Inline spread="space-between" alignBlock="center" shouldWrap>
        <Text color="color.text.subtlest" size="small">
          Checked {relativeTime(data.evaluatedAt)}
        </Text>
        <ButtonGroup label="Panel actions">
          <Tooltip content="Generate a copy-ready Markdown and JSON release attestation for PRs, Confluence, or audits">
            <Button appearance="subtle" spacing="compact" isDisabled={busy !== null} onClick={() => void exportAttestation()}>
              {busy === 'attest' ? 'Building…' : 'Export attestation'}
            </Button>
          </Tooltip>
          <Button appearance="subtle" spacing="compact" iconBefore="refresh" isDisabled={loading} onClick={refresh}>
            {loading ? 'Rescanning…' : 'Rescan'}
          </Button>
        </ButtonGroup>
      </Inline>
      {error ? <LoadError message={error} /> : null}
      <Tabs id="shipgate-issue-tabs">
        <TabList>
          <Tab>{`Secrets (${openCount} open)`}</Tab>
          <Tab>{`Release gates (${activeGates} active${driftedGates > 0 ? `, ${driftedGates} drifted` : ''}, ${data.pending.length} waiting)`}</Tab>
          <Tab>Sanitize &amp; comment</Tab>
          <Tab>Why this score</Tab>
        </TabList>
        <TabPanel>
          <Box paddingBlock="space.150">
            <SecretsTab state={data} onChanged={refresh} />
          </Box>
        </TabPanel>
        <TabPanel>
          <Box paddingBlock="space.150">
            <GatesTab state={data} onChanged={refresh} />
          </Box>
        </TabPanel>
        <TabPanel>
          <Box paddingBlock="space.150">
            <SanitizeCommentTab issueKey={data.issue.key} onPosted={refresh} />
          </Box>
        </TabPanel>
        <TabPanel>
          <Box paddingBlock="space.150">
            <ContextTab state={data} />
          </Box>
        </TabPanel>
      </Tabs>
      <ModalTransition>
        {attestation ? (
          <AttestationModal
            title={`Release attestation: ${data.issue.key}`}
            subtitle="Copy into a pull request description, Confluence release page, or SOC2 / ISO 27001 change record."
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
    <IssuePanel />
  </React.StrictMode>,
);
