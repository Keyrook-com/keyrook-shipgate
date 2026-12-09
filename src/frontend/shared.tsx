/**
 * Helpers shared by the three UI Kit surfaces (Jira issue panel, Jira project
 * page, Confluence byline). Only types and pure constants are imported from
 * the backend, so no server code ends up in the frontend bundle.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { events, invoke, showFlag } from '@forge/bridge';
import {
  Box,
  Button,
  ButtonGroup,
  CodeBlock,
  ErrorMessage,
  Form,
  Label,
  List,
  ListItem,
  Lozenge,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalTitle,
  SectionMessage,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  Textfield,
  Tooltip,
  User,
  useForm,
} from '@forge/react';
import type { ReleaseAttestation } from '../core/attestation';
import type { Verdict } from '../core/context-engine';
import type { Severity } from '../core/detectors';
import { ROTATE_STEP, type StoredFinding } from '../core/findings';
import { LICENSE_INACTIVE_MESSAGE } from '../core/license';
import { AUTOMATED_ACTORS, ERASED_ACCOUNT } from '../core/personal-data';
import { formatDurationCompact, type GateLifecycle } from '../core/project-summary';
export { formatDurationCompact };

export type IssueSyncSource = 'panel' | 'context';
const ISSUE_SYNC_EVENT = 'shipgate:issue-updated';

/** Notifies sibling ShipGate UI modules on the same Jira issue page to refresh in real time. */
export function emitIssueUpdated(issueKey: string, source: IssueSyncSource): void {
  try {
    void events.emit(ISSUE_SYNC_EVENT, { issueKey, source });
  } catch {
    // Ignore when bridge event bus is unavailable.
  }
}

/** Subscribes to live mutations from sibling ShipGate modules without echoing our own updates. */
export function useIssueSync(selfSource: IssueSyncSource, onUpdate: () => void): void {
  const callbackRef = useRef(onUpdate);
  callbackRef.current = onUpdate;
  useEffect(() => {
    let active = true;
    let unsubscribe: (() => void) | undefined;
    try {
      void events
        .on(ISSUE_SYNC_EVENT, (payload?: { issueKey?: string; source?: IssueSyncSource }) => {
          if (!active || payload?.source === selfSource) return;
          callbackRef.current();
        })
        .then((sub) => {
          if (!active) {
            sub?.unsubscribe();
          } else {
            unsubscribe = () => sub?.unsubscribe();
          }
        })
        .catch(() => undefined);
    } catch {
      // Ignore when bridge event bus is unavailable.
    }
    return () => {
      active = false;
      unsubscribe?.();
    };
  }, [selfSource]);
}
import type { LocationKind } from '../core/secret-scanner';

type ResolverResult<T> = { ok: true; data: T } | { ok: false; error?: string; message?: string };

export class ResolverError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

/** Calls a resolver and unwraps the `{ ok, data }` envelope. */
export async function call<T>(name: string, payload: Record<string, unknown> = {}): Promise<T> {
  const result = (await invoke(name, payload)) as ResolverResult<T> | undefined;
  if (!result) throw new ResolverError('INTERNAL', 'ShipGate did not answer; try again shortly');
  if (!result.ok) throw new ResolverError(result.error ?? 'INTERNAL', result.message ?? 'ShipGate hit an unexpected error');
  return result.data;
}

export const messageOf = (error: unknown) =>
  error instanceof Error && error.message ? error.message : 'Something went wrong; try again shortly';

/** Loads resolver data on mount; `reload` keeps the last good data visible while refreshing. */
export function useResolverData<T>(name: string) {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      setData(await call<T>(name));
      setError(undefined);
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setLoading(false);
    }
  }, [name]);
  useEffect(() => {
    void reload();
  }, [reload]);
  return { data, error, loading, reload };
}

let flagCounter = 0;
export function flag(type: 'success' | 'error' | 'info' | 'warning', title: string, description?: string) {
  flagCounter += 1;
  showFlag({ id: `shipgate-${flagCounter}`, type, title, ...(description ? { description } : {}), isAutoDismiss: true });
}

/**
 * Runs one mutation at a time and remembers which control started it, so
 * only that button shows a spinner. Errors become flags, never thrown.
 */
export function useMutation() {
  const [busy, setBusy] = useState<string | null>(null);
  const running = useRef(false);
  const run = useCallback(async <T,>(id: string, work: () => Promise<T>, success?: string): Promise<T | undefined> => {
    if (running.current) return undefined;
    running.current = true;
    setBusy(id);
    try {
      const result = await work();
      if (success) flag('success', success);
      return result;
    } catch (e) {
      flag('error', 'ShipGate', messageOf(e));
      return undefined;
    } finally {
      running.current = false;
      setBusy(null);
    }
  }, []);
  return { busy, run };
}

// ───────────────────────────── Formatting ─────────────────────────────

export function relativeTime(at: number, now = Date.now()): string {
  const diff = at - now;
  const abs = Math.abs(diff);
  const units: Array<[number, string]> = [
    [86_400_000, 'day'],
    [3_600_000, 'hour'],
    [60_000, 'minute'],
  ];
  for (const [size, unit] of units) {
    if (abs >= size) {
      const n = Math.round(abs / size);
      const label = `${n} ${unit}${n === 1 ? '' : 's'}`;
      return diff < 0 ? `${label} ago` : `in ${label}`;
    }
  }
  return diff < 0 ? 'just now' : 'in under a minute';
}

export const formatDate = (iso: string | undefined) => (iso ? new Date(iso).toISOString().slice(0, 10) : 'unknown');
export const escapeJqlString = (value: string) => value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');

const VERDICT_LABEL: Record<Verdict, string> = {
  SHIP_READY: 'Ship ready',
  NEEDS_SIGNOFF: 'Needs sign-off',
  BLOCKED_SECRETS: 'Blocked: leaked secrets',
  BLOCKED_DEPENDENCY: 'Blocked: dependency',
};
export const verdictLabel = (verdict: Verdict) => VERDICT_LABEL[verdict];

export const verdictMessageAppearance = (verdict: Verdict) =>
  verdict === 'SHIP_READY' ? 'success' : verdict === 'NEEDS_SIGNOFF' ? 'warning' : 'error';

export function VerdictLozenge({ verdict }: { verdict: Verdict }) {
  const appearance = verdict === 'SHIP_READY' ? 'success' : verdict === 'NEEDS_SIGNOFF' ? 'moved' : 'removed';
  return (
    <Lozenge appearance={appearance} isBold>
      {verdictLabel(verdict)}
    </Lozenge>
  );
}

export function SeverityLozenge({ severity }: { severity: Severity }) {
  if (severity === 'CRITICAL') return <Lozenge appearance="removed" isBold>Critical</Lozenge>;
  if (severity === 'HIGH') return <Lozenge appearance="removed">High</Lozenge>;
  return <Lozenge appearance="moved">Medium</Lozenge>;
}

export function GateLozenge({ lifecycle }: { lifecycle: GateLifecycle }) {
  const appearance = lifecycle === 'ACTIVE' ? 'success' : lifecycle === 'REVOKED' ? 'removed' : 'default';
  return <Lozenge appearance={appearance}>{lifecycle.toLowerCase()}</Lozenge>;
}

export function FindingStatus({ finding }: { finding: Pick<StoredFinding, 'status' | 'presentInText' | 'dismissReason'> }) {
  if (finding.status === 'ROTATED') return <Lozenge appearance="success">Rotated</Lozenge>;
  if (finding.status === 'DISMISSED') {
    const badge = <Lozenge appearance="default">Dismissed</Lozenge>;
    return finding.dismissReason ? <Tooltip content={`False positive: ${finding.dismissReason}`}>{badge}</Tooltip> : badge;
  }
  if (!finding.presentInText) return <Lozenge appearance="moved">Removed, not rotated</Lozenge>;
  return <Lozenge appearance="removed">Exposed</Lozenge>;
}

const LOCATION_LABEL: Record<LocationKind, string> = {
  'jira-summary': 'Summary',
  'jira-description': 'Description',
  'jira-comment': 'Comment',
  'jira-custom-field': 'Custom field',
  'confluence-page': 'Confluence page',
  text: 'Text',
};
export const locationLabel = (kind: LocationKind) => LOCATION_LABEL[kind] ?? kind;

export const SCOPE_OPTIONS = [
  { label: 'Staging deploy', value: 'staging-deploy' },
  { label: 'Production release', value: 'prod-release' },
  { label: 'Merge AI-authored pull request', value: 'agent-pr-merge' },
];
export const scopeLabel = (scope: string) => SCOPE_OPTIONS.find((o) => o.value === scope)?.label ?? scope;

// ───────────────────────────── Layout bits ─────────────────────────────

export function Loading({ label }: { label: string }) {
  return (
    <Stack space="space.100" alignInline="center">
      <Spinner size="medium" label={label} />
      <Text color="color.text.subtle">{label}</Text>
    </Stack>
  );
}

export function LoadError({ message }: { message: string }) {
  const isLicense = message === LICENSE_INACTIVE_MESSAGE || /Marketplace license is inactive/i.test(message);
  return (
    <SectionMessage
      appearance={isLicense ? 'warning' : 'error'}
      title={isLicense ? 'Marketplace license inactive' : 'ShipGate could not load'}
    >
      <Text>{message}</Text>
    </SectionMessage>
  );
}

export const MASKED_NOTE = 'Values are masked. ShipGate stores only keyed fingerprints and never shows or keeps a raw secret.';

/** Kept in sync with DETECTORS.length (verified by unit tests so backend regexes are not bundled into UI Kit). */
export const DETECTOR_COUNT = 54;

export const inputValue = (event: unknown) => String((event as { target?: { value?: unknown } })?.target?.value ?? '');

type RemediationFinding = Pick<StoredFinding, 'ruleId' | 'ruleName' | 'remediation' | 'status'>;

/** One rotation step per detector that has an open finding, so the table above stays compact. */
export function RotationSteps({ findings }: { findings: readonly RemediationFinding[] }) {
  const byRule = new Map<string, RemediationFinding>();
  for (const f of findings) if (f.status === 'OPEN' && f.remediation && !byRule.has(f.ruleId)) byRule.set(f.ruleId, f);
  if (byRule.size === 0) return null;
  return (
    <SectionMessage appearance="information" title="How to rotate">
      <Stack space="space.100">
        <List type="unordered">
          {[...byRule.values()].map((f) => (
            <ListItem key={f.ruleId}>
              <Text>
                <Text weight="bold">{f.ruleName}:</Text> {f.remediation}
              </Text>
            </ListItem>
          ))}
        </List>
        <Text color="color.text.subtle" size="small">
          {ROTATE_STEP}
        </Text>
      </Stack>
    </SectionMessage>
  );
}

/** Confirmation with a required reason that goes into the audit trail (revoke a gate, deny a request, dismiss a finding). Uses uncontrolled useForm so UI Kit 2 never drops fast keystrokes across the bridge. */
export function ReasonModal(props: {
  title: string;
  body: string;
  confirmLabel: string;
  busyLabel: string;
  busy: boolean;
  disabled: boolean;
  tone?: 'danger' | 'warning';
  placeholder?: string;
  onConfirm: (reason: string) => void;
  onClose: () => void;
}) {
  const { handleSubmit, register, getFieldId, formState } = useForm<{ reason: string }>({ defaultValues: { reason: '' } });
  const tone = props.tone ?? 'danger';
  const submit = handleSubmit((values) => {
    const trimmed = String(values.reason ?? '').trim();
    if (trimmed.length > 0) props.onConfirm(trimmed);
  });
  return (
    <Modal onClose={props.onClose} width="small">
      <Form onSubmit={submit}>
        <ModalHeader>
          <ModalTitle appearance={tone}>{props.title}</ModalTitle>
        </ModalHeader>
        <ModalBody>
          <Stack space="space.100">
            <Text>{props.body}</Text>
            <Label labelFor={getFieldId('reason')}>Reason (kept in the audit trail)</Label>
            <Textfield
              {...register('reason', {
                required: 'Enter a short reason for the audit trail',
                maxLength: { value: 200, message: 'Keep the reason under 200 characters' },
                validate: (v) => String(v ?? '').trim().length > 0 || 'Enter a short reason for the audit trail',
              })}
              maxLength={200}
              placeholder={props.placeholder}
            />
            {formState.errors.reason?.message ? <ErrorMessage>{String(formState.errors.reason.message)}</ErrorMessage> : null}
          </Stack>
        </ModalBody>
        <ModalFooter>
          <ButtonGroup label={props.title}>
            <Button appearance="subtle" onClick={props.onClose}>
              Cancel
            </Button>
            <Button appearance={tone} type="submit" isDisabled={props.disabled}>
              {props.busy ? props.busyLabel : props.confirmLabel}
            </Button>
          </ButtonGroup>
        </ModalFooter>
      </Form>
    </Modal>
  );
}

/** An account ID as stored by ShipGate: a person, the app itself, or an erased closed account. */
export function Person({ accountId }: { accountId: string | undefined }) {
  if (!accountId) return <Text>-</Text>;
  if (accountId === ERASED_ACCOUNT) return <Text color="color.text.subtle">Closed account</Text>;
  if (AUTOMATED_ACTORS.has(accountId)) return <Text>ShipGate automation</Text>;
  return <User accountId={accountId} />;
}

/** Displays a copy-ready Markdown + JSON attestation generated from live Jira/Forge state. */
export function AttestationModal(props: {
  title: string;
  subtitle: string;
  attestation: ReleaseAttestation;
  onClose: () => void;
}) {
  return (
    <Modal onClose={props.onClose} width="large">
      <ModalHeader>
        <ModalTitle>{props.title}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        <Stack space="space.150">
          <Text color="color.text.subtle">{props.subtitle}</Text>
          <Tabs id="shipgate-attestation-tabs">
            <TabList>
              <Tab>Markdown (PR / Confluence)</Tab>
              <Tab>JSON (Compliance / CI)</Tab>
              {props.attestation.csv ? <Tab>Audit log (CSV)</Tab> : null}
            </TabList>
            <TabPanel>
              <Box paddingBlock="space.100">
                <CodeBlock language="markdown" text={props.attestation.markdown} shouldWrapLongLines />
              </Box>
            </TabPanel>
            <TabPanel>
              <Box paddingBlock="space.100">
                <CodeBlock language="json" text={props.attestation.json} shouldWrapLongLines />
              </Box>
            </TabPanel>
            {props.attestation.csv ? (
              <TabPanel>
                <Box paddingBlock="space.100">
                  <CodeBlock language="text" text={props.attestation.csv} shouldWrapLongLines />
                </Box>
              </TabPanel>
            ) : null}
          </Tabs>
          <Text size="small" color="color.text.subtlest">
            {`Generated ${props.attestation.generatedAt}. Contains only masked previews and SHA-256 chain hashes, never raw secrets.`}
          </Text>
        </Stack>
      </ModalBody>
      <ModalFooter>
        <Button appearance="primary" onClick={props.onClose}>
          Done
        </Button>
      </ModalFooter>
    </Modal>
  );
}
