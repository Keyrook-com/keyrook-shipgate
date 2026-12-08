/**
 * Confluence native macro (`macro`, UI Kit 2): embeds a live ShipGate Release
 * Readiness & Attestation Card for any Jira work item directly inside a
 * Confluence runbook, release notes page, or change request.
 */
import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  Code,
  Heading,
  HelperMessage,
  Inline,
  Label,
  Link,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Stack,
  Text,
  Textfield,
  useConfig,
  xcss,
} from '@forge/react';
import type { confluenceMacroState } from '../services/shipgate';
import { LoadError, Loading, Person, VerdictLozenge, call, messageOf, relativeTime, scopeLabel } from './shared';

type MacroState = Awaited<ReturnType<typeof confluenceMacroState>>;
interface MacroConfigValues {
  issueKey?: string;
}

const cardStyle = xcss({
  padding: 'space.200',
  borderRadius: 'border.radius',
  backgroundColor: 'color.background.neutral.subtle',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
});

function MacroConfig() {
  const config = useConfig() as MacroConfigValues | undefined;
  return (
    <Stack space="space.100">
      <Label labelFor="shipgate-macro-issue-key">Jira work item key</Label>
      <Textfield
        id="shipgate-macro-issue-key"
        name="issueKey"
        defaultValue={config?.issueKey ?? ''}
        placeholder="e.g. PLAT-33510"
      />
      <HelperMessage>
        Enter the Jira work item key (for example PLAT-33510) to embed live Ship Confidence, open secret counts, active release gate
        status, Teamwork Graph provenance, and SHA-256 audit chain status on this page.
      </HelperMessage>
    </Stack>
  );
}

function ReleaseMacro() {
  const config = useConfig() as MacroConfigValues | undefined;
  const issueKey = typeof config?.issueKey === 'string' ? config.issueKey.trim().toUpperCase() : '';
  const [data, setData] = useState<MacroState | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!issueKey) return;
    setLoading(true);
    try {
      const next = await call<MacroState>('getMacroState', { issueKey });
      setData(next);
      setError(null);
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setLoading(false);
    }
  }, [issueKey]);

  useEffect(() => {
    if (!issueKey) {
      setData(null);
      setError(null);
      setLoading(false);
      return;
    }
    void load();
  }, [issueKey, load]);

  if (!issueKey) {
    return (
      <SectionMessage appearance="information" title="Configure ShipGate: Release Readiness">
        <Text>
          Edit this macro and enter a Jira work item key (for example PLAT-33510) to display live release readiness, secret hygiene,
          active release gate status, and SHA-256 audit verification directly inside this Confluence page.
        </Text>
      </SectionMessage>
    );
  }

  if (!data) {
    return loading ? <Loading label={`Checking ${issueKey} release readiness…`} /> : <LoadError message={error ?? `Could not load ${issueKey}`} />;
  }

  return (
    <Box xcss={cardStyle}>
      <Stack space="space.150">
        <Inline spread="space-between" alignBlock="center" shouldWrap>
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Heading size="small">Keyrook ShipGate</Heading>
            <Link href={`/browse/${data.issueKey}`} openNewTab>
              {data.issueKey}
            </Link>
            <Lozenge appearance="default">{data.status}</Lozenge>
            <VerdictLozenge verdict={data.verdict} />
          </Inline>
          <Button appearance="subtle" spacing="compact" iconBefore="refresh" isDisabled={loading} onClick={() => void load()}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </Button>
        </Inline>

        {data.summary ? <Text weight="medium">{data.summary}</Text> : null}

        <Inline spread="space-between" alignBlock="baseline" shouldWrap>
          <Inline space="space.075" alignBlock="baseline">
            <Heading size="medium">{String(data.score)}</Heading>
            <Text size="small" color="color.text.subtle">{`/ 100 Ship Confidence (policy minimum ${data.minShipScore})`}</Text>
          </Inline>
          <Lozenge appearance={data.auditChainOk ? 'success' : 'removed'} isBold>
            {data.auditChainOk ? `SHA-256 audit verified (${data.auditCount})` : 'Audit chain broken'}
          </Lozenge>
        </Inline>

        <ProgressBar
          value={data.score / 100}
          appearance={data.verdict === 'SHIP_READY' ? 'success' : 'default'}
          ariaLabel={`Ship Confidence ${data.score} out of 100`}
        />

        <Inline space="space.075" shouldWrap>
          <Lozenge appearance={data.blockingSecrets > 0 ? 'removed' : data.openSecrets > 0 ? 'moved' : 'success'}>
            {`${data.openSecrets} open secret${data.openSecrets === 1 ? '' : 's'}`}
          </Lozenge>
          <Lozenge appearance={data.activeGates > 0 ? 'success' : data.pendingGates > 0 ? 'inprogress' : 'default'}>
            {data.activeGate
              ? `${scopeLabel(data.activeGate.scope)}: ${data.activeGate.remainingUses} use${data.activeGate.remainingUses === 1 ? '' : 's'} left, expires ${relativeTime(data.activeGate.expiresAt)}`
              : data.pendingGates > 0
                ? `${data.pendingGates} gate waiting for approval`
                : 'No active release gate'}
          </Lozenge>
          {data.unresolvedBlockers > 0 ? (
            <Lozenge appearance="removed">{`${data.unresolvedBlockers} unresolved blocker${data.unresolvedBlockers === 1 ? '' : 's'}`}</Lozenge>
          ) : null}
          {data.twgStatus === 'ok' ? <Lozenge appearance="success">Teamwork Graph: connected</Lozenge> : null}
        </Inline>

        {data.activeGate ? (
          <Inline space="space.075" alignBlock="center" shouldWrap>
            <Text size="small" color="color.text.subtle">
              Approved by
            </Text>
            <Person accountId={data.activeGate.approverAccountId} />
          </Inline>
        ) : null}

        {data.reasons[0] ? (
          <Text size="small" color="color.text.subtle">
            {data.reasons[0]}
          </Text>
        ) : null}

        {error ? <LoadError message={error} /> : null}

        <Inline space="space.150" alignBlock="center" shouldWrap>
          <Text size="small" color="color.text.subtlest">
            {`Context `}
          </Text>
          <Code>{data.contextHash}</Code>
          {data.auditHeadHash ? (
            <>
              <Text size="small" color="color.text.subtlest">
                Audit head
              </Text>
              <Code>{data.auditHeadHash}</Code>
            </>
          ) : null}
          <Text size="small" color="color.text.subtlest">
            {`Checked ${relativeTime(data.evaluatedAt)} · Zero raw secrets stored`}
          </Text>
        </Inline>
      </Stack>
    </Box>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <ReleaseMacro />
  </React.StrictMode>,
);
ForgeReconciler.addConfig(<MacroConfig />);
