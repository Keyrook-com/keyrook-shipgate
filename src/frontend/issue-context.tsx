/**
 * Always-visible Jira right sidebar glance (`jira:issueContext`):
 * shows Ship Confidence, verdict, open secrets, and active release gate status
 * right beneath issue Details without opening the full panel.
 */
import React from 'react';
import ForgeReconciler, { Button, Heading, Inline, Lozenge, ProgressBar, Stack, Text } from '@forge/react';
import type { issueContextSummary } from '../services/shipgate';
import { LoadError, Loading, VerdictLozenge, emitIssueUpdated, relativeTime, useIssueSync, useResolverData } from './shared';

type ContextSummary = Awaited<ReturnType<typeof issueContextSummary>>;

function IssueContext() {
  const { data, error, loading, reload } = useResolverData<ContextSummary>('getIssueContext');
  useIssueSync('context', () => void reload());
  if (!data) return loading ? <Loading label="Checking release readiness…" /> : <LoadError message={error ?? 'No data'} />;

  const rescan = () => {
    emitIssueUpdated(data.issueKey, 'context');
    void reload();
  };

  return (
    <Stack space="space.150">
      <Inline spread="space-between" alignBlock="center" shouldWrap>
        <Inline space="space.075" alignBlock="baseline">
          <Heading size="medium">{String(data.score)}</Heading>
          <Text size="small" color="color.text.subtle">
            / 100
          </Text>
        </Inline>
        <VerdictLozenge verdict={data.verdict} />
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
          {data.activeGates > 0
            ? `${data.activeGates} active gate${data.activeGates === 1 ? '' : 's'}`
            : data.pendingGates > 0
              ? `${data.pendingGates} gate waiting`
              : 'No active gate'}
        </Lozenge>
        {data.unresolvedBlockers > 0 ? (
          <Lozenge appearance="removed">{`${data.unresolvedBlockers} blocker${data.unresolvedBlockers === 1 ? '' : 's'}`}</Lozenge>
        ) : null}
        {data.promptInjectionCount > 0 ? (
          <Lozenge appearance="moved">Prompt-injection signal</Lozenge>
        ) : null}
      </Inline>

      {data.reason ? (
        <Text size="small" color="color.text.subtle">
          {data.reason}
        </Text>
      ) : null}

      {error ? <LoadError message={error} /> : null}

      <Inline spread="space-between" alignBlock="center" shouldWrap>
        <Text size="small" color="color.text.subtlest">
          {`Checked ${relativeTime(data.evaluatedAt)}`}
        </Text>
        <Button appearance="subtle" spacing="compact" iconBefore="refresh" isDisabled={loading} onClick={rescan}>
          {loading ? 'Scanning…' : 'Rescan'}
        </Button>
      </Inline>

      <Text size="small" color="color.text.subtlest">
        Open the ShipGate panel for findings, release gates, attestations, and Sanitize &amp; comment.
      </Text>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <IssueContext />
  </React.StrictMode>,
);
