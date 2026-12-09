/**
 * Confluence native macro (`macro`, UI Kit 2): dual-mode live ShipGate card.
 * - Enter a Jira work item key (e.g. `PLAT-33510`) to embed live Release Readiness
 *   inside a runbook, release notes page, or change request.
 * - Enter a Jira project key (e.g. `PLAT`) to embed live Project Security &
 *   Release Hygiene inside a team home or quarterly security review page.
 */
import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  Code,
  DynamicTable,
  Heading,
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
import { LoadError, Loading, Person, VerdictLozenge, call, escapeJqlString, formatDurationCompact, messageOf, relativeTime, scopeLabel } from './shared';

type MacroState = Awaited<ReturnType<typeof confluenceMacroState>>;
type IssueMacroState = Extract<MacroState, { mode: 'issue' }>;
type ProjectMacroState = Extract<MacroState, { mode: 'project' }>;
type ReleaseMacroState = Extract<MacroState, { mode: 'release' }>;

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

function shortExpiry(at: number): string {
  const mins = Math.max(1, Math.round((at - Date.now()) / 60_000));
  if (mins >= 120) return `${Math.round(mins / 60)}h left`;
  return `${mins}m left`;
}

function MacroConfig() {
  const config = useConfig() as MacroConfigValues | undefined;
  return (
    <>
      <Label labelFor="issueKey">Jira work item, release version, or project key (e.g. PLAT-33510, PLAT@v2.4.0, or PLAT)</Label>
      <Textfield
        id="issueKey"
        name="issueKey"
        defaultValue={config?.issueKey ?? ''}
        placeholder="e.g. PLAT-33510, PLAT@v2.4.0, or PLAT"
      />
    </>
  );
}

function IssueMacroCard({ data, loading, error, onRefresh }: { data: IssueMacroState; loading: boolean; error: string | null; onRefresh: () => void }) {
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
          <Button appearance="subtle" spacing="compact" iconBefore="refresh" isDisabled={loading} onClick={onRefresh}>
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
          {data.activeGate ? (
            <>
              <Lozenge appearance="success">{`${scopeLabel(data.activeGate.scope)} · ${data.activeGate.remainingUses} use${data.activeGate.remainingUses === 1 ? '' : 's'}`}</Lozenge>
              <Lozenge appearance="default">{shortExpiry(data.activeGate.expiresAt)}</Lozenge>
            </>
          ) : (
            <Lozenge appearance={data.pendingGates > 0 ? 'inprogress' : 'default'}>
              {data.pendingGates > 0 ? `${data.pendingGates} gate waiting` : 'No active gate'}
            </Lozenge>
          )}
          {data.unresolvedBlockers > 0 ? (
            <Lozenge appearance="removed">{`${data.unresolvedBlockers} blocker${data.unresolvedBlockers === 1 ? '' : 's'}`}</Lozenge>
          ) : null}
          {data.twgStatus === 'ok' ? <Lozenge appearance="success">Teamwork Graph: connected</Lozenge> : null}
        </Inline>

        {data.activeGate ? (
          <Inline space="space.075" alignBlock="center" shouldWrap>
            <Text size="small" color="color.text.subtle">
              Approved by
            </Text>
            <Person accountId={data.activeGate.approverAccountId} />
            {data.activeGate.coApproverAccountId ? (
              <>
                <Person accountId={data.activeGate.coApproverAccountId} />
                <Lozenge appearance="inprogress">2/2 quorum</Lozenge>
              </>
            ) : null}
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
            Context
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

function ProjectMacroCard({ data, loading, error, onRefresh }: { data: ProjectMacroState; loading: boolean; error: string | null; onRefresh: () => void }) {
  const totalOpen = data.openFindings.CRITICAL + data.openFindings.HIGH + data.openFindings.MEDIUM;
  return (
    <Box xcss={cardStyle}>
      <Stack space="space.150">
        <Inline spread="space-between" alignBlock="center" shouldWrap>
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Heading size="small">{`Keyrook ShipGate · ${data.projectKey}`}</Heading>
            <Lozenge appearance={data.hygieneScore >= 90 ? 'success' : 'moved'} isBold>
              {`${data.hygieneScore}% Hygiene`}
            </Lozenge>
            <Lozenge appearance={data.auditChainOk ? 'success' : 'removed'}>
              {data.auditChainOk ? `SHA-256 audit verified (${data.auditCount})` : 'Audit chain broken'}
            </Lozenge>
          </Inline>
          <Button appearance="subtle" spacing="compact" iconBefore="refresh" isDisabled={loading} onClick={onRefresh}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </Button>
        </Inline>

        <ProgressBar
          value={data.hygieneScore / 100}
          appearance={data.hygieneScore >= 90 ? 'success' : 'default'}
          ariaLabel={`${data.projectKey} hygiene score ${data.hygieneScore} percent`}
        />

        <Inline space="space.075" shouldWrap>
          <Lozenge appearance={totalOpen > 0 ? 'removed' : 'success'}>
            {`${totalOpen} open secret${totalOpen === 1 ? '' : 's'}`}
          </Lozenge>
          <Lozenge appearance="default">{`${data.issuesScanned} scanned`}</Lozenge>
          <Lozenge appearance="default">{`${data.rotatedFindings} rotated`}</Lozenge>
          {data.sla.rotatedSampleCount > 0 ? (
            <Lozenge appearance="default">{`MTTR ${formatDurationCompact(data.sla.meanTimeToRotateMs)}`}</Lozenge>
          ) : null}
          {data.sla.overdueOpen > 0 ? (
            <Lozenge appearance="removed" isBold>{`${data.sla.overdueOpen} SLA overdue`}</Lozenge>
          ) : null}
          {data.dismissedFindings > 0 ? <Lozenge appearance="default">{`${data.dismissedFindings} dismissed`}</Lozenge> : null}
          <Lozenge appearance={data.gates.ACTIVE > 0 ? 'success' : 'default'}>{`${data.gates.ACTIVE} active gate${data.gates.ACTIVE === 1 ? '' : 's'}`}</Lozenge>
          {data.gates.pending > 0 ? <Lozenge appearance="inprogress">{`${data.gates.pending} waiting`}</Lozenge> : null}
        </Inline>

        {data.riskiestIssues.length > 0 ? (
          <DynamicTable
            head={{
              cells: [
                { key: 'issue', content: 'Riskiest work item' },
                { key: 'summary', content: 'Summary' },
                { key: 'critical', content: 'C' },
                { key: 'high', content: 'H' },
                { key: 'medium', content: 'M' },
              ],
            }}
            rows={data.riskiestIssues.map((i) => ({
              key: i.issueKey,
              cells: [
                { key: 'issue', content: <Link href={`/browse/${i.issueKey}`} openNewTab>{i.issueKey}</Link> },
                { key: 'summary', content: i.summary },
                { key: 'critical', content: String(i.open.CRITICAL) },
                { key: 'high', content: String(i.open.HIGH) },
                { key: 'medium', content: String(i.open.MEDIUM) },
              ],
            }))}
          />
        ) : (
          <Text size="small" color="color.text.subtle">
            {data.issuesScanned > 0
              ? `All ${data.issuesScanned} scanned work items in ${data.projectKey} have zero open exposed secrets.`
              : `Open the ShipGate project page in ${data.projectKey} to scan recent work items.`}
          </Text>
        )}

        {error ? <LoadError message={error} /> : null}

        <Inline space="space.150" alignBlock="center" shouldWrap>
          <Link href={`/issues/?jql=${encodeURIComponent(`project = "${data.projectKey}" AND shipgateOpenSecrets > 0`)}`} openNewTab>
            Open secrets in JQL
          </Link>
          <Link href={`/issues/?jql=${encodeURIComponent(`project = "${data.projectKey}" AND shipgateVerdict = "SHIP_READY"`)}`} openNewTab>
            Ship ready in JQL
          </Link>
          {data.auditHeadHash ? (
            <>
              <Text size="small" color="color.text.subtlest">
                Audit head
              </Text>
              <Code>{data.auditHeadHash}</Code>
            </>
          ) : null}
          <Text size="small" color="color.text.subtlest">
            {`Checked ${relativeTime(data.evaluatedAt)}`}
          </Text>
        </Inline>
      </Stack>
    </Box>
  );
}

function releaseVerdictBadge(verdict: ReleaseMacroState['verdict']) {
  if (verdict === 'GO') return { appearance: 'success' as const, label: 'Go: release ready' };
  if (verdict === 'NEEDS_SIGNOFF') return { appearance: 'moved' as const, label: 'Needs sign-off' };
  if (verdict === 'EMPTY') return { appearance: 'default' as const, label: 'No work items' };
  if (verdict === 'NO_GO_DEPENDENCY') return { appearance: 'removed' as const, label: 'No-Go: dependency' };
  return { appearance: 'removed' as const, label: 'No-Go: leaked secrets' };
}

function ReleaseTrainMacroCard({
  data,
  loading,
  error,
  onRefresh,
}: {
  data: ReleaseMacroState;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}) {
  const badge = releaseVerdictBadge(data.verdict);
  return (
    <Box xcss={cardStyle}>
      <Stack space="space.150">
        <Inline spread="space-between" alignBlock="center" shouldWrap>
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Heading size="small">{`Keyrook ShipGate · ${data.projectKey} @ ${data.versionName}`}</Heading>
            <Lozenge appearance={badge.appearance} isBold>
              {badge.label}
            </Lozenge>
            <Lozenge appearance={data.auditChainOk ? 'success' : 'removed'}>
              {data.auditChainOk ? `SHA-256 audit verified (${data.auditCount})` : 'Audit chain broken'}
            </Lozenge>
          </Inline>
          <Button appearance="subtle" spacing="compact" iconBefore="refresh" isDisabled={loading} onClick={onRefresh}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </Button>
        </Inline>

        <Inline space="space.075" alignBlock="baseline">
          <Heading size="medium">{String(data.readinessScore)}</Heading>
          <Text size="small" color="color.text.subtle">{`/ 100 Release Confidence (${data.counts.shipReady}/${data.totalIssues} work items Ship ready)`}</Text>
        </Inline>

        <ProgressBar
          value={data.readinessScore / 100}
          appearance={data.verdict === 'GO' ? 'success' : 'default'}
          ariaLabel={`Release confidence ${data.readinessScore} out of 100`}
        />

        <Inline space="space.075" shouldWrap>
          <Lozenge appearance={data.counts.openSecrets > 0 ? 'removed' : 'success'}>
            {`${data.counts.openSecrets} open secret${data.counts.openSecrets === 1 ? '' : 's'}`}
          </Lozenge>
          <Lozenge appearance={data.counts.activeGates > 0 ? 'success' : 'default'}>
            {`${data.counts.activeGates} active gate${data.counts.activeGates === 1 ? '' : 's'}`}
          </Lozenge>
          {data.counts.driftedGates > 0 ? (
            <Lozenge appearance="moved">{`${data.counts.driftedGates} drifted`}</Lozenge>
          ) : null}
          {data.latestDecision ? (
            <Lozenge
              appearance={
                data.latestDecision.verified
                  ? data.latestDecision.outcome === 'APPROVED_GO'
                    ? 'success'
                    : 'moved'
                  : 'removed'
              }
              isBold
            >
              {`Decision #${data.latestDecision.decisionNumber} · ${data.latestDecision.outcome}${data.latestDecision.verified ? ' · HMAC verified' : ' · invalid'}`}
            </Lozenge>
          ) : null}
          {data.releaseDate ? <Lozenge appearance="default">{`Target ${data.releaseDate}`}</Lozenge> : null}
        </Inline>

        {data.blockingReasons[0] ? (
          <Text size="small" color="color.text.subtle">
            {data.blockingReasons[0]}
          </Text>
        ) : null}

        {data.items.length > 0 ? (
          <DynamicTable
            head={{
              cells: [
                { key: 'issue', content: 'Work item' },
                { key: 'verdict', content: 'Verdict' },
                { key: 'score', content: 'Score' },
                { key: 'secrets', content: 'Open secrets' },
                { key: 'gates', content: 'Active gates' },
              ],
            }}
            rows={data.items.map((item) => ({
              key: item.issueKey,
              cells: [
                { key: 'issue', content: <Link href={`/browse/${item.issueKey}`} openNewTab>{item.issueKey}</Link> },
                { key: 'verdict', content: <VerdictLozenge verdict={item.verdict} /> },
                { key: 'score', content: `${item.score}/100` },
                { key: 'secrets', content: String(item.openSecrets) },
                { key: 'gates', content: String(item.activeGates) },
              ],
            }))}
          />
        ) : null}

        {error ? <LoadError message={error} /> : null}

        <Inline space="space.150" alignBlock="center" shouldWrap>
          <Link
            href={`/issues/?jql=${encodeURIComponent(`project = "${data.projectKey}" AND fixVersion = "${escapeJqlString(data.versionName)}"`)}`}
            openNewTab
          >
            Open Fix Version in Jira
          </Link>
          {data.auditHeadHash ? (
            <>
              <Text size="small" color="color.text.subtlest">
                Audit head
              </Text>
              <Code>{data.auditHeadHash}</Code>
            </>
          ) : null}
          <Text size="small" color="color.text.subtlest">
            {`Checked ${relativeTime(data.evaluatedAt)}`}
          </Text>
        </Inline>
      </Stack>
    </Box>
  );
}

function ReleaseMacro() {
  const config = useConfig() as MacroConfigValues | undefined;
  const target = typeof config?.issueKey === 'string' ? config.issueKey.trim() : '';
  const [data, setData] = useState<MacroState | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!target) return;
    setLoading(true);
    try {
      const next = await call<MacroState>('getMacroState', { issueKey: target });
      setData(next);
      setError(null);
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setLoading(false);
    }
  }, [target]);

  useEffect(() => {
    if (!target) {
      setData(null);
      setError(null);
      setLoading(false);
      return;
    }
    void load();
  }, [target, load]);

  if (!target) {
    return (
      <SectionMessage appearance="information" title="Configure ShipGate: Release Readiness">
        <Text>
          Edit this macro and enter a Jira work item key (like PLAT-33510), a Fix Version release train (like PLAT@v2.4.0), or a Jira project
          key (like PLAT).
        </Text>
      </SectionMessage>
    );
  }

  if (!data) {
    return loading ? <Loading label={`Checking ${target} in ShipGate…`} /> : <LoadError message={error ?? `Could not load ${target}`} />;
  }

  if (data.mode === 'release') {
    return <ReleaseTrainMacroCard data={data} loading={loading} error={error} onRefresh={() => void load()} />;
  }
  if (data.mode === 'project') {
    return <ProjectMacroCard data={data} loading={loading} error={error} onRefresh={() => void load()} />;
  }
  return <IssueMacroCard data={data} loading={loading} error={error} onRefresh={() => void load()} />;
}

ForgeReconciler.render(
  <React.StrictMode>
    <ReleaseMacro />
  </React.StrictMode>,
);
ForgeReconciler.addConfig(<MacroConfig />);
