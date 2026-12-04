/**
 * Jira project page: the project's secret hygiene, release gates and the
 * tamper-evident audit trail, plus a one-click backfill scan and demo seed.
 */
import React, { useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  Code,
  DonutChart,
  DynamicTable,
  Heading,
  Inline,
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
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  Tooltip,
  xcss,
} from '@forge/react';
import type { AuditEvent } from '../core/audit';
import type { projectOverview } from '../services/shipgate';
import {
  FindingStatus,
  GateLozenge,
  LoadError,
  Loading,
  MASKED_NOTE,
  Person,
  SeverityLozenge,
  call,
  flag,
  relativeTime,
  scopeLabel,
  useMutation,
  useResolverData,
} from './shared';

type Overview = Awaited<ReturnType<typeof projectOverview>>;

const card = xcss({
  padding: 'space.200',
  borderRadius: 'border.radius',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
  minWidth: '180px',
});

const AUDIT_LABEL: Record<AuditEvent['type'], string> = {
  SCAN_COMPLETED: 'Scan completed',
  SECRET_DETECTED: 'Secret detected',
  SECRET_ROTATED: 'Secret marked rotated',
  GATE_REQUESTED: 'Gate requested',
  GATE_APPROVED: 'Gate approved',
  GATE_VERIFIED: 'Gate verified',
  GATE_CONSUMED: 'Gate used',
  GATE_REJECTED: 'Gate check failed',
  GATE_REVOKED: 'Gate revoked',
  ACCOUNT_DATA_ERASED: 'Closed account erased',
};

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
    case 'GATE_APPROVED':
      return typeof d.scope === 'string' ? scopeLabel(d.scope) : '';
    case 'GATE_REJECTED':
    case 'GATE_VERIFIED':
      return typeof d.verdict === 'string' ? d.verdict : '';
    case 'GATE_CONSUMED':
      return typeof d.remainingUses === 'number' ? `${d.remainingUses} use${d.remainingUses === 1 ? '' : 's'} left` : '';
    case 'GATE_REVOKED':
      return typeof d.reason === 'string' ? d.reason : '';
    case 'ACCOUNT_DATA_ERASED':
      return typeof d.records === 'number' ? `${d.records} record${d.records === 1 ? '' : 's'} updated` : '';
    case 'SECRET_DETECTED':
      return typeof d.count === 'number'
        ? `${d.count} new${typeof d.highestSeverity === 'string' ? `, highest ${d.highestSeverity.toLowerCase()}` : ''}`
        : '';
    default:
      return '';
  }
}

function ProjectPage() {
  const { data, error, loading, reload } = useResolverData<Overview>('getProjectOverview');
  const { busy, run } = useMutation();
  const [confirmSeed, setConfirmSeed] = useState(false);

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
    const result = await run('seed', () => call<{ issueKey: string; findings: number }>('seedDemo'), 'Demo work item created');
    setConfirmSeed(false);
    if (result) refresh();
  };

  const chartData = [
    { severity: 'Critical', count: open.CRITICAL },
    { severity: 'High', count: open.HIGH },
    { severity: 'Medium', count: open.MEDIUM },
  ].filter((d) => d.count > 0);

  return (
    <Stack space="space.300">
      <Inline spread="space-between" alignBlock="center" shouldWrap>
        <Text color="color.text.subtle">Secret hygiene and release gates for {summary.projectKey}</Text>
        <ButtonGroup label="Project actions">
          <Button appearance="subtle" iconBefore="add" isDisabled={busy !== null} onClick={() => setConfirmSeed(true)}>
            Create demo work item
          </Button>
          <Tooltip content="Scans the 20 most recently updated work items">
            <Button appearance="primary" iconBefore="search" isDisabled={busy !== null} onClick={() => void scan()}>
              {busy === 'scan' ? 'Scanning…' : 'Scan recent work items'}
            </Button>
          </Tooltip>
        </ButtonGroup>
      </Inline>

      {error ? <LoadError message={error} /> : null}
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
          <Inline space="space.050">
            <Lozenge appearance="removed" isBold>{`${open.CRITICAL} critical`}</Lozenge>
            <Lozenge appearance="removed">{`${open.HIGH} high`}</Lozenge>
            <Lozenge appearance="moved">{`${open.MEDIUM} medium`}</Lozenge>
          </Inline>
        </Stat>
        <Stat label="Work items scanned" value={String(summary.issuesScanned)}>
          <Text size="small" color="color.text.subtlest">
            {`${summary.issuesWithOpenFindings} with open secrets, ${summary.rotatedFindings} secrets rotated`}
          </Text>
        </Stat>
        <Stat label="Active gates" value={String(summary.gates.ACTIVE)}>
          <Text size="small" color="color.text.subtlest">
            {`${summary.gates.pending} waiting for approval, ${summary.gates.REVOKED} revoked`}
          </Text>
        </Stat>
      </Inline>

      {chartData.length > 0 ? (
        <Box xcss={card}>
          <DonutChart
            title="Open secrets by severity"
            data={chartData}
            colorAccessor="severity"
            valueAccessor="count"
            labelAccessor="severity"
            height={260}
          />
        </Box>
      ) : null}

      <Tabs id="shipgate-project-tabs">
        <TabList>
          <Tab>Riskiest work items</Tab>
          <Tab>Recent findings</Tab>
          <Tab>{`Release gates (${data.gates.length})`}</Tab>
          <Tab>Audit trail</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlock="space.150">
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
                    { key: 'status', content: <FindingStatus finding={{ status: f.status, presentInText: true }} /> },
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
                  { key: 'state', content: <GateLozenge lifecycle={g.lifecycle} /> },
                  { key: 'uses', content: `${g.usesConsumed} / ${g.maxUses}` },
                  { key: 'issued', content: relativeTime(g.issuedAt) },
                  { key: 'approver', content: <Person accountId={g.approverAccountId} /> },
                ],
              }))}
              rowsPerPage={10}
              emptyView={<Text>No release gates yet. Approve one from the ShipGate panel on a work item.</Text>}
            />
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlock="space.150">
            <Stack space="space.150">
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
                rows={data.audit.map((e) => ({
                  key: String(e.seq),
                  cells: [
                    { key: 'seq', content: String(e.seq) },
                    { key: 'when', content: relativeTime(e.at) },
                    { key: 'type', content: AUDIT_LABEL[e.type] ?? e.type },
                    {
                      key: 'actor',
                      content: <Person accountId={e.actor} />,
                    },
                    { key: 'issue', content: e.issueKey ? <IssueLink issueKey={e.issueKey} /> : <Text>—</Text> },
                    { key: 'detail', content: auditDetail(e) },
                  ],
                }))}
                rowsPerPage={10}
                emptyView={<Text>No audit events yet.</Text>}
              />
            </Stack>
          </Box>
        </TabPanel>
      </Tabs>

      <ModalTransition>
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
      </ModalTransition>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <ProjectPage />
  </React.StrictMode>,
);
