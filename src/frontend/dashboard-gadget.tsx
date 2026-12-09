/**
 * Jira dashboard gadget: live project secret hygiene, open credentials by
 * severity, release gates, and tamper-evident audit chain status.
 * Serves both gadget view mode and configure (edit) mode in UI Kit 2.
 */
import React, { useCallback, useEffect, useState } from 'react';
import { view } from '@forge/bridge';
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  Code,
  DynamicTable,
  Heading,
  Inline,
  Label,
  Link,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Select,
  Stack,
  Text,
  Textfield,
  useProductContext,
  xcss,
} from '@forge/react';
import type { dashboardGadgetSummary } from '../services/shipgate';
import { LoadError, Loading, call, formatDurationCompact, inputValue, messageOf } from './shared';

type GadgetSummary = Awaited<ReturnType<typeof dashboardGadgetSummary>>;
type ProjectOption = { label: string; value: string };

interface GadgetExtension {
  entryPoint?: string;
  gadgetConfiguration?: {
    projectKey?: string;
  };
}

const PROJECT_KEY_RE = /^[A-Z][A-Z0-9_]{1,19}$/;

const statBox = xcss({
  padding: 'space.150',
  borderRadius: 'border.radius',
  borderColor: 'color.border',
  borderStyle: 'solid',
  borderWidth: 'border.width',
  flexGrow: 1,
  minWidth: '150px',
});

function jqlUrl(jql: string): string {
  return `/issues/?jql=${encodeURIComponent(jql)}`;
}

function GadgetEdit({ initialProjectKey }: { initialProjectKey: string }) {
  const [projects, setProjects] = useState<Array<{ key: string; name: string }>>([]);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [projectKey, setProjectKey] = useState(initialProjectKey);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const list = await call<Array<{ key: string; name: string }>>('listProjects');
        if (!alive) return;
        setProjects(list);
        setProjectKey((current) => current || list[0]?.key || '');
      } catch (e) {
        if (alive) setError(messageOf(e));
      } finally {
        if (alive) setLoadingProjects(false);
      }
    })();
    return () => {
      alive = false;
    };
  }, []);

  const options: ProjectOption[] = projects.map((p) => ({ label: `${p.key} (${p.name})`, value: p.key }));
  const normalized = projectKey.trim().toUpperCase();
  const valid = PROJECT_KEY_RE.test(normalized);

  const save = async () => {
    if (!valid || saving) return;
    setSaving(true);
    setError(null);
    try {
      await view.submit({ projectKey: normalized });
    } catch (e) {
      setError(messageOf(e));
      setSaving(false);
    }
  };

  return (
    <Stack space="space.200">
      <Text color="color.text.subtle">
        Pick the Jira project whose secret hygiene, release gates, and SHA-256 audit chain status this gadget should display.
      </Text>
      {error ? <LoadError message={error} /> : null}
      {loadingProjects ? (
        <Loading label="Loading accessible projects…" />
      ) : options.length > 0 ? (
        <Stack space="space.075">
          <Label labelFor="shipgate-gadget-project-select">Jira project</Label>
          <Select
            inputId="shipgate-gadget-project-select"
            options={options}
            value={options.find((o) => o.value === normalized) ?? null}
            placeholder="Select a project"
            onChange={(opt: ProjectOption | null) => {
              if (opt) setProjectKey(opt.value);
            }}
          />
        </Stack>
      ) : null}
      <Stack space="space.075">
        <Label labelFor="shipgate-gadget-project-key">Project key</Label>
        <Textfield
          id="shipgate-gadget-project-key"
          placeholder="e.g. PLAT"
          value={projectKey}
          onChange={(e) => setProjectKey(inputValue(e))}
        />
        <Text size="small" color="color.text.subtlest">
          Uppercase project key (for example PLAT or SHIP). Only masked metrics are displayed; raw secrets are never stored.
        </Text>
      </Stack>
      <ButtonGroup label="Gadget settings">
        <Button appearance="primary" isDisabled={!valid || saving} onClick={() => void save()}>
          {saving ? 'Saving…' : 'Save'}
        </Button>
        <Button appearance="subtle" isDisabled={saving} onClick={() => void view.close()}>
          Cancel
        </Button>
      </ButtonGroup>
    </Stack>
  );
}

function GadgetView({ projectKey }: { projectKey: string }) {
  const [data, setData] = useState<GadgetSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!projectKey) return;
    setLoading(true);
    try {
      const next = await call<GadgetSummary>('getGadgetOverview', { projectKey });
      setData(next);
      setError(null);
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setLoading(false);
    }
  }, [projectKey]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!projectKey) {
    return (
      <SectionMessage appearance="information" title="Choose a Jira project">
        <Text>Open this gadget's Configure menu and select a Jira project to display live ShipGate secret hygiene and release gates.</Text>
      </SectionMessage>
    );
  }

  if (!data) {
    return loading ? <Loading label={`Loading ${projectKey} hygiene…`} /> : <LoadError message={error ?? 'No data available'} />;
  }

  const totalOpen = data.openFindings.CRITICAL + data.openFindings.HIGH + data.openFindings.MEDIUM;

  return (
    <Stack space="space.200">
      <Inline spread="space-between" alignBlock="center" shouldWrap>
        <Inline space="space.100" alignBlock="center">
          <Heading size="small">{`${data.projectKey} release hygiene`}</Heading>
          <Lozenge appearance={data.auditChainOk ? 'success' : 'removed'} isBold>
            {data.auditChainOk ? 'Audit chain verified' : 'Audit chain broken'}
          </Lozenge>
        </Inline>
        <Button appearance="subtle" spacing="compact" isDisabled={loading} onClick={() => void load()}>
          {loading ? 'Refreshing…' : 'Refresh'}
        </Button>
      </Inline>

      {error ? <LoadError message={error} /> : null}

      <Inline space="space.150" shouldWrap alignBlock="stretch">
        <Box xcss={statBox}>
          <Stack space="space.075">
            <Text size="small" color="color.text.subtle">
              Hygiene score
            </Text>
            <Heading size="medium">{`${data.hygieneScore}%`}</Heading>
            <ProgressBar
              value={data.hygieneScore / 100}
              appearance={data.hygieneScore >= 90 ? 'success' : 'default'}
              ariaLabel={`Hygiene score ${data.hygieneScore} percent`}
            />
            <Text size="small" color="color.text.subtlest">
              {`${data.issuesScanned} scanned, ${data.issuesWithOpenFindings} exposed`}
            </Text>
          </Stack>
        </Box>

        <Box xcss={statBox}>
          <Stack space="space.075">
            <Text size="small" color="color.text.subtle">
              Open secrets
            </Text>
            <Heading size="medium">{String(totalOpen)}</Heading>
            <Inline space="space.050" shouldWrap>
              <Lozenge appearance="removed" isBold>{`${data.openFindings.CRITICAL} critical`}</Lozenge>
              <Lozenge appearance="removed">{`${data.openFindings.HIGH} high`}</Lozenge>
              <Lozenge appearance="moved">{`${data.openFindings.MEDIUM} med`}</Lozenge>
              {data.sla.overdueOpen > 0 ? (
                <Lozenge appearance="removed" isBold>{`${data.sla.overdueOpen} SLA overdue`}</Lozenge>
              ) : null}
            </Inline>
            <Text size="small" color="color.text.subtlest">
              {`Rotation MTTR: ${formatDurationCompact(data.sla.meanTimeToRotateMs)}`}
            </Text>
          </Stack>
        </Box>

        <Box xcss={statBox}>
          <Stack space="space.075">
            <Text size="small" color="color.text.subtle">
              Release gates
            </Text>
            <Heading size="medium">{`${data.gates.ACTIVE} active`}</Heading>
            <Text size="small" color="color.text.subtlest">
              {`${data.gates.pending} pending, ${data.rotatedFindings} rotated`}
            </Text>
          </Stack>
        </Box>
      </Inline>

      {data.riskiestIssues.length > 0 ? (
        <Stack space="space.075">
          <Text size="small" weight="bold">
            Riskiest work items
          </Text>
          <DynamicTable
            head={{
              cells: [
                { key: 'issue', content: 'Work item' },
                { key: 'summary', content: 'Summary' },
                { key: 'critical', content: 'C' },
                { key: 'high', content: 'H' },
                { key: 'medium', content: 'M' },
              ],
            }}
            rows={data.riskiestIssues.map((i) => ({
              key: i.issueKey,
              cells: [
                { key: 'issue', content: <Link href={`/browse/${i.issueKey}`}>{i.issueKey}</Link> },
                { key: 'summary', content: i.summary },
                { key: 'critical', content: String(i.open.CRITICAL) },
                { key: 'high', content: String(i.open.HIGH) },
                { key: 'medium', content: String(i.open.MEDIUM) },
              ],
            }))}
          />
        </Stack>
      ) : data.issuesScanned > 0 ? (
        <SectionMessage appearance="success" title="No exposed secrets">
          <Text>{`All ${data.issuesScanned} scanned work items in ${data.projectKey} are clear of open secrets.`}</Text>
        </SectionMessage>
      ) : (
        <SectionMessage appearance="information" title="No work items scanned yet">
          <Text>{`Open the ShipGate project page in ${data.projectKey} and click Scan recent work items to populate metrics.`}</Text>
        </SectionMessage>
      )}

      <Inline space="space.150" alignBlock="center" shouldWrap>
        <Text size="small" color="color.text.subtlest">
          JQL filters:
        </Text>
        <Link href={jqlUrl(`project = "${data.projectKey}" AND shipgateVerdict = "BLOCKED_SECRETS"`)}>Blocked by secrets</Link>
        <Link href={jqlUrl(`project = "${data.projectKey}" AND shipgateVerdict = "NEEDS_SIGNOFF"`)}>Needs sign-off</Link>
        <Link href={jqlUrl(`project = "${data.projectKey}" AND shipgateVerdict = "SHIP_READY"`)}>Ship ready</Link>
        <Link href={jqlUrl(`project = "${data.projectKey}" AND shipgateOpenSecrets > 0`)}>Open secrets &gt; 0</Link>
        <Code>shipgateVerdict</Code>
      </Inline>
    </Stack>
  );
}

function DashboardGadget() {
  const context = useProductContext();
  if (!context) return <Loading label="Loading ShipGate gadget…" />;
  const extension = (context as unknown as { extension?: GadgetExtension }).extension;
  const projectKey = extension?.gadgetConfiguration?.projectKey ?? '';
  if (extension?.entryPoint === 'edit') {
    return <GadgetEdit initialProjectKey={projectKey} />;
  }
  return <GadgetView projectKey={projectKey} />;
}

ForgeReconciler.render(
  <React.StrictMode>
    <DashboardGadget />
  </React.StrictMode>,
);
