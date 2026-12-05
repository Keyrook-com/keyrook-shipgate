/**
 * Confluence byline popup: a live secret scan of the page being viewed.
 */
import React from 'react';
import ForgeReconciler, { Button, Code, DynamicTable, Inline, SectionMessage, Stack, Text, Tooltip } from '@forge/react';
import type { StoredFinding } from '../core/findings';
import {
  FindingStatus,
  LoadError,
  Loading,
  MASKED_NOTE,
  RotationSteps,
  SeverityLozenge,
  call,
  relativeTime,
  useMutation,
  useResolverData,
} from './shared';

interface PageState {
  pageId: string;
  title: string;
  scannedAt: number;
  findings: StoredFinding[];
}

function PageByline() {
  const { data, error, loading, reload } = useResolverData<PageState>('getPageState');
  const { busy, run } = useMutation();
  if (!data) return loading ? <Loading label="Scanning this page…" /> : <LoadError message={error ?? 'No data'} />;

  const open = data.findings.filter((f) => f.status === 'OPEN');
  const rotate = async (finding: StoredFinding) => {
    const done = await run(`rotate:${finding.id}`, () => call('markPageRotated', { findingId: finding.id }), 'Marked as rotated');
    if (done) void reload();
  };

  return (
    <Stack space="space.150">
      {open.length > 0 ? (
        <SectionMessage appearance="error" title={`${open.length} secret${open.length === 1 ? '' : 's'} exposed on this page`}>
          <Text>
            Anyone who can read this page, and any AI tool that indexes it, can see these values. Remove them from the page, rotate
            them at the issuer, then mark them rotated here.
          </Text>
        </SectionMessage>
      ) : (
        <SectionMessage appearance="success" title="No exposed secrets">
          <Text>ShipGate found no credentials on this page. It rescans every time the page is published.</Text>
        </SectionMessage>
      )}

      {data.findings.length > 0 ? (
        <DynamicTable
          head={{
            cells: [
              { key: 'severity', content: 'Severity' },
              { key: 'rule', content: 'Detector' },
              { key: 'value', content: 'Masked value' },
              { key: 'line', content: 'Line' },
              { key: 'status', content: 'Status' },
              { key: 'action', content: '' },
            ],
          }}
          rows={data.findings.map((f) => ({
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
              { key: 'line', content: String(f.line) },
              { key: 'status', content: <FindingStatus finding={f} /> },
              {
                key: 'action',
                content:
                  f.status === 'OPEN' ? (
                    <Button spacing="compact" isDisabled={busy !== null} onClick={() => void rotate(f)}>
                      {busy === `rotate:${f.id}` ? 'Saving…' : 'Mark rotated'}
                    </Button>
                  ) : (
                    ''
                  ),
              },
            ],
          }))}
          rowsPerPage={8}
        />
      ) : null}
      <RotationSteps findings={data.findings} />

      {error ? <LoadError message={error} /> : null}
      <Inline spread="space-between" alignBlock="center">
        <Text size="small" color="color.text.subtlest">
          {`Scanned ${relativeTime(data.scannedAt)}. ${MASKED_NOTE}`}
        </Text>
        <Button appearance="subtle" spacing="compact" iconBefore="refresh" isDisabled={loading} onClick={() => void reload()}>
          {loading ? 'Rescanning…' : 'Rescan'}
        </Button>
      </Inline>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <PageByline />
  </React.StrictMode>,
);
