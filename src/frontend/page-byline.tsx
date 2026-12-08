/**
 * Confluence byline popup: a live secret scan of the page being viewed.
 */
import React, { useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  Code,
  CodeBlock,
  DynamicTable,
  Form,
  Inline,
  Label,
  ModalTransition,
  SectionMessage,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
  Tooltip,
  useForm,
} from '@forge/react';
import type { StoredFinding } from '../core/findings';
import type { SanitizeResult } from '../core/sanitizer';
import {
  DETECTOR_COUNT,
  FindingStatus,
  LoadError,
  Loading,
  MASKED_NOTE,
  ReasonModal,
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

function PageSanitizeForm({
  initialText,
  busy,
  onSanitize,
  onLoadSample,
}: {
  initialText: string;
  busy: string | null;
  onSanitize: (text: string) => void;
  onLoadSample: () => void;
}) {
  const { handleSubmit, register, getFieldId } = useForm<{ raw: string }>({ defaultValues: { raw: initialText } });
  const submit = handleSubmit((values) => {
    const text = String(values.raw ?? '');
    if (text.trim().length > 0) onSanitize(text);
  });
  return (
    <Form onSubmit={submit}>
      <Stack space="space.075">
        <Label labelFor={getFieldId('raw')}>Draft text</Label>
        <TextArea
          {...register('raw')}
          isMonospaced
          minimumRows={4}
          resize="vertical"
          spellCheck={false}
          placeholder="Paste a deployment log or .env snippet to scrub before publishing…"
        />
        <ButtonGroup label="Confluence sanitizer actions">
          <Button appearance="primary" spacing="compact" type="submit" isDisabled={busy !== null}>
            {busy === 'sanitize' ? 'Scrubbing…' : 'Sanitize text'}
          </Button>
          <Button appearance="subtle" spacing="compact" isDisabled={busy !== null} onClick={onLoadSample}>
            {busy === 'sample' ? 'Loading…' : 'Load sample'}
          </Button>
        </ButtonGroup>
      </Stack>
    </Form>
  );
}

function PageSanitizeTab() {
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

  return (
    <Stack space="space.150">
      <Text size="small" color="color.text.subtle">
        Paste a runbook snippet, config, or log here before adding it to this Confluence page. ShipGate scrubs all credentials in memory
        and stores nothing.
      </Text>
      <PageSanitizeForm
        key={seed.epoch}
        initialText={seed.text}
        busy={busy}
        onSanitize={(text) => void sanitize(text)}
        onLoadSample={() => void loadSample()}
      />
      {result ? (
        result.findingsCount === 0 ? (
          <SectionMessage appearance="success" title="No secrets detected">
            <Text>{`Checked ${result.scannedChars} characters across all ${DETECTOR_COUNT} detectors. Safe to paste into Confluence.`}</Text>
          </SectionMessage>
        ) : (
          <Stack space="space.100">
            <SectionMessage
              appearance="warning"
              title={`Scrubbed ${result.totalOccurrences} secret occurrence${result.totalOccurrences === 1 ? '' : 's'} (${result.findingsCount} distinct)`}
            >
              <Text>Copy the redacted snippet below instead of the original text.</Text>
            </SectionMessage>
            <CodeBlock language="text" text={result.sanitizedText} shouldWrapLongLines />
          </Stack>
        )
      ) : null}
    </Stack>
  );
}

function PageByline() {
  const { data, error, loading, reload } = useResolverData<PageState>('getPageState');
  const { busy, run } = useMutation();
  const [dismissing, setDismissing] = useState<StoredFinding | null>(null);
  if (!data) return loading ? <Loading label="Scanning this page…" /> : <LoadError message={error ?? 'No data'} />;

  const open = data.findings.filter((f) => f.status === 'OPEN');
  const rotate = async (finding: StoredFinding) => {
    const done = await run(`rotate:${finding.id}`, () => call('markPageRotated', { findingId: finding.id }), 'Marked as rotated');
    if (done) void reload();
  };
  const dismiss = async (reason: string) => {
    if (!dismissing) return;
    const done = await run(
      'dismiss',
      () => call('dismissPageFinding', { findingId: dismissing.id, reason }),
      'Finding dismissed as false positive',
    );
    if (done) {
      setDismissing(null);
      void reload();
    }
  };

  return (
    <Tabs id="shipgate-page-byline-tabs">
      <TabList>
        <Tab>{`This page (${open.length} open)`}</Tab>
        <Tab>Sanitize draft</Tab>
      </TabList>
      <TabPanel>
        <Box paddingBlock="space.100">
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
                          <ButtonGroup label="Finding actions">
                            <Button spacing="compact" isDisabled={busy !== null} onClick={() => void rotate(f)}>
                              {busy === `rotate:${f.id}` ? 'Saving…' : 'Mark rotated'}
                            </Button>
                            <Button appearance="subtle" spacing="compact" isDisabled={busy !== null} onClick={() => setDismissing(f)}>
                              Dismiss
                            </Button>
                          </ButtonGroup>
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
            <ModalTransition>
              {dismissing ? (
                <ReasonModal
                  title={`Dismiss ${dismissing.ruleName} as false positive?`}
                  body="Records this finding as a false positive in the Confluence audit chain so it no longer counts as an exposed secret."
                  confirmLabel="Dismiss finding"
                  busyLabel="Dismissing…"
                  tone="warning"
                  placeholder="e.g. Example placeholder token"
                  busy={busy === 'dismiss'}
                  disabled={busy !== null}
                  onConfirm={(reason) => void dismiss(reason)}
                  onClose={() => setDismissing(null)}
                />
              ) : null}
            </ModalTransition>
          </Stack>
        </Box>
      </TabPanel>
      <TabPanel>
        <Box paddingBlock="space.100">
          <PageSanitizeTab />
        </Box>
      </TabPanel>
    </Tabs>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <PageByline />
  </React.StrictMode>,
);
