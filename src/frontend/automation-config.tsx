/**
 * UI Kit 2 configuration form for ShipGate's Jira Automation actions
 * (`automation:actionProvider`). Uses uncontrolled inputs + `view.submit` so
 * admins can pass Jira smart values (e.g. `{{issue.key}}`, `{{comment.body}}`)
 * cleanly without keystroke loss across the Forge bridge.
 */
import React, { useEffect, useRef, useState } from 'react';
import { events, view } from '@forge/bridge';
import ForgeReconciler, {
  Code,
  ErrorMessage,
  Form,
  HelperMessage,
  Label,
  SectionMessage,
  Stack,
  Text,
  TextArea,
  Textfield,
  useForm,
  useProductContext,
} from '@forge/react';
import { LICENSE_INACTIVE_MESSAGE, isLicenseBlocked } from '../core/license';
import { DETECTOR_COUNT, Loading, inputValue } from './shared';

type FieldError = string | { message?: string } | undefined;

interface AutomationExtension {
  data?: {
    inputs?: Record<string, string | undefined>;
  };
  errors?: {
    invalidInputs?: Record<string, FieldError>;
  };
}

function errorText(err: FieldError): string | undefined {
  if (!err) return undefined;
  return typeof err === 'string' ? err : err.message;
}

interface AutomationContext {
  moduleKey?: string;
  extension?: AutomationExtension;
  license?: { active?: boolean; isActive?: boolean };
}

type ActionKey =
  | 'evaluate-release-readiness'
  | 'evaluate-release-version'
  | 'scan-issue-and-docs'
  | 'sanitize-before-post'
  | 'export-release-attestation';

function defaultsFor(moduleKey: string, saved: Record<string, string | undefined>): Record<string, string> {
  if (moduleKey === 'sanitize-before-post') {
    return { text: saved.text ?? '{{comment.body}}' };
  }
  if (moduleKey === 'evaluate-release-version') {
    return {
      projectKey: saved.projectKey ?? '{{issue.project.key}}',
      ...(saved.versionName ? { versionName: saved.versionName } : {}),
    };
  }
  if (moduleKey === 'scan-issue-and-docs') {
    return {
      issueKey: saved.issueKey ?? '{{issue.key}}',
      ...(saved.pageId ? { pageId: saved.pageId } : {}),
    };
  }
  if (moduleKey === 'export-release-attestation') {
    return {
      issueKey: saved.issueKey ?? '{{issue.key}}',
      ...(saved.projectKey ? { projectKey: saved.projectKey } : {}),
    };
  }
  return { issueKey: saved.issueKey ?? '{{issue.key}}' };
}

function AutomationForm({ moduleKey, extension }: { moduleKey: ActionKey; extension: AutomationExtension | undefined }) {
  const saved = extension?.data?.inputs ?? {};
  const invalidInputs = extension?.errors?.invalidInputs ?? {};
  const initial = defaultsFor(moduleKey, saved);
  const { handleSubmit, register, getFieldId } = useForm<Record<string, string>>({ defaultValues: initial });
  const valuesRef = useRef<Record<string, string>>({ ...initial });
  const [isValidating, setIsValidating] = useState(false);
  const initialized = useRef(false);

  useEffect(() => {
    if (!initialized.current) {
      initialized.current = true;
      void view.submit(initial);
    }
  }, [initial]);

  useEffect(() => {
    const subscription = events.on('AUTOMATION_ACTION_VALIDATE_RULE_EVENT', (event?: { isValidating?: boolean }) => {
      setIsValidating(Boolean(event?.isValidating));
    });
    return () => {
      void subscription.then((sub) => sub.unsubscribe());
    };
  }, []);

  const pushUpdate = (patch: Record<string, string>) => {
    valuesRef.current = { ...valuesRef.current, ...patch };
    const clean: Record<string, string> = {};
    for (const [k, v] of Object.entries(valuesRef.current)) {
      if (typeof v === 'string' && v.trim().length > 0) clean[k] = v;
    }
    void view.submit(clean);
  };

  const bindField = (name: string) => {
    const reg = register(name);
    return {
      ...reg,
      isDisabled: isValidating,
      onChange: (event: unknown) => {
        reg.onChange(event);
        pushUpdate({ [name]: inputValue(event) });
      },
      onBlur: () => {
        reg.onBlur();
        pushUpdate({});
      },
    };
  };

  return (
    <Form onSubmit={handleSubmit(() => pushUpdate({}))}>
      <Stack space="space.200">
        {moduleKey === 'sanitize-before-post' ? (
          <Stack space="space.075">
            <Label labelFor={getFieldId('text')}>Draft text to scrub (supports Jira smart values)</Label>
            <TextArea
              {...bindField('text')}
              isMonospaced
              minimumRows={3}
              placeholder="{{comment.body}}"
            />
            {errorText(invalidInputs.text) ? <ErrorMessage>{errorText(invalidInputs.text)}</ErrorMessage> : null}
            <HelperMessage>
              {`Scrubs all ${DETECTOR_COUNT} credential patterns in memory without storing raw secrets. Downstream smart values: `}
              {'{{fetchedShipgateSanitized.safeToPost}}'}, {'{{fetchedShipgateSanitized.sanitizedText}}'}.
            </HelperMessage>
          </Stack>
        ) : moduleKey === 'evaluate-release-version' ? (
          <>
            <Stack space="space.075">
              <Label labelFor={getFieldId('projectKey')}>Project key (supports Jira smart values)</Label>
              <Textfield {...bindField('projectKey')} placeholder="{{issue.project.key}}" />
              {errorText(invalidInputs.projectKey) ? <ErrorMessage>{errorText(invalidInputs.projectKey)}</ErrorMessage> : null}
            </Stack>
            <Stack space="space.075">
              <Label labelFor={getFieldId('versionName')}>Fix Version name (optional; defaults to next unreleased version)</Label>
              <Textfield {...bindField('versionName')} placeholder="{{version.name}} or v2.4.0" />
              {errorText(invalidInputs.versionName) ? <ErrorMessage>{errorText(invalidInputs.versionName)}</ErrorMessage> : null}
              <Text size="small" color="color.text.subtlest">
                Outputs smart values: <Code>{'{{fetchedShipgateRelease.verdict}}'}</Code>,{' '}
                <Code>{'{{fetchedShipgateRelease.readinessScore}}'}</Code>,{' '}
                <Code>{'{{fetchedShipgateRelease.openSecrets}}'}</Code>,{' '}
                <Code>{'{{fetchedShipgateRelease.shipReadyIssues}}'}</Code>.
              </Text>
            </Stack>
          </>
        ) : (
          <Stack space="space.075">
            <Label labelFor={getFieldId('issueKey')}>Work item key (supports Jira smart values)</Label>
            <Textfield {...bindField('issueKey')} placeholder="{{issue.key}}" />
            {errorText(invalidInputs.issueKey) ? <ErrorMessage>{errorText(invalidInputs.issueKey)}</ErrorMessage> : null}
            <HelperMessage>
              Leave as {'{{issue.key}}'} to check the triggering work item automatically, or enter a specific key like PLAT-33510.
            </HelperMessage>
          </Stack>
        )}

        {moduleKey === 'scan-issue-and-docs' ? (
          <Stack space="space.075">
            <Label labelFor={getFieldId('pageId')}>Confluence page ID (optional)</Label>
            <Textfield {...bindField('pageId')} placeholder="Leave blank to scan the Jira work item & its linked pages" />
            {errorText(invalidInputs.pageId) ? <ErrorMessage>{errorText(invalidInputs.pageId)}</ErrorMessage> : null}
          </Stack>
        ) : null}

        {moduleKey === 'export-release-attestation' ? (
          <Stack space="space.075">
            <Label labelFor={getFieldId('projectKey')}>Project key for compliance snapshot (optional)</Label>
            <Textfield {...bindField('projectKey')} placeholder="Leave blank for a work-item attestation" />
            {errorText(invalidInputs.projectKey) ? <ErrorMessage>{errorText(invalidInputs.projectKey)}</ErrorMessage> : null}
          </Stack>
        ) : null}

        {moduleKey === 'evaluate-release-readiness' ? (
          <Text size="small" color="color.text.subtlest">
            Outputs smart values: <Code>{'{{fetchedShipgateReadiness.verdict}}'}</Code>,{' '}
            <Code>{'{{fetchedShipgateReadiness.shipConfidence}}'}</Code>,{' '}
            <Code>{'{{fetchedShipgateReadiness.openSecrets}}'}</Code>,{' '}
            <Code>{'{{fetchedShipgateReadiness.activeGates}}'}</Code>.
          </Text>
        ) : null}
      </Stack>
    </Form>
  );
}

function AutomationConfig() {
  const context = useProductContext() as AutomationContext | undefined;
  if (!context) return <Loading label="Loading ShipGate action configuration…" />;
  if (isLicenseBlocked(context)) {
    return (
      <SectionMessage appearance="warning" title="Marketplace license inactive">
        <Text>{LICENSE_INACTIVE_MESSAGE}</Text>
      </SectionMessage>
    );
  }
  const moduleKey = (context.moduleKey ?? 'evaluate-release-readiness') as ActionKey;
  return <AutomationForm moduleKey={moduleKey} extension={context.extension} />;
}

ForgeReconciler.render(
  <React.StrictMode>
    <AutomationConfig />
  </React.StrictMode>,
);
