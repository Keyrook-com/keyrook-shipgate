/**
 * Secret detector catalogue.
 *
 * Each detector is a high-precision pattern for one credential family. Provider
 * tokens with a fixed prefix are matched structurally; prefix-less secrets (AWS
 * secret keys, Cloudflare tokens, generic `.env` assignments) are only matched
 * next to a telling variable name and must also pass an entropy check.
 *
 * Every pattern is bounded (no unbounded nested quantifiers) so a hostile
 * page body cannot trigger catastrophic regex backtracking.
 */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM';

export type MatchGroups = ReadonlyArray<string | undefined>;

export interface Detector {
  readonly id: string;
  readonly name: string;
  readonly severity: Severity;
  /** Source compiled with the `g` and `d` flags by the scanner. */
  readonly pattern: RegExp;
  /** Capture group that holds the secret value. */
  readonly group: number;
  /** Anchored pattern for the non-secret prefix kept visible when masking (e.g. `ghp_`). */
  readonly prefix?: RegExp;
  /** Minimum Shannon entropy (bits/char) of the secret body after the prefix. */
  readonly minEntropy?: number;
  /** When false the masked preview never shows the last four characters. */
  readonly revealSuffix: boolean;
  /** Extra structural validation; return false to discard the match. */
  readonly validate?: (secret: string, groups: MatchGroups) => boolean;
  /** Custom display preview built from already-masked parts. Must not contain the secret. */
  readonly preview?: (masked: string, groups: MatchGroups) => string;
  /** Lower wins when two detectors claim overlapping text. */
  readonly priority: number;
  readonly remediation: string;
}

const L = '(?<![A-Za-z0-9_-])';
const R = '(?![A-Za-z0-9_-])';

type DetectorSpec = Omit<Detector, 'pattern' | 'group' | 'priority' | 'revealSuffix'> & {
  source: string;
  flags?: string;
  group?: number;
  priority?: number;
  revealSuffix?: boolean;
};

function define(spec: DetectorSpec): Detector {
  const { source, flags = '', group = 1, priority = 10, revealSuffix = true, ...rest } = spec;
  return { ...rest, pattern: new RegExp(source, flags), group, priority, revealSuffix };
}

const ROTATE = 'Then click "Mark rotated" in ShipGate and remove the value from the ticket or page history.';

function looksLikeJwt(secret: string): boolean {
  const header = secret.split('.')[0];
  if (!header) return false;
  try {
    const decoded: unknown = JSON.parse(Buffer.from(header, 'base64url').toString('utf8'));
    return typeof decoded === 'object' && decoded !== null && typeof (decoded as { alg?: unknown }).alg === 'string';
  } catch {
    return false;
  }
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1', 'host.docker.internal']);
const PLACEHOLDER_PASSWORDS = new Set(['password', 'pass', 'passwd', 'pwd', 'secret', 'changeme', 'pa55word', 'p@ssw0rd']);

function isRealDatabaseCredential(password: string, groups: MatchGroups): boolean {
  const host = (groups[4] ?? '').toLowerCase();
  if (LOCAL_HOSTS.has(host) || host.endsWith('.local') || host.includes('example')) return false;
  return !PLACEHOLDER_PASSWORDS.has(password.toLowerCase());
}

function genericAssignmentIsSecret(value: string): boolean {
  // References to a secret store are the *right* way to handle secrets.
  if (/^(?:process\.env|os\.environ|env\.|secrets\.|vault:|arn:aws:|ssm:|https?:\/\/)/i.test(value)) return false;
  // Real credentials mix letters and digits; prose words and variable names don't.
  return /[0-9]/.test(value) && /[A-Za-z]/.test(value);
}

export const DETECTORS: readonly Detector[] = [
  define({
    id: 'aws-access-key-id',
    name: 'AWS access key ID',
    severity: 'HIGH',
    source: `${L}((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})${R}`,
    prefix: /^(?:AKIA|ASIA|ABIA|ACCA)/,
    minEntropy: 2.5,
    remediation: `Deactivate the access key in AWS IAM, create a replacement, and review CloudTrail for use of the old key. ${ROTATE}`,
  }),
  define({
    id: 'aws-secret-access-key',
    name: 'AWS secret access key',
    severity: 'CRITICAL',
    source: `(?:aws_?)?secret_?access_?key["']?\\s{0,4}[:=]\\s{0,4}["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])`,
    flags: 'i',
    minEntropy: 3.5,
    revealSuffix: true,
    remediation: `Delete the key pair in AWS IAM immediately, issue a new one through your secret manager, and audit CloudTrail. ${ROTATE}`,
  }),
  define({
    id: 'github-pat-classic',
    name: 'GitHub personal access token (classic)',
    severity: 'CRITICAL',
    source: `${L}(ghp_[A-Za-z0-9]{36})${R}`,
    prefix: /^ghp_/,
    minEntropy: 3.0,
    remediation: `Revoke the token at GitHub → Settings → Developer settings → Tokens, then create a fine-grained token with the least scopes. ${ROTATE}`,
  }),
  define({
    id: 'github-pat-fine-grained',
    name: 'GitHub fine-grained personal access token',
    severity: 'CRITICAL',
    source: `${L}(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})${R}`,
    prefix: /^github_pat_/,
    minEntropy: 3.0,
    remediation: `Revoke the token at GitHub → Settings → Developer settings → Fine-grained tokens and issue a new one. ${ROTATE}`,
  }),
  define({
    id: 'github-oauth-token',
    name: 'GitHub OAuth access token',
    severity: 'CRITICAL',
    source: `${L}(gho_[A-Za-z0-9]{36})${R}`,
    prefix: /^gho_/,
    minEntropy: 3.0,
    remediation: `Revoke the OAuth app authorization in GitHub and sign in again to get a fresh token. ${ROTATE}`,
  }),
  define({
    id: 'github-app-token',
    name: 'GitHub App / refresh token',
    severity: 'CRITICAL',
    source: `${L}((?:ghu|ghs|ghr)_[A-Za-z0-9]{36,76})${R}`,
    prefix: /^gh[usr]_/,
    minEntropy: 3.0,
    remediation: `Regenerate the GitHub App credentials (private key / client secret) and invalidate installation tokens. ${ROTATE}`,
  }),
  define({
    id: 'gitlab-pat',
    name: 'GitLab personal access token',
    severity: 'CRITICAL',
    source: `${L}(glpat-[A-Za-z0-9_-]{20,80})${R}`,
    prefix: /^glpat-/,
    minEntropy: 3.0,
    remediation: `Revoke the token in GitLab → Preferences → Access tokens and create a scoped replacement. ${ROTATE}`,
  }),
  define({
    id: 'openai-api-key',
    name: 'OpenAI API key',
    severity: 'CRITICAL',
    source: `${L}(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,250}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})${R}`,
    prefix: /^sk-(?:proj-|svcacct-|admin-)?/,
    minEntropy: 3.0,
    remediation: `Delete the key in the OpenAI dashboard → API keys, create a project-scoped key, and check usage for abuse. ${ROTATE}`,
  }),
  define({
    id: 'anthropic-api-key',
    name: 'Anthropic API key',
    severity: 'CRITICAL',
    source: `${L}(sk-ant-(?:api|admin)\\d{2}-[A-Za-z0-9_-]{80,120})${R}`,
    prefix: /^sk-ant-(?:api|admin)\d{2}-/,
    minEntropy: 3.0,
    remediation: `Disable the key in the Anthropic Console → API keys and create a new workspace-scoped key. ${ROTATE}`,
  }),
  define({
    id: 'stripe-live-key',
    name: 'Stripe live secret / restricted key',
    severity: 'CRITICAL',
    source: `${L}((?:sk|rk)_live_[A-Za-z0-9]{24,99})${R}`,
    prefix: /^(?:sk|rk)_live_/,
    minEntropy: 3.0,
    remediation: `Roll the key in the Stripe Dashboard → Developers → API keys (use "Roll key" with an expiry). ${ROTATE}`,
  }),
  define({
    id: 'stripe-test-key',
    name: 'Stripe test secret key',
    severity: 'MEDIUM',
    source: `${L}(sk_test_[A-Za-z0-9]{24,99})${R}`,
    prefix: /^sk_test_/,
    minEntropy: 3.0,
    remediation: `Roll the test key in the Stripe Dashboard; test keys still expose account metadata. ${ROTATE}`,
  }),
  define({
    id: 'slack-token',
    name: 'Slack bot / user / app token',
    severity: 'HIGH',
    source: `${L}(xox[abposr]-[A-Za-z0-9-]{10,250}|xapp-\\d-[A-Za-z0-9-]{10,250})${R}`,
    prefix: /^(?:xox[abposr]-|xapp-)/,
    minEntropy: 3.0,
    remediation: `Revoke the token from the Slack app's OAuth & Permissions page and reinstall the app. ${ROTATE}`,
  }),
  define({
    id: 'slack-webhook',
    name: 'Slack incoming webhook URL',
    severity: 'HIGH',
    source: `(https://hooks\\.slack\\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/]{20,120})`,
    prefix: /^https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\//,
    minEntropy: 3.0,
    remediation: `Regenerate the webhook in the Slack app's Incoming Webhooks settings. ${ROTATE}`,
  }),
  define({
    id: 'discord-webhook',
    name: 'Discord webhook URL',
    severity: 'HIGH',
    source: `(https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/\\d{5,30}/[A-Za-z0-9_-]{60,100})`,
    prefix: /^https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\//,
    minEntropy: 3.0,
    remediation: `Delete the webhook in Discord → Server settings → Integrations and create a new one. ${ROTATE}`,
  }),
  define({
    id: 'cloudflare-api-token',
    name: 'Cloudflare API token',
    severity: 'HIGH',
    source: `(?<![A-Za-z0-9])(?:cloudflare|cf)[A-Za-z0-9_ .-]{0,20}?(?:token|key)["']?\\s{0,4}[:=]\\s{0,4}["']?([A-Za-z0-9_-]{40})${R}`,
    flags: 'i',
    minEntropy: 3.5,
    remediation: `Roll or delete the token in Cloudflare → My Profile → API Tokens. ${ROTATE}`,
  }),
  define({
    id: 'atlassian-api-token',
    name: 'Atlassian API token',
    severity: 'CRITICAL',
    source: `${L}(ATATT3[A-Za-z0-9_=-]{150,250})${R}`,
    prefix: /^ATATT3/,
    minEntropy: 3.0,
    remediation: `Revoke the token at id.atlassian.com → Security → API tokens and create a new one with an expiry. ${ROTATE}`,
  }),
  define({
    id: 'bitbucket-app-password',
    name: 'Bitbucket app password / access token',
    severity: 'HIGH',
    source: `${L}(ATBB[A-Za-z0-9_=.-]{28,120})${R}`,
    prefix: /^ATBB/,
    minEntropy: 3.0,
    remediation: `Revoke the app password in Bitbucket → Personal settings → App passwords. ${ROTATE}`,
  }),
  define({
    id: 'private-key',
    name: 'Private key (PEM / OpenSSH)',
    severity: 'CRITICAL',
    source:
      '(-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----' +
      '(?:[\\s\\S]{1,8000}?-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----|\\s{0,4}[A-Za-z0-9+/=]{40,8000}))',
    prefix: /^-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----/,
    revealSuffix: false,
    remediation: `Treat the key pair as compromised: revoke it everywhere it is trusted (servers, deploy keys, CAs) and generate a new pair. ${ROTATE}`,
  }),
  define({
    id: 'jwt',
    name: 'JSON Web Token',
    severity: 'MEDIUM',
    source: `${L}(eyJ[A-Za-z0-9_-]{8,2000}\\.eyJ[A-Za-z0-9_-]{8,4000}\\.[A-Za-z0-9_-]{16,1000})${R}`,
    prefix: /^eyJ/,
    minEntropy: 3.0,
    validate: (secret) => looksLikeJwt(secret),
    remediation: `Revoke the session or rotate the signing key if the token is long-lived; never paste bearer tokens into tickets. ${ROTATE}`,
  }),
  define({
    id: 'database-connection-string',
    name: 'Database connection string with password',
    severity: 'CRITICAL',
    source:
      '((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?|mssql|sqlserver)://)' +
      '([^:\\s/@\'"]{1,128}):([^@\\s\'"]{3,256})@([^\\s/:?#\'"<>]{1,253})',
    flags: 'i',
    group: 3,
    revealSuffix: false,
    validate: isRealDatabaseCredential,
    preview: (masked, groups) => `${groups[1] ?? ''}${groups[2] ?? ''}:${masked}@${groups[4] ?? ''}`,
    remediation: `Change the database user's password, update it in your secret manager, and restrict network access to the host. ${ROTATE}`,
  }),
  define({
    id: 'google-api-key',
    name: 'Google API key',
    severity: 'HIGH',
    source: `${L}(AIza[0-9A-Za-z_-]{35})${R}`,
    prefix: /^AIza/,
    minEntropy: 3.0,
    remediation: `Delete or restrict the key in Google Cloud Console → APIs & Services → Credentials. ${ROTATE}`,
  }),
  define({
    id: 'google-oauth-client-secret',
    name: 'Google OAuth client secret',
    severity: 'HIGH',
    source: `${L}(GOCSPX-[A-Za-z0-9_-]{28})${R}`,
    prefix: /^GOCSPX-/,
    minEntropy: 3.0,
    remediation: `Reset the client secret in Google Cloud Console → Credentials → OAuth client. ${ROTATE}`,
  }),
  define({
    id: 'npm-token',
    name: 'npm access token',
    severity: 'CRITICAL',
    source: `${L}(npm_[A-Za-z0-9]{36})${R}`,
    prefix: /^npm_/,
    minEntropy: 3.0,
    remediation: `Revoke the token with \`npm token revoke\` or on npmjs.com, then check recent package publishes. ${ROTATE}`,
  }),
  define({
    id: 'pypi-token',
    name: 'PyPI API token',
    severity: 'CRITICAL',
    source: `${L}(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,250})${R}`,
    prefix: /^pypi-/,
    minEntropy: 3.0,
    remediation: `Remove the token on pypi.org → Account settings → API tokens and review release history. ${ROTATE}`,
  }),
  define({
    id: 'sendgrid-api-key',
    name: 'SendGrid API key',
    severity: 'HIGH',
    source: `${L}(SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43})${R}`,
    prefix: /^SG\./,
    minEntropy: 3.0,
    remediation: `Delete the key in SendGrid → Settings → API Keys and create a restricted replacement. ${ROTATE}`,
  }),
  define({
    id: 'twilio-api-key',
    name: 'Twilio API key SID',
    severity: 'HIGH',
    source: `${L}(SK[0-9a-f]{32})${R}`,
    prefix: /^SK/,
    minEntropy: 3.0,
    remediation: `Delete the API key in the Twilio Console → Account → API keys. ${ROTATE}`,
  }),
  define({
    id: 'huggingface-token',
    name: 'Hugging Face access token',
    severity: 'HIGH',
    source: `${L}(hf_[A-Za-z0-9]{34,40})${R}`,
    prefix: /^hf_/,
    minEntropy: 3.0,
    remediation: `Invalidate the token at huggingface.co → Settings → Access Tokens. ${ROTATE}`,
  }),
  define({
    id: 'azure-storage-account-key',
    name: 'Azure Storage account key',
    severity: 'CRITICAL',
    source: `AccountKey=([A-Za-z0-9+/]{86}==)`,
    minEntropy: 3.5,
    preview: (masked) => `AccountKey=${masked}`,
    remediation: `Rotate the storage account access key in the Azure portal and move clients to Entra ID or SAS tokens. ${ROTATE}`,
  }),
  define({
    id: 'digitalocean-token',
    name: 'DigitalOcean token',
    severity: 'CRITICAL',
    source: `${L}(do[pro]_v1_[a-f0-9]{64})${R}`,
    prefix: /^do[pro]_v1_/,
    minEntropy: 3.0,
    remediation: `Revoke the token in DigitalOcean → API → Tokens. ${ROTATE}`,
  }),
  define({
    id: 'shopify-token',
    name: 'Shopify access token',
    severity: 'HIGH',
    source: `${L}(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})${R}`,
    prefix: /^shp(?:at|ca|pa|ss)_/,
    minEntropy: 3.0,
    remediation: `Uninstall/reinstall the custom app or rotate the shared secret in Shopify admin. ${ROTATE}`,
  }),
  define({
    id: 'linear-api-key',
    name: 'Linear API key',
    severity: 'HIGH',
    source: `${L}(lin_api_[A-Za-z0-9]{40})${R}`,
    prefix: /^lin_api_/,
    minEntropy: 3.0,
    remediation: `Revoke the key in Linear → Settings → API. ${ROTATE}`,
  }),
  define({
    id: 'generic-secret-assignment',
    name: 'Secret-looking value assigned to a credential variable',
    severity: 'MEDIUM',
    source:
      '(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{0,40}?(?:secret|token|passwd|password|pwd|api[_-]?key|apikey|access[_-]?key|' +
      'private[_-]?key|client[_-]?secret|auth[_-]?key|credentials?)[A-Za-z0-9_.-]{0,40})["\']?\\s{0,4}[:=]\\s{0,4}["\']?' +
      '([^\\s"\'`,;<>]{12,200})',
    flags: 'i',
    group: 2,
    priority: 100,
    minEntropy: 3.2,
    revealSuffix: false,
    validate: genericAssignmentIsSecret,
    remediation: `Move the value into a secret manager or CI secret, rotate it at its issuer, and reference it by name instead. ${ROTATE}`,
  }),
];

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
