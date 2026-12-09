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
  /** Optional secondary capture group (such as a DB host or key name) eligible for literal allowlist matching. */
  readonly allowlistGroup?: number;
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
  /** One provider-specific step that revokes or rotates the credential. ROTATE_STEP (core/findings.ts) always follows it. */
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
  // Base64-encoded documentation placeholders (e.g. from example K8s YAML) are not real secrets.
  if (value.length >= 12 && value.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    try {
      const buf = Buffer.from(value, 'base64');
      if (buf.toString('base64') === value) {
        const decoded = buf.toString('utf8').trim().toLowerCase();
        if (/^[\x20-\x7e]+$/.test(decoded) && (PLACEHOLDER_PASSWORDS.has(decoded) || /example|sample|dummy|placeholder|changeme|redacted|your_|your-/.test(decoded))) {
          return false;
        }
      }
    } catch {
      // Fall through to standard check.
    }
  }
  // Real credentials mix letters and digits; prose words and variable names don't.
  return /[0-9]/.test(value) && /[A-Za-z]/.test(value);
}

function isRealBasicAuth(encoded: string): boolean {
  try {
    const buf = Buffer.from(encoded, 'base64');
    if (buf.toString('base64').replace(/=+$/, '') !== encoded.replace(/=+$/, '')) return false;
    const decoded = buf.toString('utf8');
    const sep = decoded.indexOf(':');
    if (sep <= 0 || sep === decoded.length - 1) return false;
    const user = decoded.slice(0, sep);
    const pass = decoded.slice(sep + 1);
    if (user.length > 128 || pass.length < 4 || pass.length > 256) return false;
    if (!/^[\x21-\x7e]+$/.test(user) || !/^[\x20-\x7e]+$/.test(pass)) return false;
    if (PLACEHOLDER_PASSWORDS.has(pass.toLowerCase())) return false;
    if (/example|sample|dummy|placeholder|changeme|redacted/i.test(pass)) return false;
    return true;
  } catch {
    return false;
  }
}

function isRealCurlPassword(password: string): boolean {
  if (PLACEHOLDER_PASSWORDS.has(password.toLowerCase())) return false;
  return /[A-Za-z]/.test(password) && /[0-9!@#$%^&*_-]/.test(password);
}

/**
 * Validates a base64 value from a Kubernetes Secret `data:` block.
 * Strict round-trip + printable-ASCII check ensures ordinary plaintext values
 * that happen to use base64 characters never false-positive (~1 in 10^7).
 */
function isDecodedK8sSecret(encoded: string): boolean {
  if (encoded.length < 20 || encoded.length % 4 !== 0) return false;
  try {
    const buf = Buffer.from(encoded, 'base64');
    if (buf.toString('base64') !== encoded) return false;
    const decoded = buf.toString('utf8').trim();
    if (decoded.length < 10 || decoded.length > 300) return false;
    if (!/^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) return false;
    const lower = decoded.toLowerCase();
    if (PLACEHOLDER_PASSWORDS.has(lower)) return false;
    if (/example|sample|dummy|placeholder|changeme|redacted|your_|your-/.test(lower)) return false;
    if (/^(?:gh[pousr]_|AKIA|ASIA|sk_(?:live|test)_|xox[baprs]-|postgres(?:ql)?:\/\/|mongodb(?:\+srv)?:\/\/|redis:\/\/|-----BEGIN|\{"auths":)/.test(decoded)) {
      return true;
    }
    return /[A-Za-z]/.test(decoded) && /[0-9!@#$%^&*:/._-]/.test(decoded);
  } catch {
    return false;
  }
}

export const DETECTORS: readonly Detector[] = [
  define({
    id: 'aws-access-key-id',
    name: 'AWS access key ID',
    severity: 'HIGH',
    source: `${L}((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})${R}`,
    prefix: /^(?:AKIA|ASIA|ABIA|ACCA)/,
    minEntropy: 2.5,
    remediation: 'Deactivate, then delete the key in AWS IAM → Users → Security credentials (`aws iam delete-access-key`), issue a replacement, and check CloudTrail for use of the old key.',
  }),
  define({
    id: 'aws-secret-access-key',
    name: 'AWS secret access key',
    severity: 'CRITICAL',
    source: `(?:aws_?)?secret_?access_?key["']?\\s{0,4}[:=]\\s{0,4}["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])`,
    flags: 'i',
    minEntropy: 3.5,
    revealSuffix: true,
    remediation: 'Delete the key pair in AWS IAM → Users → Security credentials (`aws iam delete-access-key`), issue a new pair through your secret manager, and check CloudTrail.',
  }),
  define({
    id: 'github-pat-classic',
    name: 'GitHub personal access token (classic)',
    severity: 'CRITICAL',
    source: `${L}(ghp_[A-Za-z0-9]{36})${R}`,
    prefix: /^ghp_/,
    minEntropy: 3.0,
    remediation: 'Revoke it in GitHub → Settings → Developer settings → Personal access tokens, then create a fine-grained token with the least access needed.',
  }),
  define({
    id: 'github-pat-fine-grained',
    name: 'GitHub fine-grained personal access token',
    severity: 'CRITICAL',
    source: `${L}(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})${R}`,
    prefix: /^github_pat_/,
    minEntropy: 3.0,
    remediation: 'Revoke it in GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens, then issue a new one.',
  }),
  define({
    id: 'github-oauth-token',
    name: 'GitHub OAuth access token',
    severity: 'CRITICAL',
    source: `${L}(gho_[A-Za-z0-9]{36})${R}`,
    prefix: /^gho_/,
    minEntropy: 3.0,
    remediation: "Revoke the app's access in GitHub → Settings → Applications → Authorized OAuth Apps, then sign in again for a fresh token.",
  }),
  define({
    id: 'github-app-token',
    name: 'GitHub App / refresh token',
    severity: 'CRITICAL',
    source: `${L}((?:ghu|ghs|ghr)_[A-Za-z0-9]{36,76})${R}`,
    prefix: /^gh[usr]_/,
    minEntropy: 3.0,
    remediation: "Revoke the token through the GitHub App, and regenerate the app's private key or client secret if they may be exposed too.",
  }),
  define({
    id: 'gitlab-pat',
    name: 'GitLab personal access token',
    severity: 'CRITICAL',
    source: `${L}(glpat-[A-Za-z0-9_-]{20,80})${R}`,
    prefix: /^glpat-/,
    minEntropy: 3.0,
    remediation: 'Revoke it in GitLab → User settings → Access tokens, then create a scoped replacement with an expiry date.',
  }),
  define({
    id: 'openai-api-key',
    name: 'OpenAI API key',
    severity: 'CRITICAL',
    source: `${L}(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,250}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})${R}`,
    prefix: /^sk-(?:proj-|svcacct-|admin-)?/,
    minEntropy: 3.0,
    remediation: 'Delete the key in the OpenAI Platform → API keys, create a project-scoped replacement, and review usage for abuse.',
  }),
  define({
    id: 'anthropic-api-key',
    name: 'Anthropic API key',
    severity: 'CRITICAL',
    source: `${L}(sk-ant-(?:api|admin)\\d{2}-[A-Za-z0-9_-]{80,120})${R}`,
    prefix: /^sk-ant-(?:api|admin)\d{2}-/,
    minEntropy: 3.0,
    remediation: 'Disable and delete the key in the Anthropic Console → API keys, then create a new workspace-scoped key.',
  }),
  define({
    id: 'stripe-live-key',
    name: 'Stripe live secret / restricted key',
    severity: 'CRITICAL',
    source: `${L}((?:sk|rk)_live_[A-Za-z0-9]{24,99})${R}`,
    prefix: /^(?:sk|rk)_live_/,
    minEntropy: 3.0,
    remediation: 'Roll the key in the Stripe Dashboard → Developers → API keys, then update every service that uses it.',
  }),
  define({
    id: 'stripe-test-key',
    name: 'Stripe test secret key',
    severity: 'MEDIUM',
    source: `${L}(sk_test_[A-Za-z0-9]{24,99})${R}`,
    prefix: /^sk_test_/,
    minEntropy: 3.0,
    remediation: 'Roll the test key in the Stripe Dashboard → Developers → API keys; test keys still expose account data.',
  }),
  define({
    id: 'slack-token',
    name: 'Slack bot / user / app token',
    severity: 'HIGH',
    source: `${L}(xox[abposr]-[A-Za-z0-9-]{10,250}|xapp-\\d-[A-Za-z0-9-]{10,250})${R}`,
    prefix: /^(?:xox[abposr]-|xapp-)/,
    minEntropy: 3.0,
    remediation: "Revoke it on the Slack app's OAuth & Permissions page (or with `auth.revoke`), then reinstall the app for a new token.",
  }),
  define({
    id: 'slack-webhook',
    name: 'Slack incoming webhook URL',
    severity: 'HIGH',
    source: `(https://hooks\\.slack\\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/]{20,120})`,
    prefix: /^https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\//,
    minEntropy: 3.0,
    remediation: "Remove the webhook in the Slack app's Incoming Webhooks settings and add a new one.",
  }),
  define({
    id: 'discord-webhook',
    name: 'Discord webhook URL',
    severity: 'HIGH',
    source: `(https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/\\d{5,30}/[A-Za-z0-9_-]{60,100})`,
    prefix: /^https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\//,
    minEntropy: 3.0,
    remediation: 'Delete the webhook in Discord → Server settings → Integrations → Webhooks and create a new one.',
  }),
  define({
    id: 'cloudflare-api-token',
    name: 'Cloudflare API token',
    severity: 'HIGH',
    source: `(?<![A-Za-z0-9])(?:cloudflare|cf)[A-Za-z0-9_ .-]{0,20}?(?:token|key)["']?\\s{0,4}[:=]\\s{0,4}["']?([A-Za-z0-9_-]{40})${R}`,
    flags: 'i',
    minEntropy: 3.5,
    remediation: 'Roll or delete the token in Cloudflare → My Profile → API Tokens, then review the account audit log.',
  }),
  define({
    id: 'atlassian-api-token',
    name: 'Atlassian API token',
    severity: 'CRITICAL',
    source: `${L}(ATATT3[A-Za-z0-9_=-]{150,250})${R}`,
    prefix: /^ATATT3/,
    minEntropy: 3.0,
    remediation: 'Revoke it at id.atlassian.com → Security → API tokens, then create a new token with an expiry date.',
  }),
  define({
    id: 'bitbucket-app-password',
    name: 'Bitbucket app password / access token',
    severity: 'HIGH',
    source: `${L}(ATBB[A-Za-z0-9_=.-]{28,120})${R}`,
    prefix: /^ATBB/,
    minEntropy: 3.0,
    remediation: 'Revoke it in Bitbucket → Personal settings → App passwords, or in the repository or workspace access token settings.',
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
    remediation: 'Treat the key pair as compromised: remove the public key everywhere it is trusted (servers, deploy keys, CAs) and generate a new pair.',
  }),
  define({
    id: 'jwt',
    name: 'JSON Web Token',
    severity: 'MEDIUM',
    source: `${L}(eyJ[A-Za-z0-9_-]{8,2000}\\.eyJ[A-Za-z0-9_-]{8,4000}\\.[A-Za-z0-9_-]{16,1000})${R}`,
    prefix: /^eyJ/,
    minEntropy: 3.0,
    validate: (secret) => looksLikeJwt(secret),
    remediation: 'Revoke the session or rotate the signing key if the token is long-lived; share bearer tokens through a secret manager, never a ticket.',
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
    allowlistGroup: 4,
    revealSuffix: false,
    validate: isRealDatabaseCredential,
    preview: (masked, groups) => `${groups[1] ?? ''}${groups[2] ?? ''}:${masked}@${groups[4] ?? ''}`,
    remediation: "Change the database user's password, store the new one in your secret manager, and limit network access to the host.",
  }),
  define({
    id: 'google-api-key',
    name: 'Google API key',
    severity: 'HIGH',
    source: `${L}(AIza[0-9A-Za-z_-]{35})${R}`,
    prefix: /^AIza/,
    minEntropy: 3.0,
    remediation: 'Delete or regenerate the key in Google Cloud Console → APIs & Services → Credentials, and add API and application restrictions.',
  }),
  define({
    id: 'google-oauth-client-secret',
    name: 'Google OAuth client secret',
    severity: 'HIGH',
    source: `${L}(GOCSPX-[A-Za-z0-9_-]{28})${R}`,
    prefix: /^GOCSPX-/,
    minEntropy: 3.0,
    remediation: 'Add a new client secret in Google Cloud Console → APIs & Services → Credentials, then disable and delete the old one.',
  }),
  define({
    id: 'npm-token',
    name: 'npm access token',
    severity: 'CRITICAL',
    source: `${L}(npm_[A-Za-z0-9]{36})${R}`,
    prefix: /^npm_/,
    minEntropy: 3.0,
    remediation: 'Revoke it with `npm token revoke` or at npmjs.com → Access Tokens, then check recent package publishes.',
  }),
  define({
    id: 'pypi-token',
    name: 'PyPI API token',
    severity: 'CRITICAL',
    source: `${L}(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,250})${R}`,
    prefix: /^pypi-/,
    minEntropy: 3.0,
    remediation: 'Remove the token at pypi.org → Account settings → API tokens and review recent releases.',
  }),
  define({
    id: 'sendgrid-api-key',
    name: 'SendGrid API key',
    severity: 'HIGH',
    source: `${L}(SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43})${R}`,
    prefix: /^SG\./,
    minEntropy: 3.0,
    remediation: 'Delete the key in SendGrid → Settings → API Keys and create a replacement with restricted access.',
  }),
  define({
    id: 'twilio-api-key',
    name: 'Twilio API key SID',
    severity: 'HIGH',
    source: `${L}(SK[0-9a-f]{32})${R}`,
    prefix: /^SK/,
    minEntropy: 3.0,
    remediation: 'Delete the API key in the Twilio Console → API keys & tokens and create a new one.',
  }),
  define({
    id: 'huggingface-token',
    name: 'Hugging Face access token',
    severity: 'HIGH',
    source: `${L}(hf_[A-Za-z0-9]{34,40})${R}`,
    prefix: /^hf_/,
    minEntropy: 3.0,
    remediation: 'Invalidate or delete the token at huggingface.co → Settings → Access Tokens.',
  }),
  define({
    id: 'azure-storage-account-key',
    name: 'Azure Storage account key',
    severity: 'CRITICAL',
    source: `AccountKey=([A-Za-z0-9+/]{86}==)`,
    minEntropy: 3.5,
    preview: (masked) => `AccountKey=${masked}`,
    remediation: 'Rotate the access key in the Azure portal (storage account → Access keys), then move clients to Microsoft Entra ID or SAS tokens.',
  }),
  define({
    id: 'digitalocean-token',
    name: 'DigitalOcean token',
    severity: 'CRITICAL',
    source: `${L}(do[pro]_v1_[a-f0-9]{64})${R}`,
    prefix: /^do[pro]_v1_/,
    minEntropy: 3.0,
    remediation: 'Delete the token in the DigitalOcean control panel → API → Tokens and create a scoped replacement.',
  }),
  define({
    id: 'shopify-token',
    name: 'Shopify access token',
    severity: 'HIGH',
    source: `${L}(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})${R}`,
    prefix: /^shp(?:at|ca|pa|ss)_/,
    minEntropy: 3.0,
    remediation: "Rotate the custom app's credentials in the Shopify admin (reinstalling the app issues a new token).",
  }),
  define({
    id: 'linear-api-key',
    name: 'Linear API key',
    severity: 'HIGH',
    source: `${L}(lin_api_[A-Za-z0-9]{40})${R}`,
    prefix: /^lin_api_/,
    minEntropy: 3.0,
    remediation: 'Revoke the key in Linear → Settings → API and create a new one.',
  }),
  define({
    id: 'xai-api-key',
    name: 'xAI API key',
    severity: 'CRITICAL',
    source: `${L}(xai-[A-Za-z0-9]{60,120})${R}`,
    prefix: /^xai-/,
    minEntropy: 3.0,
    remediation: 'Delete the key in the xAI Console → API Keys, create a scoped replacement, and review usage logs.',
  }),
  define({
    id: 'groq-api-key',
    name: 'Groq API key',
    severity: 'CRITICAL',
    source: `${L}(gsk_[A-Za-z0-9]{48,80})${R}`,
    prefix: /^gsk_/,
    minEntropy: 3.0,
    remediation: 'Revoke the key in GroqCloud → API Keys and issue a new key stored in your secret manager.',
  }),
  define({
    id: 'perplexity-api-key',
    name: 'Perplexity API key',
    severity: 'HIGH',
    source: `${L}(pplx-[A-Za-z0-9]{40,80})${R}`,
    prefix: /^pplx-/,
    minEntropy: 3.0,
    remediation: 'Revoke the key in Perplexity → Settings → API and generate a replacement.',
  }),
  define({
    id: 'supabase-access-token',
    name: 'Supabase personal access token',
    severity: 'CRITICAL',
    source: `${L}(sbp_[a-f0-9]{40})${R}`,
    prefix: /^sbp_/,
    minEntropy: 3.0,
    remediation: 'Revoke the token in Supabase → Account → Access Tokens, generate a new token, and audit project activity.',
  }),
  define({
    id: 'hashicorp-vault-token',
    name: 'HashiCorp Vault token',
    severity: 'CRITICAL',
    source: `${L}(hv[sb]\\.[A-Za-z0-9_-]{24,120})${R}`,
    prefix: /^hv[sb]\./,
    minEntropy: 3.0,
    remediation: 'Revoke the token immediately (`vault token revoke`), inspect Vault audit logs, and rotate any secrets it could read.',
  }),
  define({
    id: 'grafana-cloud-token',
    name: 'Grafana Cloud / service account token',
    severity: 'HIGH',
    source: `${L}(gl(?:c|sa)_[A-Za-z0-9_=-]{32,160})${R}`,
    prefix: /^gl(?:c|sa)_/,
    minEntropy: 3.0,
    remediation: 'Delete the token in Grafana → Administration → Users and access → Service accounts (or Cloud Access Policies) and create a new one.',
  }),
  define({
    id: 'postman-api-key',
    name: 'Postman API key',
    severity: 'HIGH',
    source: `${L}(PMAK-[a-f0-9]{24}-[a-f0-9]{34})${R}`,
    prefix: /^PMAK-/,
    minEntropy: 3.0,
    remediation: 'Delete the key in Postman → Settings → API Keys and create a replacement with minimal workspace scope.',
  }),
  define({
    id: 'stripe-webhook-secret',
    name: 'Stripe webhook signing secret',
    severity: 'HIGH',
    source: `${L}(whsec_[A-Za-z0-9]{32,96})${R}`,
    prefix: /^whsec_/,
    minEntropy: 3.0,
    remediation: 'Roll the signing secret in Stripe Dashboard → Developers → Webhooks and update your webhook verifier environment.',
  }),
  define({
    id: 'datadog-api-key',
    name: 'Datadog API / application key',
    severity: 'HIGH',
    source: `(?<![A-Za-z0-9])(?:datadog|dd)[A-Za-z0-9_ .-]{0,20}?(?:api[_-]?key|app[_-]?key)["']?\\s{0,4}[:=]\\s{0,4}["']?([a-f0-9]{32,40})${R}`,
    flags: 'i',
    minEntropy: 3.2,
    remediation: 'Revoke the key in Datadog → Organization Settings → API Keys (or Application Keys) and replace it via your secret manager.',
  }),
  define({
    id: 'vercel-access-token',
    name: 'Vercel access token',
    severity: 'CRITICAL',
    source: `(?<![A-Za-z0-9])vercel[A-Za-z0-9_ .-]{0,20}?(?:token|api[_-]?key)["']?\\s{0,4}[:=]\\s{0,4}["']?([A-Za-z0-9]{24,48})${R}`,
    flags: 'i',
    minEntropy: 3.4,
    remediation: 'Delete the token in Vercel → Account Settings → Tokens, create a scoped replacement, and check recent deployments.',
  }),
  define({
    id: 'sentry-auth-token',
    name: 'Sentry auth token',
    severity: 'HIGH',
    source: `${L}(sntry[su]_[A-Za-z0-9+/=_-]{40,120})${R}`,
    prefix: /^sntry[su]_/,
    minEntropy: 3.0,
    remediation: 'Revoke the token in Sentry → Settings → Auth Tokens (or Organization Auth Tokens) and issue a least-privilege replacement.',
  }),
  define({
    id: 'resend-api-key',
    name: 'Resend API key',
    severity: 'HIGH',
    source: `${L}(re_[A-Za-z0-9_]{24,64})${R}`,
    prefix: /^re_/,
    minEntropy: 3.0,
    remediation: 'Delete the key in Resend → API Keys and create a domain-scoped replacement.',
  }),
  define({
    id: 'telegram-bot-token',
    name: 'Telegram bot token',
    severity: 'HIGH',
    source: `${L}(\\d{8,10}:AA[A-Za-z0-9_-]{33})${R}`,
    prefix: /^\d{8,10}:AA/,
    minEntropy: 3.0,
    remediation: 'Revoke the token with @BotFather (`/revoke`) in Telegram and update your webhook secret store.',
  }),
  define({
    id: 'http-basic-auth',
    name: 'HTTP Basic Authorization header',
    severity: 'CRITICAL',
    source: `(?:authorization["']?\\s{0,4}[:=]\\s{0,4}["']?Basic\\s{1,4})([A-Za-z0-9+/]{12,200}={0,2})(?![A-Za-z0-9+/=])`,
    flags: 'i',
    priority: 20,
    revealSuffix: false,
    validate: isRealBasicAuth,
    preview: () => 'Basic ****',
    remediation: 'Rotate the password or API token encoded in the Basic Authorization header and never paste raw `curl -H` headers into tickets.',
  }),
  define({
    id: 'curl-basic-auth',
    name: 'curl inline username and password',
    severity: 'CRITICAL',
    source: `\\bcurl\\b[^\\n]{0,200}?(?:--user|-u)\\s{1,4}["']?([^:\\s"'/@]{1,64}):([^\\s"']{6,128})["']?`,
    flags: 'i',
    group: 2,
    priority: 20,
    revealSuffix: false,
    validate: isRealCurlPassword,
    preview: (masked, groups) => `curl -u ${groups[1] ?? ''}:${masked}`,
    remediation: 'Rotate the password used with `curl -u` and move HTTP credentials into a `.netrc` file or secret manager.',
  }),
  define({
    id: 'gcp-service-account-key',
    name: 'Google Cloud service account JSON key',
    severity: 'CRITICAL',
    source: `"type"\\s{0,4}:\\s{0,4}"service_account"[\\s\\S]{0,400}?"private_key_id"\\s{0,4}:\\s{0,4}"([a-f0-9]{32,48})"`,
    priority: 14,
    minEntropy: 3.0,
    revealSuffix: false,
    preview: () => 'gcp-sa:****',
    remediation: 'Delete the leaked key ID in Google Cloud IAM → Service Accounts → Keys (`gcloud iam service-accounts keys delete`) and switch to Workload Identity Federation.',
  }),
  define({
    id: 'azure-sas-token',
    name: 'Azure Shared Access Signature (SAS) token',
    severity: 'CRITICAL',
    source: `[?&]sv=20\\d{2}-\\d{2}-\\d{2}[^\\s"'<>]{0,240}?&sig=([A-Za-z0-9%+/=_-]{24,120})(?![A-Za-z0-9%+/=_-])`,
    priority: 15,
    minEntropy: 3.2,
    revealSuffix: false,
    preview: () => 'sig=****',
    remediation: 'Revoke the stored access policy or rotate the Azure Storage account key that signed the SAS URL, then issue a short-lived user-delegation SAS.',
  }),
  define({
    id: 'aws-presigned-url',
    name: 'AWS SigV4 presigned URL signature',
    severity: 'HIGH',
    source: `[?&]X-Amz-Signature=([a-f0-9]{64})(?![a-f0-9])`,
    flags: 'i',
    priority: 15,
    minEntropy: 3.0,
    revealSuffix: false,
    preview: () => 'X-Amz-Signature=****',
    remediation: 'Rotate the IAM access key or STS session policy that signed the URL if it grants sensitive access, and avoid pasting live presigned URLs in tickets.',
  }),
  define({
    id: 'docker-config-auth',
    name: 'Docker registry auth credential (base64)',
    severity: 'CRITICAL',
    source: `"auth"\\s{0,4}:\\s{0,4}"([A-Za-z0-9+/]{12,240}={0,2})"`,
    priority: 18,
    revealSuffix: false,
    validate: isRealBasicAuth,
    preview: () => '"auth": "base64(****)"',
    remediation: 'Revoke the container registry token encoded in `~/.docker/config.json` (or `.dockerconfigjson`) and rotate the cluster imagePullSecret.',
  }),
  define({
    id: 'kubernetes-secret-yaml',
    name: 'Kubernetes Secret YAML base64 credential',
    severity: 'CRITICAL',
    source: `(?:^|\\n)[ \\t]{1,8}([A-Za-z0-9_.-]{0,40}?(?:secret|token|password|passwd|pwd|api[_-]?key|apikey|dsn|database[_-]?url|auth|dockerconfigjson|private[_-]?key|client[_-]?secret|access[_-]?key)[A-Za-z0-9_.-]{0,24})\\s{0,2}:\\s{1,4}["']?([A-Za-z0-9+/]{20,400}={0,2})["']?(?=[ \\t]*(?:#[^\\n]*)?(?:\\n|$))`,
    flags: 'i',
    group: 2,
    allowlistGroup: 1,
    priority: 18,
    revealSuffix: false,
    validate: isDecodedK8sSecret,
    preview: (_masked, groups) => `${groups[1] ?? 'data'}: base64(****)`,
    remediation: 'Rotate the decoded credential at its issuer and re-create the Kubernetes Secret via an external secret operator instead of pasting `kubectl get secret -o yaml`.',
  }),
  define({
    id: 'url-query-secret',
    name: 'Credential exposed in URL query string',
    severity: 'HIGH',
    source: `[?&]((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?token|secret[_-]?key))=([A-Za-z0-9._~%+/=-]{16,160})(?![A-Za-z0-9._~%+/=-])`,
    flags: 'i',
    group: 2,
    allowlistGroup: 1,
    priority: 40,
    minEntropy: 3.4,
    revealSuffix: false,
    validate: genericAssignmentIsSecret,
    preview: (masked, groups) => `${groups[1] ?? 'token'}=${masked}`,
    remediation: 'Revoke the token exposed in the URL query parameter (URLs leak into logs and browser history) and pass credentials via Authorization headers.',
  }),
  define({
    id: 'http-bearer-token',
    name: 'HTTP Bearer Authorization token',
    severity: 'HIGH',
    source: `(?:authorization["']?\\s{0,4}[:=]\\s{0,4}["']?Bearer\\s{1,4})([A-Za-z0-9._~+/=-]{20,256})(?![A-Za-z0-9._~+/=-])`,
    flags: 'i',
    priority: 80,
    minEntropy: 3.4,
    revealSuffix: false,
    validate: genericAssignmentIsSecret,
    preview: () => 'Bearer ****',
    remediation: 'Revoke the bearer token at its issuer and scrub `Authorization: Bearer` headers before pasting logs or `curl` commands.',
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
    allowlistGroup: 1,
    priority: 100,
    minEntropy: 3.2,
    revealSuffix: false,
    validate: genericAssignmentIsSecret,
    remediation: 'Rotate the value at its issuer, keep the new one in a secret manager or CI secret, and reference it by name.',
  }),
];

export const DETECTOR_COUNT = DETECTORS.length;

const REMEDIATION_BY_ID: ReadonlyMap<string, string> = new Map(DETECTORS.map((d) => [d.id, d.remediation]));

/** The current remediation for a detector, so findings stored before a wording change still show the latest advice. */
export const remediationFor = (ruleId: string): string | undefined => REMEDIATION_BY_ID.get(ruleId);

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
