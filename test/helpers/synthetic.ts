/**
 * Deterministic synthetic credentials for tests.
 *
 * Values are assembled at runtime from a seeded PRNG, so no realistic secret
 * literal is ever committed (keeps GitHub push protection and our own repo
 * scan quiet) while every detector still sees a structurally valid token.
 */

export const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
export const UPPER_ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
export const HEX = '0123456789abcdef';
export const DIGITS = '0123456789';
export const B64 = `${ALNUM}+/`;
export const URLSAFE = `${ALNUM}_-`;

/** mulberry32: tiny, fast, deterministic. */
export function seeded(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function makeRandom(seed: number) {
  const next = seeded(seed);
  return (length: number, alphabet: string = ALNUM): string => {
    let out = '';
    for (let i = 0; i < length; i += 1) out += alphabet[Math.floor(next() * alphabet.length)];
    return out;
  };
}

const b64url = (value: string) => Buffer.from(value, 'utf8').toString('base64url');

export interface Sample {
  ruleId: string;
  /** The exact secret value the detector should capture. */
  secret: string;
  /** Realistic surrounding text the secret is pasted into. */
  text: string;
}

/** One sample per detector in the catalogue. */
export function buildSamples(seed = 2026): Sample[] {
  const r = makeRandom(seed);
  const pemBody = Array.from({ length: 6 }, () => r(64, B64)).join('\n');
  const samples: Array<[string, string, (s: string) => string]> = [
    ['aws-access-key-id', `AKIA${r(16, UPPER_ALNUM)}`, (s) => `Use access key ${s} for the deploy role.`],
    ['aws-secret-access-key', r(40, B64), (s) => `[default]\naws_secret_access_key = ${s}\n`],
    ['github-pat-classic', `ghp_${r(36)}`, (s) => `CI was failing so I set GITHUB_TOKEN=${s} in the runner`],
    ['github-pat-fine-grained', `github_pat_${r(22)}_${r(59)}`, (s) => `token: ${s}`],
    ['github-oauth-token', `gho_${r(36)}`, (s) => `oauth ${s}`],
    ['github-app-token', `ghs_${r(36)}`, (s) => `installation token ${s} expires in 1h`],
    ['gitlab-pat', `glpat-${r(20, URLSAFE)}`, (s) => `git clone https://oauth2:${s}@gitlab.com/acme/app.git`],
    ['openai-api-key', `sk-proj-${r(120, URLSAFE)}`, (s) => `OPENAI_API_KEY="${s}"`],
    ['anthropic-api-key', `sk-ant-api03-${r(95, URLSAFE)}`, (s) => `ANTHROPIC_API_KEY=${s}`],
    ['stripe-live-key', `sk_live_${r(40)}`, (s) => `Stripe key for prod: ${s}`],
    ['stripe-test-key', `sk_test_${r(40)}`, (s) => `stripe test ${s}`],
    ['slack-token', `xoxb-${r(11, DIGITS)}-${r(12, DIGITS)}-${r(24)}`, (s) => `SLACK_BOT=${s}`],
    ['slack-webhook', `https://hooks.slack.com/services/T${r(10, UPPER_ALNUM)}/B${r(10, UPPER_ALNUM)}/${r(24)}`, (s) => `Alerts go to ${s}`],
    ['discord-webhook', `https://discord.com/api/webhooks/${r(18, DIGITS)}/${r(68, URLSAFE)}`, (s) => `hook ${s}`],
    ['cloudflare-api-token', r(40, URLSAFE), (s) => `CLOUDFLARE_API_TOKEN=${s}`],
    ['atlassian-api-token', `ATATT3${r(180, URLSAFE)}`, (s) => `curl -u bot@acme.dev:${s} https://acme.atlassian.net`],
    ['bitbucket-app-password', `ATBB${r(32)}`, (s) => `bitbucket password ${s}`],
    ['private-key', `-----BEGIN ${'RSA PRIVATE'} KEY-----\n${pemBody}\n-----END ${'RSA PRIVATE'} KEY-----`, (s) => `Key for bastion:\n${s}\n`],
    [
      'jwt',
      `${b64url('{"alg":"HS256","typ":"JWT"}')}.${b64url('{"sub":"svc-deploy","iat":1765000000}')}.${r(43, URLSAFE)}`,
      (s) => `Authorization: Bearer ${s}`,
    ],
    ['database-connection-string', r(20), (s) => `DATABASE_URL=postgres://app_user:${s}@db.prod.internal:5432/app`],
    ['google-api-key', `AIza${r(35, URLSAFE)}`, (s) => `maps key ${s}`],
    ['google-oauth-client-secret', `GOCSPX-${r(28, URLSAFE)}`, (s) => `client secret ${s}`],
    ['npm-token', `npm_${r(36)}`, (s) => `//registry.npmjs.org/:_authToken=${s}`],
    ['pypi-token', `pypi-AgEIcHlwaS5vcmc${r(60, URLSAFE)}`, (s) => `twine upload -p ${s}`],
    ['sendgrid-api-key', `SG.${r(22, URLSAFE)}.${r(43, URLSAFE)}`, (s) => `mail key ${s}`],
    ['twilio-api-key', `SK${r(32, HEX)}`, (s) => `twilio ${s}`],
    ['huggingface-token', `hf_${r(34)}`, (s) => `HF_TOKEN=${s}`],
    ['azure-storage-account-key', `${r(86, B64)}==`, (s) => `DefaultEndpointsProtocol=https;AccountName=shipgate;AccountKey=${s};EndpointSuffix=core.windows.net`],
    ['digitalocean-token', `dop_v1_${r(64, HEX)}`, (s) => `doctl auth init -t ${s}`],
    ['shopify-token', `shpat_${r(32, HEX)}`, (s) => `shopify ${s}`],
    ['linear-api-key', `lin_api_${r(40)}`, (s) => `linear ${s}`],
    ['xai-api-key', `xai-${r(80)}`, (s) => `XAI_API_KEY=${s}`],
    ['groq-api-key', `gsk_${r(52)}`, (s) => `GROQ_API_KEY=${s}`],
    ['perplexity-api-key', `pplx-${r(48)}`, (s) => `PERPLEXITY_API_KEY=${s}`],
    ['supabase-access-token', `sbp_${r(40, HEX)}`, (s) => `SUPABASE_ACCESS_TOKEN=${s}`],
    ['hashicorp-vault-token', `hvs.${r(32, URLSAFE)}`, (s) => `VAULT_TOKEN=${s}`],
    ['grafana-cloud-token', `glsa_${r(40, URLSAFE)}`, (s) => `GRAFANA_TOKEN=${s}`],
    ['postman-api-key', `PMAK-${r(24, HEX)}-${r(34, HEX)}`, (s) => `POSTMAN_API_KEY=${s}`],
    ['stripe-webhook-secret', `whsec_${r(36)}`, (s) => `STRIPE_WEBHOOK_SECRET=${s}`],
    ['datadog-api-key', r(32, HEX), (s) => `DD_API_KEY=${s}`],
    ['vercel-access-token', r(28), (s) => `VERCEL_TOKEN=${s}`],
    ['sentry-auth-token', `sntrys_${r(64, URLSAFE)}`, (s) => `SENTRY_AUTH_TOKEN=${s}`],
    ['resend-api-key', `re_${r(32)}`, (s) => `RESEND_API_KEY=${s}`],
    ['telegram-bot-token', `${r(9, DIGITS)}:AA${r(33, URLSAFE)}`, (s) => `TELEGRAM_BOT_TOKEN=${s}`],
    ['http-basic-auth', Buffer.from(`deploy:K9${r(14)}!`, 'utf8').toString('base64'), (s) => `curl -H "Authorization: Basic ${s}" https://api.acme.internal/v1`],
    ['curl-basic-auth', `P9${r(14)}!`, (s) => `curl -u deploy:${s} https://api.acme.internal/deploy`],
    ['gcp-service-account-key', r(40, HEX), (s) => `{"type": "service_account", "project_id": "shipgate-prod", "private_key_id": "${s}"}`],
    ['azure-sas-token', r(43, URLSAFE), (s) => `https://shipgate.blob.core.windows.net/releases?sv=2022-11-02&ss=b&srt=o&sp=r&sig=${s}`],
    ['aws-presigned-url', r(64, HEX), (s) => `https://releases.s3.amazonaws.com/v2.tgz?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=${s}`],
    ['docker-config-auth', Buffer.from(`registry_bot:K9${r(14)}!`, 'utf8').toString('base64'), (s) => `{"auths":{"ghcr.io":{"auth":"${s}"}}}`],
    ['kubernetes-secret-yaml', Buffer.from(`ghp_${r(36)}`, 'utf8').toString('base64'), (s) => `apiVersion: v1\nkind: Secret\ndata:\n  github_token: ${s}\n`],
    ['url-query-secret', `q9_${r(24)}`, (s) => `https://api.acme.internal/v2/export?api_key=${s}&format=json`],
    ['http-bearer-token', `tok_${r(32)}`, (s) => `curl -H "Authorization: Bearer ${s}" https://api.acme.internal/v1`],
    ['generic-secret-assignment', `Q7${r(18)}`, (s) => `SERVICE_PASSWORD=${s}`],
  ];
  return samples.map(([ruleId, secret, wrap]) => ({ ruleId, secret, text: wrap(secret) }));
}
