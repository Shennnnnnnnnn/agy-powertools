import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import vm from 'node:vm';
import { createAccountsStore } from '../lib/accounts.mjs';
import { createQuotaTracker } from '../lib/quota.mjs';
import { extractCredentialMeta } from '../lib/credential-vault.mjs';
import {
  buildAntigravityUserAgent,
  createInactiveQuotaRefresher,
  discoverAntigravityOAuthClients,
  extractOAuthMaterialFromFile,
  normalizeLicensesTier,
  normalizeLoadCodeAssistTier,
  normalizeQuotaResponse,
  parseOAuthCredentialEnvelope
} from '../lib/account-quota-refresh.mjs';
import {
  ACCOUNTS_EXPORT_FORMAT,
  exportAccountsBundle,
  inspectImportedAccountsBundle,
  parseImportedAccountsBundle
} from '../lib/account-transfer.mjs';
import {
  createSettingsStore,
  DEFAULT_SETTINGS,
  exportSettingsPayload,
  INACTIVE_QUOTA_REFRESH_INTERVALS,
  NON_PORTABLE_SETTING_KEYS
} from '../lib/settings.mjs';
import { collectPackage, validatePackage } from '../lib/package.mjs';
import { startNativeIntegration } from '../lib/native-host.mjs';

function makeEnvelope({ email, refreshToken, accessToken = '', expiry = '2020-01-01T00:00:00Z', authMethod = 'consumer', idToken = '' }) {
  const payload = {
    token: {
      access_token: accessToken,
      token_type: 'Bearer',
      refresh_token: refreshToken,
      expiry
    },
    auth_method: authMethod,
    id_token_email: email,
    ...(idToken ? { id_token: idToken } : {})
  };
  return `go-keyring-base64:${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64')}`;
}

function makeFakeJwt(payloadObj) {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  return `${header}.${body}.sig`;
}

function createEnvelopeVault(initial = {}) {
  const slots = new Map(Object.entries(initial));
  const hashOf = text => createHash('sha256').update(Buffer.from(String(text), 'utf8')).digest('hex').slice(0, 12).toUpperCase();
  const targetFor = id => `agy-powertools:account:${id}`;
  return {
    supported: true,
    backend: 'darwin-keychain',
    slots,
    targetFor,
    probe() { return { supported: true, backend: 'darwin-keychain', reason: '' }; },
    has(target) { return slots.has(target); },
    inspect(target) {
      if (!slots.has(target)) return { exists: false, hash: '' };
      const text = slots.get(target);
      const meta = extractCredentialMeta(text);
      return { exists: true, hash: hashOf(text), ...meta };
    },
    copy(from, to) {
      if (!slots.has(from)) return { ok: false, error: 'missing source' };
      const val = slots.get(from);
      slots.set(to, val);
      const meta = extractCredentialMeta(val);
      return { ok: true, bytes: Buffer.byteLength(val, 'utf8'), hash: hashOf(val), ...meta };
    },
    remove(target) { slots.delete(target); return { ok: true }; },
    readTargetEnvelope(target, { expectedEmail = '' } = {}) {
      if (!slots.has(target)) return { ok: true, exists: false, envelope: '', hash: '' };
      const envelope = slots.get(target);
      const meta = extractCredentialMeta(envelope);
      if (expectedEmail && meta.email && meta.email !== expectedEmail.toLowerCase()) {
        return { ok: false, exists: true, mismatch: true, actualEmail: meta.email, error: 'email mismatch' };
      }
      return { ok: true, exists: true, envelope, hash: hashOf(envelope), ...meta };
    },
    writeTargetEnvelope(target, envelopeText, { expectedEmail = '' } = {}) {
      const meta = extractCredentialMeta(envelopeText);
      if (meta.emailConflict || (expectedEmail && meta.email && meta.email !== expectedEmail.toLowerCase())) {
        return { ok: false, mismatch: true, actualEmail: meta.email, error: 'email mismatch' };
      }
      slots.set(target, envelopeText);
      return { ok: true, bytes: Buffer.byteLength(envelopeText, 'utf8'), hash: hashOf(envelopeText), ...meta };
    },
    saveActiveTo(id) { return this.copy('gemini:antigravity', targetFor(id)); },
    restoreToActive(id) { return this.copy(targetFor(id), 'gemini:antigravity'); },
    hasSaved(id) { return this.has(targetFor(id)); },
    inspectSaved(id) { return this.inspect(targetFor(id)); },
    inspectActive() { return this.inspect('gemini:antigravity'); },
    removeSaved(id) { return this.remove(targetFor(id)); }
  };
}

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() { return body; },
    async text() { return JSON.stringify(body); }
  };
}

test('parseOAuthCredentialEnvelope, normalizeQuotaResponse (proto3 zero & untouched reset), and normalizeLicensesTier', () => {
  const syntheticAud = '999999999999-' + 'z'.repeat(32) + '.apps.' + 'googleusercontent.com';
  const jwt = makeFakeJwt({ aud: syntheticAud, email: 'biz@example.com' });
  const env = makeEnvelope({
    email: 'biz@example.com',
    refreshToken: '1//refresh-biz',
    accessToken: 'ya29.active-tok',
    expiry: '2027-01-01T00:00:00Z',
    authMethod: 'business',
    idToken: jwt
  });
  const parsed = parseOAuthCredentialEnvelope(env);
  assert.equal(parsed.refreshToken, '1//refresh-biz');
  assert.equal(parsed.accessToken, 'ya29.active-tok');
  assert.equal(parsed.email, 'biz@example.com');
  assert.equal(parsed.clientId, syntheticAud);
  assert.equal(parsed.authMethod, 'business');
  assert.ok(parsed.expiryMs > Date.parse('2026-12-31T00:00:00Z'));

  const normalized = normalizeQuotaResponse({
    buckets: [
      { model: { modelId: 'gemini-3.8-flash', displayName: 'Gemini 3.8 Flash' } },
      { model: { modelId: 'claude-opus-5-5', displayName: 'Claude Opus 5.5' } }
    ],
    quotaSummary: {
      groups: [
        {
          displayName: 'Gemini Models',
          buckets: [
            { bucketId: 'gemini-weekly', refreshWindowLabel: 'weekly', remainingFraction: 1, resetTime: '2026-12-16T06:59:15Z' },
            { bucketId: 'gemini-5h', refreshWindowLabel: '5h', remainingFraction: 0.72, description: 'Used some', resetTime: '2026-12-09T11:59:15Z' }
          ]
        },
        {
          displayName: 'Claude and GPT models',
          buckets: [
            // Proto3 JSON omits remainingFraction when 0.0!
            { bucketId: '3p-weekly', refreshWindowLabel: 'weekly', description: 'Hit weekly limit', resetTime: '2026-12-12T08:14:44Z' },
            { bucketId: '3p-5h', refreshWindowLabel: '5h', remainingFraction: 1, disabled: true }
          ]
        }
      ]
    }
  });
  assert.equal(normalized.groups.length, 2);
  assert.equal(normalized.groups[0].buckets[0].remainingFraction, 1);
  assert.equal(normalized.groups[0].buckets[0].resetTimeMs, null, 'Untouched 100% bucket without description strips rolling resetTime');
  assert.equal(normalized.groups[0].buckets[1].remainingFraction, 0.72);
  assert.equal(normalized.groups[0].buckets[1].resetTimeMs, Date.parse('2026-12-09T11:59:15Z'));
  assert.equal(normalized.groups[1].buckets.length, 1, 'Disabled bucket must be filtered out');
  assert.equal(normalized.groups[1].buckets[0].bucketId, '3p-weekly');
  assert.equal(normalized.groups[1].buckets[0].remainingFraction, 0, 'Omitted proto3 remainingFraction must normalize to 0');
  assert.deepEqual(normalized.availableModels, ['gemini-3.8-flash', 'claude-opus-5-5']);

  const tier = normalizeLicensesTier({
    licenses: [
      { userTier: 'free-tier', tierDisplayName: 'Antigravity' },
      { userTier: 'g1-ultra-tier', tierDisplayName: 'Google AI Ultra', upgradeSubscription: { text: 'Best plan' } }
    ]
  });
  assert.deepEqual(tier, { id: 'g1-ultra-tier', name: 'Google AI Ultra', upgradeSubscriptionText: 'Best plan' });

  const lcaTier = normalizeLoadCodeAssistTier({
    currentTier: { id: 'free-tier', name: 'Antigravity Starter Quota' },
    paidTier: { id: 'g1-ultra-tier', name: 'Google AI Ultra' }
  });
  assert.deepEqual(lcaTier, { id: 'g1-ultra-tier', name: 'Google AI Ultra' });

  const ua = buildAntigravityUserAgent({ platform: 'darwin', arch: 'arm64', authMethod: 'consumer' });
  assert.ok(ua.startsWith('antigravity/'), 'UA must identify Antigravity client');
  assert.ok(ua.includes('aidev_client') && /cl=\d+/.test(ua), 'UA must include aidev_client and cl= so daily-cloudcode-pa returns Gemini quota');
});

test('createInactiveQuotaRefresher refreshes inactive accounts via daily-cloudcode-pa with aidev_client UA, caches tokens & projects in memory, falls back to AICode, handles 401/invalid_grant, and runs scheduled timer', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'agy-inactive-refresh-'));
  let clock = Date.parse('2026-12-09T10:00:00Z');
  const envA = makeEnvelope({ email: 'alpha@example.com', refreshToken: '1//rt-alpha' });
  const envB = makeEnvelope({ email: 'beta@example.com', refreshToken: '1//rt-beta' });
  const envC = makeEnvelope({ email: 'gamma@example.com', refreshToken: '1//rt-gamma' });
  const envD = makeEnvelope({ email: 'delta@example.com', refreshToken: '1//rt-delta' });
  const vault = createEnvelopeVault({ 'gemini:antigravity': envA });

  try {
    const store = createAccountsStore(dir, { now: () => clock, vault });
    const quota = createQuotaTracker(dir);
    store.syncActive({ email: 'alpha@example.com', name: 'Alpha', tier: { id: 'g1-ultra-tier', name: 'Google AI Ultra' } });
    // Import 3 non-current accounts via importAccounts
    const seedBundle = {
      format: ACCOUNTS_EXPORT_FORMAT,
      schemaVersion: 1,
      encrypted: false,
      accounts: [
        { email: 'beta@example.com', name: 'Beta', credential: envB, syncedAtMs: clock - 600_000, quotaObservedAtMs: clock - 600_000 },
        { email: 'gamma@example.com', name: 'Gamma', credential: envC, syncedAtMs: clock - 600_000, quotaObservedAtMs: clock - 600_000 },
        { email: 'delta@example.com', name: 'Delta', credential: envD, disabled: true, syncedAtMs: clock - 600_000, quotaObservedAtMs: clock - 600_000 }
      ]
    };
    const imported = store.importAccounts(seedBundle);
    assert.equal(imported.addedCount, 3);
    assert.equal(imported.credentialsWritten, 3);

    const beta = store.list().accounts.find(a => a.email === 'beta@example.com');
    const gamma = store.list().accounts.find(a => a.email === 'gamma@example.com');
    const delta = store.list().accounts.find(a => a.email === 'delta@example.com');
    const vaultBeforeB = vault.slots.get(vault.targetFor(beta.id));

    const calls = [];
    let beta401Once = true;
    const mockFetcher = async (url, opts = {}) => {
      calls.push({ url, method: opts.method || 'GET', auth: opts.headers?.Authorization || '', ua: opts.headers?.['User-Agent'] || '', body: opts.body || '' });
      if (url === 'https://oauth2.googleapis.com/token') {
        const params = new URLSearchParams(opts.body);
        const rt = params.get('refresh_token');
        if (rt === '1//rt-delta') {
          return jsonResponse(400, { error: 'invalid_grant', error_description: 'Token has been expired or revoked.' });
        }
        return jsonResponse(200, { access_token: `at:${rt}:${calls.length}`, expires_in: 3600 });
      }
      if (url === 'https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist') {
        if (opts.headers.Authorization.includes('1//rt-beta')) {
          return jsonResponse(200, {
            cloudaicompanionProject: 'proj-beta-123',
            currentTier: { id: 'free-tier', name: 'Antigravity Starter Quota' },
            paidTier: { id: 'g1-pro-tier', name: 'Google AI Pro' }
          });
        }
        return jsonResponse(403, { error: { code: 403 } });
      }
      if (url === 'https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary') {
        if (opts.headers.Authorization.includes('1//rt-beta')) {
          if (beta401Once) {
            beta401Once = false;
            return jsonResponse(401, { error: { code: 401 } });
          }
          // Server requires aidev_client + cl= in UA and project in body to return real Gemini quota
          const parsedBody = JSON.parse(opts.body || '{}');
          assert.equal(parsedBody.project, 'proj-beta-123');
          assert.ok(opts.headers['User-Agent'].includes('aidev_client'));
          assert.match(opts.headers['User-Agent'], /cl=\d+/);
          return jsonResponse(200, {
            groups: [
              { displayName: 'Gemini Models', buckets: [{ bucketId: 'gemini-5h', window: '5h', remainingFraction: 0.64, resetTime: '2026-12-09T14:00:00Z' }] },
              { displayName: 'Claude and GPT models', buckets: [{ bucketId: '3p-weekly', window: 'weekly', description: 'Exhausted', resetTime: '2026-12-12T08:00:00Z' }] }
            ]
          });
        }
        // Gamma gets 403 on CCPA -> falls back to AICode!
        if (opts.headers.Authorization.includes('1//rt-gamma')) {
          return jsonResponse(403, { error: { code: 403, status: 'PERMISSION_DENIED' } });
        }
      }
      if (url === 'https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary') {
        return jsonResponse(403, { error: { code: 403 } });
      }
      if (url === 'https://aicode.googleapis.com/v1alpha:fetchQuotaStatus') {
        return jsonResponse(200, {
          buckets: [{ model: { modelId: 'gemini-3.8-flash' } }],
          quotaSummary: {
            groups: [
              { displayName: 'Gemini Models', buckets: [{ bucketId: 'gemini-5h', refreshWindowLabel: '5h', remainingFraction: 0.88, resetTime: '2026-12-09T15:00:00Z' }] }
            ]
          }
        });
      }
      if (url === 'https://aicode.googleapis.com/v1alpha:fetchLicenses') {
        return jsonResponse(200, {
          licenses: [{ userTier: 'g1-pro-tier', tierDisplayName: 'Google AI Pro' }]
        });
      }
      return jsonResponse(404, {});
    };

    const updates = [];
    const refresher = createInactiveQuotaRefresher({
      accounts: store,
      vault,
      quota,
      fetcher: mockFetcher,
      oauthClients: [{ id: 'test-client-1', secret: 'test-secret-1' }],
      now: () => clock,
      staggerMs: 0,
      initialDelayMs: 25,
      onUpdated: (snap, snaps) => updates.push({ snap, snaps })
    });

    // 1. Batch refresh: skips active (alpha) and disabled (delta), refreshes beta (daily-ccpa) and gamma (fallback to AICode)
    beta401Once = false;
    const res1 = await refresher.refreshAccounts();
    assert.equal(res1.refreshed, 2);
    assert.equal(res1.failed, 0);
    assert.equal(updates.length, 1);

    // Verify vault slot was NEVER modified!
    assert.equal(vault.slots.get(vault.targetFor(beta.id)), vaultBeforeB);

    // Verify beta got Gemini 64%, Claude 0% (proto3 zero), and Pro tier from loadCodeAssist paidTier!
    const afterBeta = store.list().accounts.find(a => a.id === beta.id);
    assert.equal(afterBeta.tier.id, 'g1-pro-tier');
    assert.equal(afterBeta.groups[0].buckets[0].remainingFraction, 0.64);
    assert.equal(afterBeta.groups[1].buckets[0].remainingFraction, 0);
    assert.equal(afterBeta.quotaObservedAtMs, clock);

    // Verify gamma fell back to AICode and got Gemini 88%
    const afterGamma = store.list().accounts.find(a => a.id === gamma.id);
    assert.equal(afterGamma.groups[0].buckets[0].remainingFraction, 0.88);

    // Verify quota tracker recorded snapshots for both
    const snaps = quota.snapshots(clock);
    assert.equal(snaps['beta@example.com'].groups[0].buckets[0].remainingFraction, 0.64);
    assert.equal(snaps['gamma@example.com'].groups[0].buckets[0].remainingFraction, 0.88);

    // 2. Second refresh 5 minutes later reuses cached access_token AND cached project without extra OAuth or loadCodeAssist calls!
    const tokenCallsBefore = calls.filter(c => c.url === 'https://oauth2.googleapis.com/token').length;
    const lcaCallsBefore = calls.filter(c => c.url === 'https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist').length;
    clock += 5 * 60_000;
    const res2 = await refresher.refreshAccount(beta.id);
    assert.equal(res2.refreshed, 1);
    assert.equal(calls.filter(c => c.url === 'https://oauth2.googleapis.com/token').length, tokenCallsBefore, 'Cached access_token must avoid OAuth token refresh');
    assert.equal(calls.filter(c => c.url === 'https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist').length, lcaCallsBefore, 'Cached project must avoid repeated loadCodeAssist calls');

    // 3. Cached token returning 401 triggers single forced refresh retry and succeeds
    beta401Once = true;
    const res3 = await refresher.refreshAccount(beta.id);
    assert.equal(res3.refreshed, 1);
    assert.equal(calls.filter(c => c.url === 'https://oauth2.googleapis.com/token').length, tokenCallsBefore + 1);

    // 4. Targeting disabled account delta with invalid_grant reports clean error without retrying other OAuth clients
    const tokenCallsBeforeDelta = calls.filter(c => c.url === 'https://oauth2.googleapis.com/token').length;
    const resDelta = await refresher.refreshAccount(delta.id);
    assert.equal(resDelta.refreshed, 0);
    assert.equal(resDelta.failed, 1);
    assert.equal(resDelta.errors[delta.id].code, 'invalid-grant');
    assert.equal(calls.filter(c => c.url === 'https://oauth2.googleapis.com/token').length, tokenCallsBeforeDelta + 1, 'invalid_grant must stop immediately without trying fallback clients');

    // 5. Scheduled auto-refresh fires on stale accounts and stops cleanly
    clock += 10 * 60_000;
    const updatesBefore = updates.length;
    refresher.sync();
    await new Promise(r => setTimeout(r, 80));
    refresher.stop();
    assert.ok(updates.length > updatesBefore, 'Scheduled background refresher must update stale inactive accounts');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('account-transfer & createAccountsStore support plaintext + AES-256-GCM encrypted export/import, generic token list, merge rules, and chimera/collision guards', () => {
  const srcDir = mkdtempSync(join(tmpdir(), 'agy-export-src-'));
  const dstDir = mkdtempSync(join(tmpdir(), 'agy-import-dst-'));
  const nowMs = 1_796_800_000_000;
  const envA = makeEnvelope({ email: 'alice@example.com', refreshToken: '1//rt-alice' });
  const envB = makeEnvelope({ email: 'bob@example.com', refreshToken: '1//rt-bob' });
  const envBNew = makeEnvelope({ email: 'bob@example.com', refreshToken: '1//rt-bob-new' });
  const envWrongEmail = makeEnvelope({ email: 'mallory@example.com', refreshToken: '1//rt-mallory' });

  try {
    // Seed source store with 2 accounts
    const srcVault = createEnvelopeVault({ 'gemini:antigravity': envA });
    const srcStore = createAccountsStore(srcDir, { now: () => nowMs, vault: srcVault });
    srcStore.syncActive({
      email: 'alice@example.com',
      name: 'Alice',
      tier: { id: 'g1-ultra-tier', name: 'Google AI Ultra' },
      groups: [{ displayName: 'Gemini Models', buckets: [{ bucketId: 'gemini-5h', window: '5h', remainingFraction: 0.9, resetTimeMs: nowMs + 3600_000 }] }]
    });
    const aliceId = srcStore.list().activeId;
    srcStore.renameAccount(aliceId, '主力');
    srcStore.setAccountNote(aliceId, '公司常用');

    srcVault.slots.set('gemini:antigravity', envB);
    srcStore.syncActive({
      email: 'bob@example.com',
      name: 'Bob',
      tier: { id: 'g1-pro-tier', name: 'Google AI Pro' },
      groups: [{ displayName: 'Gemini Models', buckets: [{ bucketId: 'gemini-5h', window: '5h', remainingFraction: 0.4, resetTimeMs: nowMs + 3600_000 }] }]
    });

    // 1. Plaintext export
    const plainExp = srcStore.exportAccounts({ includeCredentials: true, password: '', pluginVersion: '2.20.0' });
    assert.equal(plainExp.ok, true);
    assert.equal(plainExp.encrypted, false);
    assert.equal(plainExp.accountCount, 2);
    assert.equal(plainExp.credentialCount, 2);
    assert.equal(plainExp.payload.format, ACCOUNTS_EXPORT_FORMAT);
    assert.equal(plainExp.payload.accounts.length, 2);

    // 2. Encrypted export (AES-256-GCM)
    const encExp = srcStore.exportAccounts({ includeCredentials: true, password: 'correct-horse-battery', pluginVersion: '2.20.0' });
    assert.equal(encExp.ok, true);
    assert.equal(encExp.encrypted, true);
    assert.equal(encExp.accountCount, 2);
    assert.equal(encExp.credentialCount, 2);
    assert.equal(encExp.payload.accounts, undefined, 'Encrypted export must not contain plaintext accounts');
    assert.ok(typeof encExp.payload.ciphertext === 'string' && encExp.payload.ciphertext.length > 20);

    // Inspect detects encrypted vs plaintext cleanly
    const encInfo = inspectImportedAccountsBundle(JSON.stringify(encExp.payload));
    assert.equal(encInfo.encrypted, true);
    assert.equal(encInfo.accountCount, 2);
    const plainInfo = inspectImportedAccountsBundle(JSON.stringify(plainExp.payload));
    assert.equal(plainInfo.encrypted, false);
    assert.equal(plainInfo.accountCount, 2);

    // Password required & wrong password errors
    assert.throws(() => parseImportedAccountsBundle(encExp.payload, { password: '' }), err => err.code === 'password-required');
    assert.throws(() => parseImportedAccountsBundle(encExp.payload, { password: 'wrong-password' }), err => err.code === 'invalid-password');

    // 3. Import encrypted bundle into clean destination store
    const dstVault = createEnvelopeVault({});
    const dstStore = createAccountsStore(dstDir, { now: () => nowMs, vault: dstVault });
    const imp1 = dstStore.importAccounts(JSON.stringify(encExp.payload), { password: 'correct-horse-battery' });
    assert.equal(imp1.ok, true);
    assert.equal(imp1.encrypted, true);
    assert.equal(imp1.addedCount, 2);
    assert.equal(imp1.updatedCount, 0);
    assert.equal(imp1.credentialsWritten, 2);
    assert.equal(imp1.accounts.length, 2);
    const dstAlice = imp1.accounts.find(a => a.email === 'alice@example.com');
    const dstBob = imp1.accounts.find(a => a.email === 'bob@example.com');
    assert.equal(dstAlice.alias, '主力');
    assert.equal(dstAlice.note, '公司常用');
    assert.equal(dstAlice.hasCredential, true);
    assert.equal(dstBob.hasCredential, true);
    assert.equal(dstVault.hasSaved(dstAlice.id), true);
    assert.equal(dstVault.hasSaved(dstBob.id), true);

    // 4. Re-importing with overwriteExisting: false preserves existing alias/credential; overwriteExisting: true updates Bob's credential & alias
    const patchList = [
      { email: 'bob@example.com', alias: '新备注', note: '更新说明', credential: envBNew },
      { email: 'carol@example.com', name: 'Carol', alias: 'Token导入', refresh_token: '1//rt-carol' },
      // Chimera credential claiming alice but carrying mallory -> credential rejected with warning!
      { email: 'dave@example.com', credential: envWrongEmail },
      // Duplicate refresh token colliding with alice -> skipped with warning!
      { email: 'eve@example.com', refresh_token: '1//rt-alice' }
    ];
    const impNoOverwrite = dstStore.importAccounts(JSON.stringify(patchList), { overwriteExisting: false });
    assert.equal(impNoOverwrite.addedCount, 3); // carol, dave, eve
    assert.equal(impNoOverwrite.updatedCount, 1); // bob had blank alias/note so filled!
    assert.ok(impNoOverwrite.warnings.length >= 2, 'Chimera email mismatch and duplicate refreshHash must generate warnings');
    const carol = impNoOverwrite.accounts.find(a => a.email === 'carol@example.com');
    const dave = impNoOverwrite.accounts.find(a => a.email === 'dave@example.com');
    const eve = impNoOverwrite.accounts.find(a => a.email === 'eve@example.com');
    assert.equal(carol.hasCredential, true, 'Generic refresh_token entry must synthesize valid vault credential');
    assert.equal(dave.hasCredential, false, 'Chimera credential must NOT be written to vault');
    assert.equal(eve.hasCredential, false, 'Duplicate refresh_token must NOT be written to vault');
    assert.equal(dstVault.slots.get(dstVault.targetFor(dstBob.id)), envB, 'overwriteExisting=false must preserve Bob existing credential');

    // Now overwriteExisting=true updates Bob's credential and alias
    const impOverwrite = dstStore.importAccounts(JSON.stringify([{ email: 'bob@example.com', alias: '覆盖别名', credential: envBNew }]), { overwriteExisting: true });
    assert.equal(impOverwrite.updatedCount, 1);
    assert.equal(impOverwrite.credentialsWritten, 1);
    assert.equal(dstVault.slots.get(dstVault.targetFor(dstBob.id)), envBNew);
    assert.equal(impOverwrite.accounts.find(a => a.id === dstBob.id).alias, '覆盖别名');

    // 5. Metadata-only export omits credentials
    const metaOnly = srcStore.exportAccounts({ includeCredentials: false });
    assert.equal(metaOnly.credentialCount, 0);
    assert.equal(metaOnly.payload.accounts.every(a => a.credential === undefined), true);

    // 6. Reject bad payloads cleanly
    assert.throws(() => parseImportedAccountsBundle(''), err => err.code === 'empty-file');
    assert.throws(() => parseImportedAccountsBundle('{bad'), err => err.code === 'invalid-json');
    assert.throws(() => parseImportedAccountsBundle({ format: 'wrong', accounts: [] }), err => err.code === 'invalid-format');
    assert.throws(() => parseImportedAccountsBundle({ format: ACCOUNTS_EXPORT_FORMAT, schemaVersion: 99, accounts: [] }), err => err.code === 'unsupported-version');
  } finally {
    rmSync(srcDir, { recursive: true, force: true });
    rmSync(dstDir, { recursive: true, force: true });
  }
});

test('autoRefreshInactiveQuotas and inactiveQuotaRefreshIntervalMinutes settings validate, default safely, and remain non-portable', () => {
  const dir = mkdtempSync(join(tmpdir(), 'agy-refresh-settings-'));
  try {
    assert.equal(DEFAULT_SETTINGS.autoRefreshInactiveQuotas, true);
    assert.equal(DEFAULT_SETTINGS.inactiveQuotaRefreshIntervalMinutes, 5);
    assert.equal(NON_PORTABLE_SETTING_KEYS.has('autoRefreshInactiveQuotas'), true);
    assert.equal(NON_PORTABLE_SETTING_KEYS.has('inactiveQuotaRefreshIntervalMinutes'), true);

    const store = createSettingsStore(dir);
    assert.equal(store.get().autoRefreshInactiveQuotas, true);
    assert.equal(store.get().inactiveQuotaRefreshIntervalMinutes, 5);

    for (const mins of INACTIVE_QUOTA_REFRESH_INTERVALS) {
      store.set({ inactiveQuotaRefreshIntervalMinutes: mins });
      assert.equal(store.get().inactiveQuotaRefreshIntervalMinutes, mins);
    }
    store.set({ autoRefreshInactiveQuotas: false });
    assert.equal(store.get().autoRefreshInactiveQuotas, false);

    assert.throws(() => store.set({ inactiveQuotaRefreshIntervalMinutes: 7 }), /无效/);
    assert.throws(() => store.set({ autoRefreshInactiveQuotas: 'yes' }), /无效/);

    const exported = exportSettingsPayload(store.get());
    assert.equal(Object.hasOwn(exported.settings, 'autoRefreshInactiveQuotas'), false);
    assert.equal(Object.hasOwn(exported.settings, 'inactiveQuotaRefreshIntervalMinutes'), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Quotas panel and Settings UI render refresh-all, per-account inactive refresh, export/import modals, and auto-refresh controls cleanly', async () => {
  const dashboardSrc = readFileSync(resolve('lib/dashboard.mjs'), 'utf8').replaceAll('export function', 'function');
  const helpersSrc = readFileSync(resolve('lib/account-helpers.mjs'), 'utf8').replaceAll('export function', 'function');
  const panelsSrc = readFileSync(resolve('lib/native-panels.js'), 'utf8');

  const componentStates = new Map();
  const componentEffects = new Map();
  let activeComponent = null;
  let hookIdx = 0;
  let effectIdx = 0;
  const React = {
    Fragment: 'Fragment',
    createElement: (type, props, ...children) => ({ type, props: props || {}, children: children.flat(Infinity).filter(c => c !== false && c !== null && c !== undefined) }),
    useState: init => {
      if (!componentStates.has(activeComponent)) componentStates.set(activeComponent, []);
      const states = componentStates.get(activeComponent);
      const i = hookIdx++;
      if (!(i in states)) states[i] = typeof init === 'function' ? init() : init;
      return [states[i], v => { states[i] = typeof v === 'function' ? v(states[i]) : v; }];
    },
    useEffect: (fn, deps) => {
      if (!componentEffects.has(activeComponent)) componentEffects.set(activeComponent, []);
      const prevs = componentEffects.get(activeComponent);
      const i = effectIdx++;
      const prev = prevs[i];
      const changed = !prev || !Array.isArray(deps) || deps.length !== prev.length || deps.some((d, idx) => !Object.is(d, prev[idx]));
      if (changed) {
        prevs[i] = Array.isArray(deps) ? deps.slice() : null;
        fn?.();
      }
    },
    useMemo: fn => fn(),
    useRef: v => {
      if (!componentStates.has(activeComponent)) componentStates.set(activeComponent, []);
      const states = componentStates.get(activeComponent);
      const i = hookIdx++;
      if (!(i in states)) states[i] = { current: v };
      return states[i];
    },
    useId: () => 'test-id',
    useSyncExternalStore: (_sub, snap) => snap()
  };

  let options = { ...DEFAULT_SETTINGS, enabled: true, multiAccount: true, accountViewMode: 'list', language: 'zh-CN' };
  const refreshed = [];
  const exportedCalls = [];
  const importedCalls = [];
  const accountsState = {
    activeId: 'acct-1',
    vaultSupported: true,
    accounts: [
      { id: 'acct-1', email: 'alice@example.com', name: 'Alice', hasCredential: true, tier: { id: 'g1-ultra-tier', name: 'Google AI Ultra' }, groups: [] },
      { id: 'acct-2', email: 'bob@example.com', name: 'Bob', hasCredential: true, tier: { id: 'g1-pro-tier', name: 'Google AI Pro' }, groups: [] }
    ]
  };

  const ctx = vm.createContext({
    React,
    Intl,
    URL,
    window: { addEventListener() {}, removeEventListener() {} },
    location: { pathname: '/' },
    document: { createElement: () => ({ dataset: {}, style: {}, click() {}, remove() {} }), head: { append() {} }, body: { appendChild() {} }, querySelector: () => null },
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: () => 1,
    clearTimeout: () => {},
    UP: 'row',
    TP: 'card',
    VP: 'section',
    Uy: 'button',
    XP: 'switch',
    k0: 'disclosure',
    dq: props => ({ type: 'icon', props, children: [] }),
    Sy: 'tooltip',
    HC: 'popover',
    IC: 'popover-trigger',
    JC: 'popover-content',
    kT: 'select',
    lT: 'select-trigger',
    mT: 'select-menu',
    nT: 'select-item'
  });
  vm.runInContext(`(() => { ${dashboardSrc}\n${helpersSrc}\nglobalThis.__agyDashboard={modelIdentity,timestampToMs,resolveWeeklyQuotaWindow,dateRange,summarizeRequests,subscriptionIdentity,distributionModels,summarizeDevices,distributionDevices,projectIdentity,summarizeProjects,distributionProjects}; globalThis.__agyAccounts={resolveCurrentAccount,quotaGroupMeta,resolveModelQuotaGroup,accountBucketStatus,summarizeAccountQuota,formatRelativeTime,formatResetCountdown,formatCompactCountdown,accountInitials,selectAutoSwitchCandidate,weeklyPaceSummary}; globalThis.__agyQuota={weeklyPaceSummary}; })();`, ctx);
  vm.runInContext(panelsSrc, ctx);

  const renderTree = (node, keyPath = 'root') => {
    if (!node || typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map((c, idx) => renderTree(c, `${keyPath}[${idx}]`));
    if (typeof node.type === 'function') {
      const prevComp = activeComponent;
      const prevHook = hookIdx;
      const prevEffect = effectIdx;
      activeComponent = `${keyPath}:${node.type.name || 'anon'}`;
      hookIdx = 0;
      effectIdx = 0;
      try {
        const rendered = node.type({ ...(node.props || {}), children: node.children });
        return renderTree(rendered, activeComponent);
      } finally {
        activeComponent = prevComp;
        hookIdx = prevHook;
        effectIdx = prevEffect;
      }
    }
    const nextProps = node.props ? { ...node.props } : {};
    for (const propKey of ['rightElement', 'headerRight', 'extraContent', 'label']) {
      if (nextProps[propKey] && typeof nextProps[propKey] === 'object') {
        nextProps[propKey] = renderTree(nextProps[propKey], `${keyPath}.${propKey}`);
      }
    }
    return {
      ...node,
      props: nextProps,
      children: (node.children || []).map((c, idx) => renderTree(c, `${keyPath}.${idx}`))
    };
  };
  const find = (tree, pred) => {
    const match = typeof pred === 'string' ? n => n?.props?.['data-testid'] === pred : pred;
    if (!tree || typeof tree !== 'object') return null;
    if (Array.isArray(tree)) {
      for (const item of tree) { const r = find(item, match); if (r) return r; }
      return null;
    }
    if (match(tree)) return tree;
    for (const c of [
      ...(tree.children || []),
      tree.props?.rightElement,
      tree.props?.headerRight,
      tree.props?.extraContent,
      tree.props?.label
    ]) { const r = find(c, match); if (r) return r; }
    return null;
  };
  const collectText = node => {
    if (typeof node === 'string' || typeof node === 'number') return String(node);
    if (!node || typeof node !== 'object') return '';
    return (node.children || []).map(collectText).join('');
  };

  const env = {
    t: s => s,
    version: '2.20.0',
    defaults: DEFAULT_SETTINGS,
    options: () => options,
    settingsError: () => '',
    change: async patch => { options = { ...options, ...patch }; return options; },
    subscribe: () => () => {},
    revision: () => 0,
    request: async () => ({ status: 'idle' }),
    accounts: () => accountsState,
    account: () => ({ groups: [] }),
    accountFetchedAt: () => Date.now(),
    capabilities: () => ({ email: 'alice@example.com', name: 'Alice', planId: 'g1-ultra-tier', plan: 'Google AI Ultra' }),
    estimates: () => [],
    quotaHistory: () => ({}),
    quotaSnapshots: () => ({}),
    loadQuotaHistory: async () => {},
    refreshAccountQuotas: async id => { refreshed.push(id); return { ok: true, remoteRefreshed: 1 }; },
    exportAccounts: async opts => { exportedCalls.push(opts); return { ok: true, encrypted: Boolean(opts.password), accountCount: 2, credentialCount: 2 }; },
    inspectImportAccounts: async () => ({ ok: true, encrypted: true, accountCount: 2, format: ACCOUNTS_EXPORT_FORMAT }),
    importAccounts: async (rawText, opts) => { importedCalls.push({ rawText, ...opts }); return { ok: true, addedCount: 1, updatedCount: 1, credentialsWritten: 2, warnings: [] }; },
    state: () => ({ contextWindow: { maxTokens: 0 } }),
    dashboard: () => ({ requests: [] }),
    fxRate: () => 7,
    fxRates: () => ({ CNY: 7 }),
    isTurnRunning: () => false,
    isRemoteSsh: () => false,
    switchingInProgress: () => false,
    loginSession: () => ({ active: false, authUrl: '', mode: 'none', canSwitchToAuthCode: false }),
    onLoginSessionChange: () => () => {}
  };

  const panels = ctx.__agyPanels(env);
  const renderQuotas = () => renderTree(React.createElement(panels.Quotas), 'Quotas');

  let tree = renderQuotas();
  assert.ok(find(tree, 'agy-accounts-refresh-all'));
  assert.ok(find(tree, 'agy-export-accounts'));
  assert.ok(find(tree, 'agy-import-accounts'));
  assert.ok(find(tree, 'agy-refresh-quota-acct-1'));
  assert.ok(find(tree, 'agy-refresh-quota-acct-2'));
  assert.equal(collectText(tree).includes('\u00b7'), false);

  // Trigger refresh-all and single inactive refresh
  find(tree, 'agy-accounts-refresh-all').props.onClick();
  await new Promise(r => setTimeout(r, 0));
  tree = renderQuotas();
  find(tree, 'agy-refresh-quota-acct-2').props.onClick();
  await new Promise(r => setTimeout(r, 0));
  assert.deepEqual(refreshed, ['', 'acct-2']);

  // Open Export modal, set matching password, submit
  find(tree, 'agy-export-accounts').props.onClick();
  tree = renderQuotas();
  assert.ok(find(tree, 'agy-export-accounts-dialog'));
  find(tree, 'agy-export-accounts-password').props.onChange({ target: { value: 'secret123' } });
  tree = renderQuotas();
  find(tree, 'agy-export-accounts-password-confirm').props.onChange({ target: { value: 'secret123' } });
  tree = renderQuotas();
  const exportForm = find(find(tree, 'agy-export-accounts-dialog'), n => n.type === 'form');
  exportForm.props.onSubmit({ preventDefault() {} });
  await new Promise(r => setTimeout(r, 0));
  assert.equal(exportedCalls.length, 1);
  assert.equal(exportedCalls[0].includeCredentials, true);
  assert.equal(exportedCalls[0].password, 'secret123');

  // Open Import modal, pick encrypted file, confirm password prompt appears, submit
  tree = renderQuotas();
  find(tree, 'agy-import-accounts').props.onClick();
  tree = renderQuotas();
  assert.ok(find(tree, 'agy-import-accounts-dialog'));
  await find(tree, 'agy-import-accounts-file').props.onChange({
    target: { files: [{ name: 'backup.json', size: 120, text: async () => '{"format":"agy-powertools-accounts","encrypted":true}' }] }
  });
  await new Promise(r => setTimeout(r, 0));
  tree = renderQuotas();
  assert.ok(find(tree, 'agy-import-accounts-preview'));
  assert.ok(find(tree, 'agy-import-accounts-password'), 'Encrypted backup must display password field');
  find(tree, 'agy-import-accounts-password').props.onChange({ target: { value: 'secret123' } });
  tree = renderQuotas();
  const importForm = find(find(tree, 'agy-import-accounts-dialog'), n => n.type === 'form');
  importForm.props.onSubmit({ preventDefault() {} });
  await new Promise(r => setTimeout(r, 0));
  assert.equal(importedCalls.length, 1);
  assert.equal(importedCalls[0].password, 'secret123');

  // Settings -> Accounts tab renders autoRefreshInactiveQuotas and interval selector
  const renderSettings = () => renderTree(React.createElement(panels.Settings), 'Settings');
  let sTree = renderSettings();
  find(sTree, 'agy-settings-cat-accounts').props.onClick();
  sTree = renderSettings();
  assert.ok(find(sTree, 'agy-setting-autoRefreshInactiveQuotas'));
  assert.ok(find(sTree, 'agy-setting-inactiveQuotaRefreshIntervalMinutes'));
});

test('package manifest includes and requires lib/account-quota-refresh.mjs and lib/account-transfer.mjs', () => {
  const bundle = collectPackage(resolve('.'));
  const paths = new Set(bundle.files.map(f => f.path));
  for (const reqPath of ['lib/account-quota-refresh.mjs', 'lib/account-transfer.mjs', 'lib/locales/account-transfer.mjs']) {
    assert.equal(paths.has(reqPath), true, `Bundle must contain ${reqPath}`);
    assert.throws(
      () => validatePackage({ ...bundle, files: bundle.files.filter(f => f.path !== reqPath) }),
      new RegExp(reqPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    );
  }
});

test('native-host RPC handles remote quota refresh, syncAccounts broadcast, export/inspect/import, and refresher lifecycle', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'agy-native-host-transfer-'));
  const portFile = join(dir, 'DevToolsActivePort');
  writeFileSync(portFile, '54998');
  const origin = 'https://127.0.0.1:54998';
  const target = { id: 'hub', type: 'page', url: origin, title: 'Antigravity', webSocketDebuggerUrl: 'ws://127.0.0.1:54998/devtools/page/hub' };
  t.mock.method(globalThis, 'fetch', async () => ({ json: async () => [target] }));

  const vault = createEnvelopeVault({ 'gemini:antigravity': makeEnvelope({ refreshToken: 'rt-alice', email: 'alice@example.com' }) });
  const accounts = createAccountsStore(dir, { vault });
  const alice = accounts.syncActive({ email: 'alice@example.com', name: 'Alice', groups: [] });
  accounts.importAccounts({
    format: ACCOUNTS_EXPORT_FORMAT,
    schemaVersion: 1,
    encrypted: false,
    accounts: [{ email: 'bob@example.com', name: 'Bob', credential: makeEnvelope({ refreshToken: 'rt-bob', email: 'bob@example.com' }) }]
  });
  const bob = accounts.list().accounts.find(a => a.email === 'bob@example.com');

  let settingsValue = { ...DEFAULT_SETTINGS, enabled: true, multiAccount: true, autoRefreshInactiveQuotas: false, inactiveQuotaRefreshIntervalMinutes: 5 };
  const fetcherCalls = [];
  const accountQuotaFetcher = async (url, opts = {}) => {
    fetcherCalls.push({ url, method: opts.method || 'GET', body: opts.body || '', ua: opts.headers?.['User-Agent'] || '' });
    if (url === 'https://oauth2.googleapis.com/token') {
      const rt = new URLSearchParams(opts.body).get('refresh_token') || '';
      return jsonResponse(200, { access_token: `at-${rt}`, expires_in: 3600 });
    }
    if (url === 'https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist') {
      return jsonResponse(200, {
        cloudaicompanionProject: 'proj-bob',
        paidTier: { id: 'g1-pro-tier', name: 'Google AI Pro' }
      });
    }
    if (url === 'https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary') {
      return jsonResponse(200, {
        groups: [
          {
            displayName: 'Gemini Models',
            buckets: [
              { bucketId: 'gemini-5h', remainingFraction: 0.72, resetTime: new Date(Date.now() + 3600_000).toISOString(), window: '5h', description: 'active' }
            ]
          }
        ]
      });
    }
    return jsonResponse(404, {});
  };

  let receive;
  let requestId = 0;
  const replies = new Map();
  const syncBroadcasts = [];
  const host = startNativeIntegration({
    dataDir: dir,
    portFile,
    wsl: false,
    settings: {
      get: () => settingsValue,
      set: patch => { settingsValue = { ...settingsValue, ...patch }; return settingsValue; }
    },
    accountsStore: accounts,
    accountsVault: vault,
    accountQuotaFetcher,
    accountOAuthClients: [{ id: 'test-rpc-client', secret: 'test-rpc-secret' }],
    parseSessionData: () => ({}),
    onStatus() {},
    discover: async () => [],
    connect: async () => ({
      socket: { addEventListener() {}, close() {} },
      onEvent(fn) { receive = fn; },
      async send(method, params = {}) {
        if (method === 'Page.getFrameTree') return { frameTree: { frame: { id: 'frame' } } };
        if (method === 'Runtime.enable') {
          await receive({ method: 'Runtime.executionContextCreated', params: { context: { id: 1, origin, auxData: { isDefault: true, frameId: 'frame' } } } });
        }
        if (method === 'Page.addScriptToEvaluateOnNewDocument') return { identifier: 'script' };
        if (method === 'Runtime.evaluate' && params.expression.includes('const isHub=')) {
          return { result: { value: { isHub: true } } };
        }
        if (method === 'Runtime.evaluate' && params.expression.startsWith('globalThis.__agyPowertoolsReceive?.(')) {
          vm.runInNewContext(params.expression, {
            __agyPowertoolsReceive: (id, value) => replies.set(id, JSON.parse(JSON.stringify(value)))
          });
        }
        if (method === 'Runtime.evaluate' && params.expression.startsWith('globalThis.__agyPowertools?.syncAccounts?.(')) {
          vm.runInNewContext(params.expression, {
            __agyPowertools: { syncAccounts: payload => syncBroadcasts.push(payload) }
          });
        }
        return { result: { value: false } };
      }
    })
  });
  t.after(async () => {
    await host();
    rmSync(dir, { recursive: true, force: true });
  });
  await host.ready;

  const rpc = async (method, params = {}) => {
    const id = ++requestId;
    await receive({
      method: 'Runtime.bindingCalled',
      params: { name: '__agyPowertoolsHost', executionContextId: 1, payload: JSON.stringify({ id, method, ...params }) }
    });
    return replies.get(id);
  };

  // Refresh all inactive quotas via accounts.refreshLocalQuotas using real createInactiveQuotaRefresher
  const refreshRes = await rpc('accounts.refreshLocalQuotas', { accountId: '', remote: true });
  assert.equal(refreshRes.remoteRefreshed, 1);
  assert.equal(refreshRes.remoteFailed, 0);
  const bobAfter = refreshRes.accounts.find(a => a.email === 'bob@example.com');
  assert.ok(bobAfter, 'bob must be present in refreshed accounts list');
  assert.equal(bobAfter.groups[0].buckets[0].remainingFraction, 0.72);
  assert.equal(bobAfter.tier?.id, 'g1-pro-tier');
  assert.ok(fetcherCalls.some(c => c.url === 'https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary' && c.ua.includes('aidev_client')));
  assert.ok(syncBroadcasts.length >= 1, 'Remote refresh should broadcast updated accounts to Hub');

  // Export encrypted bundle via RPC
  const exported = await rpc('accounts.export', { includeCredentials: true, password: 'rpc-secret' });
  assert.equal(exported.ok, true);
  assert.equal(exported.encrypted, true);
  assert.equal(exported.accountCount, 2);
  assert.equal(exported.credentialCount, 2);
  const exportedJson = JSON.stringify(exported.payload);

  // Inspect imported bundle via RPC
  const inspected = await rpc('accounts.inspectImport', { payload: exportedJson });
  assert.equal(inspected.ok, true);
  assert.equal(inspected.encrypted, true);
  assert.equal(inspected.accountCount, 2);

  // Import a generic token list via RPC and verify background refresh runs for newly imported account
  const callsBeforeImport = fetcherCalls.length;
  const genericList = JSON.stringify([{ email: 'carol@example.com', refresh_token: 'rt-carol', name: 'Carol' }]);
  const imported = await rpc('accounts.import', { payload: genericList });
  assert.equal(imported.ok, true);
  assert.equal(imported.addedCount, 1);
  assert.equal(imported.credentialsWritten, 1);
  assert.ok(imported.accounts.some(a => a.email === 'carol@example.com' && a.hasCredential));
  await new Promise(r => setTimeout(r, 60));
  assert.ok(fetcherCalls.slice(callsBeforeImport).some(c => c.body.includes('rt-carol')), 'Importing an account with credentials should trigger background quota refresh');

  // Toggle auto-refresh setting via RPC and shut down host cleanly (no open timer handles)
  const updatedSettings = await rpc('settings.set', { settings: { autoRefreshInactiveQuotas: true, inactiveQuotaRefreshIntervalMinutes: 10 } });
  assert.equal(updatedSettings.autoRefreshInactiveQuotas, true);
  assert.equal(updatedSettings.inactiveQuotaRefreshIntervalMinutes, 10);

  await host();
});

test('extractOAuthMaterialFromFile and pair-learning cache discover credentials from binary without hardcoded secrets', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'agy-ls-discover-'));
  try {
    const fakeBin = join(dir, 'language_server');
    const idA = '111111111111-' + 'a'.repeat(32) + '.apps.' + 'googleusercontent.com';
    const idB = '222222222222-' + 'b'.repeat(32) + '.apps.' + 'googleusercontent.com';
    const secPrefix = 'GOC' + 'SPX-';
    const secA = secPrefix + 'A'.repeat(28);
    const secB = secPrefix + 'B'.repeat(28);
    // Simulate Go .rodata non-null-terminated strings placed across non-adjacent regions
    const payload = Buffer.concat([
      Buffer.from('header-noise'),
      Buffer.from(secA),
      Buffer.from('https://cloudcode-pa'),
      Buffer.from(secB),
      Buffer.from('field name'),
      Buffer.alloc(1024, 0x20),
      Buffer.from('Go runtime'),
      Buffer.from(idA),
      Buffer.from('divide it'),
      Buffer.from(idB),
      Buffer.from('trailer')
    ]);
    writeFileSync(fakeBin, payload);

    const extracted = extractOAuthMaterialFromFile(fakeBin);
    assert.deepEqual(extracted.clientIds, [idA, idB]);
    assert.deepEqual(extracted.clientSecrets, [secA, secB]);

    const discovered = discoverAntigravityOAuthClients({ binaryPaths: [fakeBin], env: {} });
    assert.equal(discovered.source, 'language-server');
    assert.equal(discovered.clientIds.length, 2);
    assert.equal(discovered.clientSecrets.length, 2);

    // Verify refresher learns the true pair (idB, secB) after invalid_client / unauthorized_client and hits it directly on next call
    const vault = createEnvelopeVault({ 'gemini:antigravity': makeEnvelope({ email: 'active@example.com', refreshToken: '1//rt-active' }) });
    const store = createAccountsStore(dir, { vault });
    store.syncActive({ email: 'active@example.com', name: 'Active' });
    store.importAccounts({
      format: ACCOUNTS_EXPORT_FORMAT,
      schemaVersion: 1,
      encrypted: false,
      accounts: [
        { email: 'u1@example.com', name: 'U1', credential: makeEnvelope({ email: 'u1@example.com', refreshToken: '1//rt-u1' }) },
        { email: 'u2@example.com', name: 'U2', credential: makeEnvelope({ email: 'u2@example.com', refreshToken: '1//rt-u2' }) }
      ]
    });

    const tokenAttempts = [];
    const mockFetcher = async (url, opts = {}) => {
      if (url === 'https://oauth2.googleapis.com/token') {
        const p = new URLSearchParams(opts.body);
        const cid = p.get('client_id');
        const csec = p.get('client_secret');
        tokenAttempts.push({ cid, csec, rt: p.get('refresh_token') });
        if ((cid === idA && csec !== secA) || (cid === idB && csec !== secB)) {
          return jsonResponse(401, { error: 'invalid_client', error_description: 'Unauthorized' });
        }
        if (cid === idA && csec === secA) {
          return jsonResponse(400, { error: 'unauthorized_client', error_description: 'Wrong client for refresh token' });
        }
        return jsonResponse(200, { access_token: `at-${p.get('refresh_token')}`, expires_in: 3600 });
      }
      if (url === 'https://aicode.googleapis.com/v1alpha:fetchQuotaStatus') {
        return jsonResponse(200, {
          quotaSummary: {
            groups: [{ displayName: 'Gemini Models', buckets: [{ bucketId: 'g-5h', refreshWindowLabel: '5h', remainingFraction: 0.9, resetTime: new Date(Date.now() + 3600_000).toISOString(), description: 'active' }] }]
          }
        });
      }
      return jsonResponse(404, {});
    };

    const refresher = createInactiveQuotaRefresher({
      accounts: store,
      vault,
      fetcher: mockFetcher,
      languageServerPaths: [fakeBin],
      env: {},
      concurrency: 1,
      staggerMs: 0
    });
    const r1 = await refresher.refreshAccounts({ includeTier: false });
    assert.equal(r1.refreshed, 2);
    assert.equal(r1.failed, 0);
    // U1 probes (idA, secA) -> unauthorized_client (locks idA<->secA!), then immediately tries (idB, secB) -> 200!
    // U2 should hit preferred pair (idB, secB) on its VERY FIRST attempt!
    const u1Attempts = tokenAttempts.filter(a => a.rt === '1//rt-u1');
    const u2Attempts = tokenAttempts.filter(a => a.rt === '1//rt-u2');
    assert.equal(u1Attempts.length, 2);
    assert.equal(u2Attempts.length, 1);
    assert.equal(u2Attempts[0].cid, idB);
    assert.equal(u2Attempts[0].csec, secB);
    refresher.stop();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
