import { closeSync, existsSync, openSync, readdirSync, readSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';
import { ACTIVE_TARGET } from './credential-vault.mjs';
import { createProxyFetcher } from './proxy.mjs';

const GO_KEYRING_B64_PREFIX = 'go-keyring-base64:';
const BASE64_BODY_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const DAILY_CCPA_LOAD_URL = 'https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist';
const DAILY_CCPA_QUOTA_URL = 'https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary';
const PROD_CCPA_QUOTA_URL = 'https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary';
const AICODE_QUOTA_URL = 'https://aicode.googleapis.com/v1alpha:fetchQuotaStatus';
const AICODE_LICENSES_URL = 'https://aicode.googleapis.com/v1alpha:fetchLicenses';

const TOKEN_REFRESH_MARGIN_MS = 120_000;
const PROJECT_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
const DEFAULT_CONCURRENCY = 2;
const DEFAULT_STAGGER_MS = 150;
const DEFAULT_INITIAL_DELAY_MS = 8_000;
const DEFAULT_INTERVAL_MINUTES = 5;

const BINARY_SCAN_CHUNK_BYTES = 4 * 1024 * 1024;
const BINARY_SCAN_OVERLAP_BYTES = 256;
const OAUTH_CLIENT_ID_RE = /(?<![0-9])\d{10,15}-[a-z0-9]{20,40}\.apps\.googleusercontent\.com/g;
const OAUTH_CLIENT_SECRET_RE = new RegExp('GOC' + 'SPX-[A-Za-z0-9_-]{28}', 'g');
const LANGUAGE_SERVER_FILE_RE = /^language_server(?:[_.-][a-z0-9_.-]+)?(?:\.exe)?$/i;

let cachedBinaryDiscovery = null; // { binaryPath, mtimeMs, size, clientIds, clientSecrets }

export const INACTIVE_QUOTA_REFRESH_INTERVALS = Object.freeze([1, 3, 5, 10, 15, 30, 60]);

function isRegularReadableFile(filePath) {
  try {
    return Boolean(filePath && statSync(filePath).isFile());
  } catch {
    return false;
  }
}

function collectLanguageServerBinariesFromDir(dirPath, out, seen) {
  if (!dirPath) return;
  try {
    if (!existsSync(dirPath)) return;
    const entries = readdirSync(dirPath, { withFileTypes: true });
    // Prefer exact language_server / language_server.exe first.
    const names = entries
      .filter(entry => entry.isFile() && LANGUAGE_SERVER_FILE_RE.test(entry.name))
      .map(entry => entry.name)
      .sort((a, b) => a.length - b.length || a.localeCompare(b));
    for (const name of names) {
      const full = join(dirPath, name);
      if (!seen.has(full)) {
        seen.add(full);
        out.push(full);
      }
    }
  } catch { /* Directory unreadable or missing. */ }
}

export function listAntigravityLanguageServerPaths({
  platform = process.platform,
  env = process.env,
  home = homedir(),
  execPath = process.execPath,
  binaryPaths = []
} = {}) {
  const out = [];
  const seen = new Set();
  const addFile = candidate => {
    if (typeof candidate !== 'string' || !candidate.trim()) return;
    const p = candidate.trim();
    if (!seen.has(p) && isRegularReadableFile(p)) {
      seen.add(p);
      out.push(p);
    }
  };

  for (const explicit of Array.isArray(binaryPaths) ? binaryPaths : []) addFile(explicit);
  addFile(env?.AGY_LANGUAGE_SERVER_PATH);
  addFile(env?.ANTIGRAVITY_LANGUAGE_SERVER_PATH);

  // Walk up from current executable (catches custom install dirs when launched via Antigravity).
  if (typeof execPath === 'string' && execPath) {
    let cur = dirname(execPath);
    for (let depth = 0; depth < 6 && cur; depth++) {
      collectLanguageServerBinariesFromDir(join(cur, 'Resources', 'bin'), out, seen);
      collectLanguageServerBinariesFromDir(join(cur, 'resources', 'bin'), out, seen);
      collectLanguageServerBinariesFromDir(join(cur, 'resources', 'app', 'extensions', 'antigravity', 'bin'), out, seen);
      const parent = dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }

  if (platform === 'darwin') {
    for (const appRoot of ['/Applications/Antigravity.app', join(home, 'Applications', 'Antigravity.app')]) {
      collectLanguageServerBinariesFromDir(join(appRoot, 'Contents', 'Resources', 'bin'), out, seen);
      collectLanguageServerBinariesFromDir(join(appRoot, 'Contents', 'Resources', 'app', 'extensions', 'antigravity', 'bin'), out, seen);
    }
  } else if (platform === 'win32') {
    const localAppData = env?.LOCALAPPDATA || join(home, 'AppData', 'Local');
    const programFiles = env?.PROGRAMFILES || 'C:\\Program Files';
    const programFilesX86 = env?.['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)';
    for (const base of [
      join(localAppData, 'Programs', 'Antigravity'),
      join(programFiles, 'Antigravity'),
      join(programFilesX86, 'Antigravity')
    ]) {
      collectLanguageServerBinariesFromDir(join(base, 'resources', 'bin'), out, seen);
      collectLanguageServerBinariesFromDir(join(base, 'resources', 'app', 'extensions', 'antigravity', 'bin'), out, seen);
    }
  } else {
    for (const base of [
      '/usr/share/antigravity',
      '/opt/antigravity',
      '/opt/Antigravity',
      join(home, '.local', 'share', 'antigravity')
    ]) {
      collectLanguageServerBinariesFromDir(join(base, 'resources', 'bin'), out, seen);
      collectLanguageServerBinariesFromDir(join(base, 'resources', 'app', 'extensions', 'antigravity', 'bin'), out, seen);
    }
  }
  return out;
}

export function extractOAuthMaterialFromFile(filePath) {
  if (!isRegularReadableFile(filePath)) {
    return { clientIds: [], clientSecrets: [], binaryPath: '' };
  }
  const st = statSync(filePath);
  if (
    cachedBinaryDiscovery &&
    cachedBinaryDiscovery.binaryPath === filePath &&
    cachedBinaryDiscovery.mtimeMs === st.mtimeMs &&
    cachedBinaryDiscovery.size === st.size
  ) {
    return {
      clientIds: [...cachedBinaryDiscovery.clientIds],
      clientSecrets: [...cachedBinaryDiscovery.clientSecrets],
      binaryPath: filePath
    };
  }

  const clientIds = new Set();
  const clientSecrets = new Set();
  const fd = openSync(filePath, 'r');
  const buf = Buffer.allocUnsafe(BINARY_SCAN_CHUNK_BYTES + BINARY_SCAN_OVERLAP_BYTES);
  let offset = 0;
  let carryLen = 0;
  try {
    while (offset < st.size) {
      const readLen = readSync(fd, buf, carryLen, BINARY_SCAN_CHUNK_BYTES, offset);
      if (readLen <= 0) break;
      const total = carryLen + readLen;
      const chunkText = buf.toString('latin1', 0, total);
      for (const match of chunkText.matchAll(OAUTH_CLIENT_ID_RE)) {
        clientIds.add(match[0]);
      }
      for (const match of chunkText.matchAll(OAUTH_CLIENT_SECRET_RE)) {
        clientSecrets.add(match[0]);
      }
      carryLen = Math.min(BINARY_SCAN_OVERLAP_BYTES, total);
      if (carryLen > 0) buf.copy(buf, 0, total - carryLen, total);
      offset += readLen;
    }
  } finally {
    closeSync(fd);
    buf.fill(0);
  }

  const ids = [...clientIds];
  const secrets = [...clientSecrets];
  if (ids.length && secrets.length) {
    cachedBinaryDiscovery = {
      binaryPath: filePath,
      mtimeMs: st.mtimeMs,
      size: st.size,
      clientIds: ids,
      clientSecrets: secrets
    };
  }
  return { clientIds: ids, clientSecrets: secrets, binaryPath: filePath };
}

export function discoverAntigravityOAuthClients({
  platform = process.platform,
  env = process.env,
  home = homedir(),
  execPath = process.execPath,
  binaryPaths = []
} = {}) {
  const explicitPairs = [];
  if (typeof env?.AGY_OAUTH_CLIENT_ID === 'string' && env.AGY_OAUTH_CLIENT_ID.trim() && typeof env?.AGY_OAUTH_CLIENT_SECRET === 'string' && env.AGY_OAUTH_CLIENT_SECRET.trim()) {
    explicitPairs.push({
      id: env.AGY_OAUTH_CLIENT_ID.trim(),
      secret: env.AGY_OAUTH_CLIENT_SECRET.trim()
    });
  }
  if (typeof env?.AGY_OAUTH_CLIENTS === 'string' && env.AGY_OAUTH_CLIENTS.trim()) {
    try {
      const parsed = JSON.parse(env.AGY_OAUTH_CLIENTS);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (typeof item?.id === 'string' && item.id.trim() && typeof item?.secret === 'string' && item.secret.trim()) {
            explicitPairs.push({ id: item.id.trim(), secret: item.secret.trim() });
          }
        }
      }
    } catch { /* Ignore malformed override JSON. */ }
  }
  if (explicitPairs.length) {
    return { pairs: explicitPairs, clientIds: [], clientSecrets: [], source: 'env' };
  }

  const candidates = listAntigravityLanguageServerPaths({ platform, env, home, execPath, binaryPaths });
  for (const binPath of candidates) {
    try {
      const material = extractOAuthMaterialFromFile(binPath);
      if (material.clientIds.length && material.clientSecrets.length) {
        return {
          pairs: [],
          clientIds: material.clientIds,
          clientSecrets: material.clientSecrets,
          source: 'language-server',
          binaryPath: binPath
        };
      }
    } catch { /* Try next candidate binary. */ }
  }
  return { pairs: [], clientIds: [], clientSecrets: [], source: 'none' };
}

function normalizeEmail(value) {
  return typeof value === 'string' && value.trim() ? value.trim().toLowerCase() : '';
}

function decodeStrictBase64(encoded) {
  const compact = String(encoded || '').replace(/\s+/g, '');
  if (!compact || !BASE64_BODY_RE.test(compact)) return null;
  const decoded = Buffer.from(compact, 'base64');
  return decoded.length ? decoded : null;
}

function extractJwtClientId(jwt) {
  if (typeof jwt !== 'string' || jwt.length > 16384) return '';
  const parts = jwt.split('.');
  if (parts.length !== 3) return '';
  let payloadBuf = null;
  try {
    payloadBuf = Buffer.from(parts[1], 'base64url');
    const payload = JSON.parse(payloadBuf.toString('utf8'));
    const aud = typeof payload?.aud === 'string' ? payload.aud.trim() : '';
    const azp = typeof payload?.azp === 'string' ? payload.azp.trim() : '';
    return azp || aud;
  } catch {
    return '';
  } finally {
    payloadBuf?.fill(0);
  }
}

function parseTimestampMs(raw) {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    return raw < 1e12 ? Math.floor(raw * 1000) : Math.floor(raw);
  }
  if (typeof raw === 'string' && raw.trim()) {
    const parsed = Date.parse(raw.trim());
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  if (raw && typeof raw === 'object') {
    const secs = Number(raw.seconds);
    const nanos = Number(raw.nanos || 0);
    if (Number.isFinite(secs) && secs > 0) {
      return Math.floor(secs * 1000 + (Number.isFinite(nanos) ? nanos / 1e6 : 0));
    }
  }
  return null;
}

function parseEnvelopeInternal(input, depth = 0) {
  if (!input || depth > 3) return null;
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input);
  const trimmed = text.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith(GO_KEYRING_B64_PREFIX)) {
    const decoded = decodeStrictBase64(trimmed.slice(GO_KEYRING_B64_PREFIX.length));
    if (!decoded) return null;
    try {
      return parseEnvelopeInternal(decoded, depth + 1);
    } finally {
      decoded.fill(0);
    }
  }
  if (!trimmed.startsWith('{')) return null;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;

  // Standalone SSH envelope { v: 1, token: "<base64>", scope?: ... } or nested base64 token
  if (typeof parsed.token === 'string' && parsed.token.trim() && depth < 3) {
    const inner = decodeStrictBase64(parsed.token);
    if (inner) {
      try {
        const nested = parseEnvelopeInternal(inner, depth + 1);
        if (nested) {
          return {
            ...nested,
            email: nested.email || normalizeEmail(parsed.id_token_email || parsed.email),
            authMethod: nested.authMethod || (typeof parsed.auth_method === 'string' ? parsed.auth_method.trim() : '')
          };
        }
      } finally {
        inner.fill(0);
      }
    }
  }

  const tok = parsed.token && typeof parsed.token === 'object' ? parsed.token : parsed;
  const refreshToken = typeof tok.refresh_token === 'string' && tok.refresh_token.trim()
    ? tok.refresh_token.trim()
    : (typeof parsed.refresh_token === 'string' && parsed.refresh_token.trim() ? parsed.refresh_token.trim() : '');
  const accessToken = typeof tok.access_token === 'string' && tok.access_token.trim()
    ? tok.access_token.trim()
    : (typeof parsed.access_token === 'string' && parsed.access_token.trim() ? parsed.access_token.trim() : '');
  const expiryMs = parseTimestampMs(tok.expiry ?? tok.expiry_date ?? parsed.expiry ?? parsed.expiry_date);
  const idToken = typeof parsed.id_token === 'string' && parsed.id_token.trim()
    ? parsed.id_token.trim()
    : (typeof tok.id_token === 'string' && tok.id_token.trim() ? tok.id_token.trim() : '');
  const clientId = (typeof parsed.client_id === 'string' && parsed.client_id.trim())
    || (typeof tok.client_id === 'string' && tok.client_id.trim())
    || extractJwtClientId(idToken);
  const email = normalizeEmail(parsed.id_token_email || parsed.email || tok.id_token_email || tok.email);
  const authMethod = typeof parsed.auth_method === 'string' ? parsed.auth_method.trim() : '';

  if (!refreshToken && !accessToken) return null;
  return {
    refreshToken,
    accessToken,
    expiryMs,
    clientId,
    email,
    authMethod
  };
}

export function parseOAuthCredentialEnvelope(envelopeText) {
  return parseEnvelopeInternal(envelopeText, 0);
}

export function normalizeQuotaResponse(payload) {
  if (!payload || typeof payload !== 'object') {
    return { groups: [], availableModels: [] };
  }
  const summary = (payload.quotaSummary && typeof payload.quotaSummary === 'object')
    ? payload.quotaSummary
    : (payload.response && typeof payload.response === 'object' ? payload.response : payload);
  const rawGroups = Array.isArray(summary.groups) ? summary.groups : [];
  const groups = [];
  for (const g of rawGroups) {
    if (!g || typeof g !== 'object' || typeof g.displayName !== 'string') continue;
    const buckets = [];
    for (const b of Array.isArray(g.buckets) ? g.buckets : []) {
      if (!b || typeof b !== 'object' || b.disabled === true) continue;
      const bucketId = String(b.bucketId || '').trim();
      if (!bucketId) continue;
      const rawFrac = b.remaining?.case === 'remainingFraction'
        ? b.remaining.value
        : b.remainingFraction;
      // Proto3 JSON omits default float 0.0 when an active bucket is fully exhausted.
      let remainingFraction = null;
      if (typeof rawFrac === 'number' && Number.isFinite(rawFrac)) {
        remainingFraction = Math.max(0, Math.min(1, rawFrac));
      } else if (rawFrac === undefined && b.remainingAmount == null) {
        remainingFraction = 0;
      }
      if (remainingFraction == null) continue;
      const rawResetMs = parseTimestampMs(b.resetTime ?? b.resetTimeMs);
      const description = typeof b.description === 'string' ? b.description : '';
      const resetTimeMs = (remainingFraction >= 1 && !description) ? null : rawResetMs;
      const rawWindow = String(b.window || b.refreshWindowLabel || '').toLowerCase();
      const win = (rawWindow === 'weekly' || /weekly/i.test(bucketId)) ? 'weekly' : '5h';
      buckets.push({
        bucketId,
        window: win,
        remainingFraction,
        resetTimeMs
      });
    }
    if (buckets.length) {
      groups.push({
        displayName: g.displayName.trim(),
        buckets
      });
    }
  }

  const models = [];
  const seenModels = new Set();
  if (Array.isArray(payload.buckets)) {
    for (const item of payload.buckets) {
      const label = String(item?.model?.modelId || item?.model?.displayName || '').trim().slice(0, 80);
      if (label && !seenModels.has(label)) {
        seenModels.add(label);
        models.push(label);
      }
    }
  }
  return { groups, availableModels: models.slice(0, 64) };
}

export function normalizeLicensesTier(payload) {
  const list = Array.isArray(payload?.licenses) ? payload.licenses : [];
  if (!list.length) return null;
  const chosen = list.find(item => item && typeof item.userTier === 'string' && item.userTier && !/free/i.test(item.userTier))
    || list.find(item => item && (item.userTier || item.tierDisplayName))
    || null;
  if (!chosen) return null;
  const id = typeof chosen.userTier === 'string' ? chosen.userTier.trim().slice(0, 120) : '';
  const name = typeof chosen.tierDisplayName === 'string' ? chosen.tierDisplayName.trim().slice(0, 120) : '';
  if (!id && !name) return null;
  const out = { id, name };
  const subText = typeof chosen.upgradeSubscription?.text === 'string' ? chosen.upgradeSubscription.text.trim().slice(0, 300) : '';
  const subUri = typeof chosen.upgradeSubscription?.uri === 'string' ? chosen.upgradeSubscription.uri.trim().slice(0, 500) : '';
  if (subText) out.upgradeSubscriptionText = subText;
  if (subUri) out.upgradeSubscriptionUri = subUri;
  return out;
}

function buildCandidateClientPairs({
  explicitPairs = null,
  discovered = null,
  clientId = '',
  authMethod = '',
  matchedSecretById,
  matchedIdBySecret,
  rejectedPairs,
  preferredPairByAuthMethod
}) {
  const ordered = [];
  const seen = new Set();
  const pushPair = (id, secret) => {
    if (!id || !secret) return;
    const key = `${id}\0${secret}`;
    if (seen.has(key) || rejectedPairs?.has(key)) return;
    seen.add(key);
    ordered.push({ id, secret });
  };

  const authKey = authMethod || 'default';
  const preferred = preferredPairByAuthMethod?.get(authKey);
  if (preferred) pushPair(preferred.id, preferred.secret);

  const staticList = Array.isArray(explicitPairs) && explicitPairs.length
    ? explicitPairs
    : (Array.isArray(discovered?.pairs) && discovered.pairs.length ? discovered.pairs : null);
  if (staticList) {
    if (clientId) {
      for (const c of staticList) {
        if (c?.id === clientId) pushPair(c.id, c.secret);
      }
    }
    for (const c of staticList) pushPair(c?.id, c?.secret);
    return ordered;
  }

  const ids = Array.isArray(discovered?.clientIds) ? discovered.clientIds : [];
  const secrets = Array.isArray(discovered?.clientSecrets) ? discovered.clientSecrets : [];
  if (!ids.length || !secrets.length) return ordered;

  const prioritizedIds = clientId && ids.includes(clientId)
    ? [clientId, ...ids.filter(id => id !== clientId)]
    : ids;

  // 1. Try already validated (id, secret) pairs first.
  for (const id of prioritizedIds) {
    const knownSecret = matchedSecretById?.get(id);
    if (knownSecret) pushPair(id, knownSecret);
  }
  // 2. Try remaining unmatched IDs with unmatched secrets.
  for (const id of prioritizedIds) {
    if (matchedSecretById?.has(id)) continue;
    for (const secret of secrets) {
      if (matchedIdBySecret?.has(secret) && matchedIdBySecret.get(secret) !== id) continue;
      pushPair(id, secret);
    }
  }
  return ordered;
}

function hasExpiredBucket(account, nowMs) {
  const syncedAtMs = Number.isFinite(account?.quotaObservedAtMs)
    ? account.quotaObservedAtMs
    : (Number.isFinite(account?.syncedAtMs) ? account.syncedAtMs : null);
  for (const g of Array.isArray(account?.groups) ? account.groups : []) {
    for (const b of Array.isArray(g?.buckets) ? g.buckets : []) {
      if (!b || b.disabled === true) continue;
      if (!Number.isFinite(b.resetTimeMs)) continue;
      if (syncedAtMs != null && syncedAtMs >= b.resetTimeMs) continue;
      if (nowMs >= b.resetTimeMs && typeof b.remainingFraction === 'number' && b.remainingFraction < 1) {
        return true;
      }
    }
  }
  return false;
}

function clampIntervalMinutes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_INTERVAL_MINUTES;
  return Math.max(1, Math.min(60, Math.round(n)));
}

export function normalizeLoadCodeAssistTier(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const pickTier = raw => {
    if (!raw || typeof raw !== 'object') return null;
    const id = typeof raw.id === 'string' ? raw.id.trim().slice(0, 120) : '';
    const name = typeof raw.name === 'string' ? raw.name.trim().slice(0, 120) : '';
    if (!id && !name) return null;
    const out = { id, name };
    const subText = typeof raw.upgradeSubscriptionText === 'string'
      ? raw.upgradeSubscriptionText.trim().slice(0, 300)
      : (typeof raw.upgradeSubscription?.text === 'string' ? raw.upgradeSubscription.text.trim().slice(0, 300) : '');
    const subUri = typeof raw.upgradeSubscriptionUri === 'string'
      ? raw.upgradeSubscriptionUri.trim().slice(0, 500)
      : (typeof raw.upgradeSubscription?.uri === 'string' ? raw.upgradeSubscription.uri.trim().slice(0, 500) : '');
    if (subText) out.upgradeSubscriptionText = subText;
    if (subUri) out.upgradeSubscriptionUri = subUri;
    return out;
  };
  return pickTier(payload.paidTier) || pickTier(payload.currentTier);
}

export function buildAntigravityUserAgent({
  platform = process.platform,
  arch = process.arch,
  authMethod = 'consumer'
} = {}) {
  const osType = platform === 'win32' ? 'windows' : (platform === 'darwin' ? 'darwin' : 'linux');
  const archTag = arch === 'x64' ? 'amd64' : (arch || 'arm64');
  const cleanMethod = typeof authMethod === 'string' && /^[a-z0-9_-]{1,32}$/i.test(authMethod.trim())
    ? authMethod.trim()
    : 'consumer';
  // daily-cloudcode-pa gates the Gemini Models quota summary group on aidev_client + cl>=minCL.
  return `antigravity/2.39.0/hub (os_type=${osType}; arch=${archTag}; aidev_client; cl=999999999; auth_method=${cleanMethod})`;
}

export function createInactiveQuotaRefresher({
  accounts,
  vault,
  quota = null,
  getSettings = () => ({ enabled: true, multiAccount: true, autoRefreshInactiveQuotas: true, inactiveQuotaRefreshIntervalMinutes: DEFAULT_INTERVAL_MINUTES }),
  getActiveHint = () => ({ activeId: '', activeEmail: '' }),
  isRemoteSsh = () => false,
  fetcher: customFetcher = null,
  oauthClients = null,
  languageServerPaths = null,
  platform = process.platform,
  arch = process.arch,
  home = homedir(),
  env = process.env,
  now = () => Date.now(),
  onUpdated = null,
  concurrency = DEFAULT_CONCURRENCY,
  staggerMs = DEFAULT_STAGGER_MS,
  initialDelayMs = DEFAULT_INITIAL_DELAY_MS,
  requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS
} = {}) {
  const fetcher = customFetcher || createProxyFetcher({ home, env });
  const tokenCache = new Map();   // accountId -> { refreshHash, accessToken, expiresAtMs }
  const projectCache = new Map(); // accountId -> { refreshHash, project, tier, fetchedAtMs }
  const lastErrors = new Map();   // accountId -> { code, message, atMs }
  const inFlight = new Map();     // accountId -> Promise
  const matchedSecretById = new Map(); // clientId -> clientSecret
  const matchedIdBySecret = new Map(); // clientSecret -> clientId
  const rejectedPairs = new Set();     // `${clientId}\0${clientSecret}` that returned invalid_client
  const preferredPairByAuthMethod = new Map(); // authMethod -> { id, secret }
  let batchInFlight = null;
  let initialTimer = null;
  let intervalTimer = null;
  let activeIntervalMs = 0;
  let stopped = false;
  let activeAbort = null;

  function clearTimers() {
    if (initialTimer) { clearTimeout(initialTimer); initialTimer = null; }
    if (intervalTimer) { clearInterval(intervalTimer); intervalTimer = null; }
    activeIntervalMs = 0;
  }

  async function exchangeRefreshToken(parsedCred, signal) {
    if (!parsedCred?.refreshToken) {
      return { ok: false, code: 'missing-refresh-token', message: '凭据中缺少刷新令牌，请重新登录该账号' };
    }
    const discovered = Array.isArray(oauthClients) && oauthClients.length
      ? null
      : discoverAntigravityOAuthClients({
          platform,
          env,
          home,
          binaryPaths: Array.isArray(languageServerPaths) ? languageServerPaths : []
        });
    const triedKeys = new Set();
    let lastError = { ok: false, code: 'token-refresh-failed', message: '刷新 OAuth 访问令牌失败' };
    let attemptedAny = false;

    while (true) {
      const candidates = buildCandidateClientPairs({
        explicitPairs: oauthClients,
        discovered,
        clientId: parsedCred.clientId,
        authMethod: parsedCred.authMethod,
        matchedSecretById,
        matchedIdBySecret,
        rejectedPairs,
        preferredPairByAuthMethod
      }).filter(c => !triedKeys.has(`${c.id}\0${c.secret}`));
      if (!candidates.length) break;

      const client = candidates[0];
      const pairKey = `${client.id}\0${client.secret}`;
      triedKeys.add(pairKey);
      attemptedAny = true;

      const body = new URLSearchParams({
        client_id: client.id,
        client_secret: client.secret,
        refresh_token: parsedCred.refreshToken,
        grant_type: 'refresh_token'
      }).toString();
      let res;
      try {
        res = await fetcher(OAUTH_TOKEN_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body,
          timeoutMs: requestTimeoutMs,
          signal
        });
      } catch (error) {
        if (signal?.aborted) throw error;
        return { ok: false, code: 'network-error', message: error?.message || '网络请求失败' };
      }
      const json = await res.json().catch(() => null);
      if (res.ok && typeof json?.access_token === 'string' && json.access_token) {
        matchedSecretById.set(client.id, client.secret);
        matchedIdBySecret.set(client.secret, client.id);
        preferredPairByAuthMethod.set(parsedCred.authMethod || 'default', { id: client.id, secret: client.secret });
        const expiresInSec = Number.isFinite(Number(json.expires_in)) && Number(json.expires_in) > 0
          ? Number(json.expires_in)
          : 3600;
        return {
          ok: true,
          accessToken: json.access_token,
          expiresAtMs: now() + expiresInSec * 1000
        };
      }
      const errCode = String(json?.error || '').trim().toLowerCase();
      const errDesc = String(json?.error_description || '').trim();
      if (errCode === 'invalid_grant') {
        return { ok: false, code: 'invalid-grant', message: '账号授权已过期或被撤销，请重新登录该账号' };
      }
      if (errCode === 'invalid_client') {
        rejectedPairs.add(pairKey);
        lastError = { ok: false, code: errCode, message: errDesc || 'OAuth 客户端不匹配' };
        continue;
      }
      if (errCode === 'unauthorized_client') {
        // Google authenticated this (clientId, clientSecret) pair; it just does not own this refresh_token.
        matchedSecretById.set(client.id, client.secret);
        matchedIdBySecret.set(client.secret, client.id);
        lastError = { ok: false, code: errCode, message: errDesc || 'OAuth 客户端不匹配' };
        continue;
      }
      return {
        ok: false,
        code: errCode || `http-${res.status}`,
        message: errDesc || `刷新令牌失败 (HTTP ${res.status})`
      };
    }

    if (!attemptedAny) {
      return { ok: false, code: 'oauth-client-unavailable', message: '未找到本机 Antigravity 客户端 OAuth 配置，请确认已安装 Antigravity' };
    }
    return lastError;
  }

  async function resolveAccessToken(accountId, refreshHash, parsedCred, { forceRefresh = false, signal } = {}) {
    const ts = now();
    if (!forceRefresh) {
      const cached = tokenCache.get(accountId);
      if (cached && cached.refreshHash === refreshHash && cached.expiresAtMs > ts + TOKEN_REFRESH_MARGIN_MS) {
        return { ok: true, accessToken: cached.accessToken, fromCache: true };
      }
      if (parsedCred.accessToken && Number.isFinite(parsedCred.expiryMs) && parsedCred.expiryMs > ts + TOKEN_REFRESH_MARGIN_MS) {
        tokenCache.set(accountId, {
          refreshHash,
          accessToken: parsedCred.accessToken,
          expiresAtMs: parsedCred.expiryMs
        });
        return { ok: true, accessToken: parsedCred.accessToken, fromCache: true };
      }
    }
    const refreshed = await exchangeRefreshToken(parsedCred, signal);
    if (!refreshed.ok) {
      tokenCache.delete(accountId);
      return refreshed;
    }
    tokenCache.set(accountId, {
      refreshHash,
      accessToken: refreshed.accessToken,
      expiresAtMs: refreshed.expiresAtMs
    });
    return { ok: true, accessToken: refreshed.accessToken, fromCache: false };
  }

  async function resolveProjectAndTier(accountId, refreshHash, accessToken, authMethod, { forceRefresh = false, signal } = {}) {
    const ts = now();
    if (!forceRefresh) {
      const cached = projectCache.get(accountId);
      if (cached && cached.refreshHash === refreshHash && ts - cached.fetchedAtMs < PROJECT_CACHE_TTL_MS) {
        return { ok: true, project: cached.project, tier: cached.tier, fromCache: true };
      }
    }
    const ua = buildAntigravityUserAgent({ platform, arch, authMethod });
    let res;
    try {
      res = await fetcher(DAILY_CCPA_LOAD_URL, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
          'User-Agent': ua
        },
        body: JSON.stringify({ metadata: { ideType: 'ANTIGRAVITY' } }),
        timeoutMs: Math.min(requestTimeoutMs, 10_000),
        signal
      });
    } catch (error) {
      if (signal?.aborted) throw error;
      return { ok: false, project: '', tier: null, fromCache: false };
    }
    if (res.status === 401) {
      return { ok: false, unauthorized: true, project: '', tier: null, fromCache: false };
    }
    if (!res.ok) {
      return { ok: false, project: '', tier: null, fromCache: false };
    }
    const json = await res.json().catch(() => null);
    const project = typeof json?.cloudaicompanionProject === 'string' ? json.cloudaicompanionProject.trim() : '';
    const tier = normalizeLoadCodeAssistTier(json);
    projectCache.set(accountId, { refreshHash, project, tier, fetchedAtMs: ts });
    return { ok: true, project, tier, fromCache: false };
  }

  async function fetchQuotaOnce(accessToken, { project = '', authMethod = 'consumer', signal } = {}) {
    const ua = buildAntigravityUserAgent({ platform, arch, authMethod });
    const postHeaders = {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
      'User-Agent': ua
    };
    const body = JSON.stringify(project ? { project } : {});

    // Primary: daily-cloudcode-pa retrieveUserQuotaSummary with Antigravity aidev_client UA
    // (matches Antigravity language_server and returns real live Gemini + Claude/GPT quotas).
    let lastStatus = 0;
    let lastNetworkError = '';
    for (const [source, url] of [
      ['daily-ccpa', DAILY_CCPA_QUOTA_URL],
      ['ccpa', PROD_CCPA_QUOTA_URL]
    ]) {
      let ccpaRes;
      try {
        ccpaRes = await fetcher(url, {
          method: 'POST',
          headers: postHeaders,
          body,
          timeoutMs: requestTimeoutMs,
          signal
        });
      } catch (error) {
        if (signal?.aborted) throw error;
        lastNetworkError = error?.message || '拉取实时额度网络失败';
        continue;
      }
      lastStatus = ccpaRes.status;
      if (ccpaRes.status === 401) {
        return { ok: false, unauthorized: true, code: 'unauthorized', message: '访问令牌已失效' };
      }
      if (!ccpaRes.ok) continue;
      const json = await ccpaRes.json().catch(() => null);
      const normalized = normalizeQuotaResponse(json);
      if (normalized.groups.length > 0) {
        return { ok: true, ...normalized, source };
      }
    }

    // Fallback: AICode fetchQuotaStatus when CCPA endpoints are unavailable for this token/account.
    let aicodeRes;
    try {
      aicodeRes = await fetcher(AICODE_QUOTA_URL, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'User-Agent': ua
        },
        timeoutMs: requestTimeoutMs,
        signal
      });
    } catch (error) {
      if (signal?.aborted) throw error;
      return { ok: false, code: 'network-error', message: error?.message || lastNetworkError || '拉取实时额度网络失败' };
    }
    if (aicodeRes.status === 401) {
      return { ok: false, unauthorized: true, code: 'unauthorized', message: '访问令牌已失效' };
    }
    if (aicodeRes.ok) {
      const json = await aicodeRes.json().catch(() => null);
      const normalized = normalizeQuotaResponse(json);
      if (normalized.groups.length > 0) {
        return { ok: true, ...normalized, source: 'aicode' };
      }
    }
    lastStatus = lastStatus || aicodeRes.status;
    if (!lastStatus && lastNetworkError) {
      return { ok: false, code: 'network-error', message: lastNetworkError };
    }
    return {
      ok: false,
      code: lastStatus === 403 ? 'forbidden' : `http-${lastStatus || 0}`,
      message: lastStatus === 403 ? '账号无权查询额度或需重新验证' : `额度接口返回异常 (HTTP ${lastStatus || 0})`
    };
  }

  async function fetchTierBestEffort(accessToken, authMethod, signal) {
    try {
      const res = await fetcher(AICODE_LICENSES_URL, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'User-Agent': buildAntigravityUserAgent({ platform, arch, authMethod })
        },
        timeoutMs: Math.min(requestTimeoutMs, 10_000),
        signal
      });
      if (!res.ok) return null;
      const json = await res.json().catch(() => null);
      return normalizeLicensesTier(json);
    } catch {
      return null;
    }
  }

  async function refreshSingleAccount(account, { includeTier = false, signal } = {}) {
    if (!account?.id || !account?.email) {
      return { ok: false, accountId: account?.id || '', skipped: true, code: 'invalid-account', message: '账号信息无效' };
    }
    if (inFlight.has(account.id)) return inFlight.get(account.id);

    const run = (async () => {
      if (!vault || typeof vault.readTargetEnvelope !== 'function' || typeof vault.targetFor !== 'function') {
        return { ok: false, accountId: account.id, skipped: true, code: 'vault-unsupported', message: '当前系统不支持读取凭据库' };
      }
      const target = vault.targetFor(account.id);
      let envRes = vault.readTargetEnvelope(target, { expectedEmail: account.email });
      if ((!envRes?.ok || !envRes?.exists) && account._allowActiveFallback) {
        envRes = vault.readTargetEnvelope(ACTIVE_TARGET, { expectedEmail: account.email });
      }
      if (!envRes?.ok || !envRes?.exists || !envRes?.envelope) {
        const err = {
          ok: false,
          accountId: account.id,
          code: envRes?.mismatch ? 'credential-mismatch' : 'missing-credential',
          message: envRes?.error || '未找到该账号的本地凭据'
        };
        lastErrors.set(account.id, { code: err.code, message: err.message, atMs: now() });
        return err;
      }

      const parsedCred = parseOAuthCredentialEnvelope(envRes.envelope);
      const refreshHash = envRes.refreshHash || envRes.hash || '';
      if (!parsedCred) {
        const err = { ok: false, accountId: account.id, code: 'invalid-credential', message: '无法解析该账号的 OAuth 凭据' };
        lastErrors.set(account.id, { code: err.code, message: err.message, atMs: now() });
        return err;
      }

      let tokenRes = await resolveAccessToken(account.id, refreshHash, parsedCred, { forceRefresh: false, signal });
      if (!tokenRes.ok) {
        lastErrors.set(account.id, { code: tokenRes.code, message: tokenRes.message, atMs: now() });
        return { ok: false, accountId: account.id, code: tokenRes.code, message: tokenRes.message };
      }

      const authMethod = parsedCred.authMethod || 'consumer';
      let projRes = await resolveProjectAndTier(account.id, refreshHash, tokenRes.accessToken, authMethod, {
        forceRefresh: includeTier,
        signal
      });
      if (projRes.unauthorized && tokenRes.fromCache) {
        tokenRes = await resolveAccessToken(account.id, refreshHash, parsedCred, { forceRefresh: true, signal });
        if (!tokenRes.ok) {
          lastErrors.set(account.id, { code: tokenRes.code, message: tokenRes.message, atMs: now() });
          return { ok: false, accountId: account.id, code: tokenRes.code, message: tokenRes.message };
        }
        projRes = await resolveProjectAndTier(account.id, refreshHash, tokenRes.accessToken, authMethod, {
          forceRefresh: true,
          signal
        });
      }

      let quotaRes = await fetchQuotaOnce(tokenRes.accessToken, {
        project: projRes.project || '',
        authMethod,
        signal
      });
      if (!quotaRes.ok && quotaRes.unauthorized && tokenRes.fromCache) {
        tokenRes = await resolveAccessToken(account.id, refreshHash, parsedCred, { forceRefresh: true, signal });
        if (!tokenRes.ok) {
          lastErrors.set(account.id, { code: tokenRes.code, message: tokenRes.message, atMs: now() });
          return { ok: false, accountId: account.id, code: tokenRes.code, message: tokenRes.message };
        }
        if (!projRes.ok) {
          projRes = await resolveProjectAndTier(account.id, refreshHash, tokenRes.accessToken, authMethod, {
            forceRefresh: true,
            signal
          });
        }
        quotaRes = await fetchQuotaOnce(tokenRes.accessToken, {
          project: projRes.project || '',
          authMethod,
          signal
        });
      }

      if (!quotaRes.ok) {
        lastErrors.set(account.id, { code: quotaRes.code, message: quotaRes.message, atMs: now() });
        return { ok: false, accountId: account.id, code: quotaRes.code, message: quotaRes.message };
      }

      let tier = projRes.tier || null;
      if (!tier && (includeTier || !account.tier?.id || !account.tier?.name)) {
        tier = await fetchTierBestEffort(tokenRes.accessToken, authMethod, signal);
      }

      const observedAt = now();
      if (typeof accounts?.applyRemoteQuota === 'function') {
        accounts.applyRemoteQuota(account.id, {
          groups: quotaRes.groups,
          tier,
          availableModels: quotaRes.availableModels,
          observedAt
        });
      } else if (typeof accounts?.recordQuotaSnapshot === 'function') {
        accounts.recordQuotaSnapshot(account.email, quotaRes.groups, observedAt);
      }
      try {
        quota?.recordSnapshot?.(account.email, quotaRes.groups, observedAt);
      } catch { /* Non-fatal snapshot cache write. */ }
      lastErrors.delete(account.id);
      return {
        ok: true,
        accountId: account.id,
        email: account.email,
        observedAt,
        source: quotaRes.source,
        groupCount: quotaRes.groups.length
      };
    })().finally(() => {
      inFlight.delete(account.id);
    });

    inFlight.set(account.id, run);
    return run;
  }

  async function refreshAccounts({
    accountId = '',
    accountIds = null,
    onlyStale = false,
    maxAgeMs = 0,
    includeDisabled = false,
    includeTier = false,
    activeId: explicitActiveId = '',
    activeEmail: explicitActiveEmail = ''
  } = {}) {
    if (stopped) {
      return { ok: true, refreshed: 0, failed: 0, skipped: 0, results: [], errors: {} };
    }
    const singleId = typeof accountId === 'string' ? accountId.trim() : '';
    const isBatch = !singleId && !Array.isArray(accountIds);
    if (isBatch && batchInFlight) return batchInFlight;

    const execute = async () => {
      const snapshot = accounts?.list?.();
      if (!snapshot || snapshot.switchPending || snapshot.vaultSupported === false || !Array.isArray(snapshot.accounts)) {
        return { ok: true, refreshed: 0, failed: 0, skipped: 0, results: [], errors: {} };
      }
      const hint = getActiveHint?.() || {};
      const effActiveId = explicitActiveId || hint.activeId || snapshot.activeId || '';
      const effActiveEmail = normalizeEmail(explicitActiveEmail || hint.activeEmail || '');
      const isActiveAccount = acct => Boolean(
        (effActiveId && acct.id === effActiveId) ||
        (effActiveEmail && normalizeEmail(acct.email) === effActiveEmail)
      );

      let targets;
      if (singleId) {
        const found = snapshot.accounts.find(a => a.id === singleId);
        targets = found ? [found] : [];
      } else if (Array.isArray(accountIds)) {
        const wanted = new Set(accountIds.filter(id => typeof id === 'string' && id));
        targets = snapshot.accounts.filter(a => wanted.has(a.id) && a.hasCredential !== false && !isActiveAccount(a));
      } else {
        targets = snapshot.accounts.filter(a =>
          !isActiveAccount(a) &&
          a.hasCredential !== false &&
          (includeDisabled || !a.disabled)
        );
      }

      const ts = now();
      if (onlyStale && maxAgeMs > 0) {
        targets = targets.filter(acct => {
          const observed = Number.isFinite(acct.quotaObservedAtMs)
            ? acct.quotaObservedAtMs
            : (Number.isFinite(acct.syncedAtMs) ? acct.syncedAtMs : 0);
          return !observed || (ts - observed >= maxAgeMs) || hasExpiredBucket(acct, ts);
        });
      }

      if (!targets.length) {
        return { ok: true, refreshed: 0, failed: 0, skipped: 0, results: [], errors: {} };
      }

      const controller = new AbortController();
      activeAbort = controller;
      const results = [];
      const errors = {};
      let refreshed = 0;
      let failed = 0;
      let skipped = 0;
      let nextIndex = 0;
      const limit = Math.max(1, Math.min(concurrency, targets.length));

      const worker = async workerIdx => {
        if (staggerMs > 0 && workerIdx > 0) {
          await new Promise(resolve => setTimeout(resolve, workerIdx * staggerMs));
        }
        while (!stopped && !controller.signal.aborted) {
          const idx = nextIndex++;
          if (idx >= targets.length) break;
          const acct = targets[idx];
          if (staggerMs > 0 && idx >= limit) {
            await new Promise(resolve => setTimeout(resolve, staggerMs));
          }
          if (stopped || controller.signal.aborted) break;
          // Re-check pending switch before each account so we yield immediately on switch.
          if (accounts?.list?.()?.switchPending) break;
          try {
            const res = await refreshSingleAccount(acct, { includeTier, signal: controller.signal });
            results.push(res);
            if (res.ok) refreshed++;
            else if (res.skipped) skipped++;
            else {
              failed++;
              errors[acct.id] = { code: res.code || 'refresh-failed', message: res.message || '刷新失败' };
            }
          } catch (error) {
            if (controller.signal.aborted || stopped) break;
            failed++;
            const msg = error?.message || '刷新失败';
            errors[acct.id] = { code: 'refresh-failed', message: msg };
            results.push({ ok: false, accountId: acct.id, code: 'refresh-failed', message: msg });
          }
        }
      };

      try {
        await Promise.all(Array.from({ length: limit }, (_, i) => worker(i)));
      } finally {
        if (activeAbort === controller) activeAbort = null;
      }

      if (refreshed > 0 && !stopped) {
        try {
          onUpdated?.(accounts.list(), quota?.snapshots?.(now()) || null);
        } catch { /* Ignore broadcast errors. */ }
      }
      return { ok: true, refreshed, failed, skipped, results, errors };
    };

    if (isBatch) {
      batchInFlight = execute().finally(() => { batchInFlight = null; });
      return batchInFlight;
    }
    return execute();
  }

  function sync() {
    if (stopped) return;
    const s = getSettings?.() || {};
    const shouldRun = Boolean(
      s.enabled !== false &&
      s.multiAccount === true &&
      s.autoRefreshInactiveQuotas !== false &&
      !isRemoteSsh?.()
    );
    if (!shouldRun) {
      clearTimers();
      return;
    }
    const intervalMs = clampIntervalMinutes(s.inactiveQuotaRefreshIntervalMinutes) * 60_000;
    if (intervalTimer && activeIntervalMs === intervalMs) return;
    clearTimers();
    activeIntervalMs = intervalMs;
    const runScheduled = () => {
      if (stopped) return;
      const cur = getSettings?.() || {};
      if (cur.enabled === false || cur.multiAccount !== true || cur.autoRefreshInactiveQuotas === false || isRemoteSsh?.()) {
        clearTimers();
        return;
      }
      const maxAge = Math.max(30_000, intervalMs - 15_000);
      void refreshAccounts({ onlyStale: true, maxAgeMs: maxAge }).catch(() => {});
    };
    if (initialDelayMs >= 0) {
      initialTimer = setTimeout(() => {
        initialTimer = null;
        runScheduled();
      }, initialDelayMs);
      initialTimer.unref?.();
    }
    intervalTimer = setInterval(runScheduled, intervalMs);
    intervalTimer.unref?.();
  }

  function stop() {
    stopped = true;
    clearTimers();
    try { activeAbort?.abort(); } catch {}
    activeAbort = null;
    tokenCache.clear();
    projectCache.clear();
  }

  return {
    refreshAccounts,
    refreshAccount: (accountId, opts = {}) => refreshAccounts({ ...opts, accountId }),
    sync,
    stop,
    clearTokenCache(accountId = '') {
      if (accountId) {
        tokenCache.delete(accountId);
        projectCache.delete(accountId);
      } else {
        tokenCache.clear();
        projectCache.clear();
      }
    },
    getErrors() {
      return Object.fromEntries([...lastErrors.entries()].map(([id, e]) => [id, { ...e }]));
    }
  };
}
