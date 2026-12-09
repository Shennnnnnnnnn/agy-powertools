import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { extractCredentialMeta } from './credential-vault.mjs';

export const ACCOUNTS_EXPORT_FORMAT = 'agy-powertools-accounts';
export const ACCOUNTS_EXPORT_SCHEMA_VERSION = 1;
export const ACCOUNTS_IMPORT_MAX_BYTES = 16 * 1024 * 1024;
export const ACCOUNTS_MAX_COUNT = 500;
const MAX_CREDENTIAL_BYTES = 64 * 1024;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const AVATAR_DATA_RE = /^data:image\/(?:jpeg|jpg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/;
const CONTROL_RE = /[\u0000-\u001f\u007f]/g;
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 128 * 1024 * 1024;
const AAD_PREFIX = `${ACCOUNTS_EXPORT_FORMAT}:v${ACCOUNTS_EXPORT_SCHEMA_VERSION}`;

function fail(code, message, extra = {}) {
  const err = new Error(message);
  err.code = code;
  Object.assign(err, extra);
  throw err;
}

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function sanitizeText(raw, maxLen) {
  if (typeof raw !== 'string') return '';
  const clean = raw.replace(CONTROL_RE, ' ').replace(/\s+/g, ' ').trim();
  if (!clean) return '';
  return Array.from(clean).slice(0, maxLen).join('').trim();
}

function sanitizeAvatarUrl(url) {
  const value = String(url || '').trim();
  if (!value || value.length > 49152) return '';
  if (AVATAR_DATA_RE.test(value)) return value;
  try {
    const parsed = new URL(value);
    if (parsed.protocol === 'https:') return value;
  } catch {}
  return '';
}

function sanitizeTier(tier) {
  if (!tier || typeof tier !== 'object') return { id: '', name: '' };
  const out = {
    id: String(tier.id || '').trim().slice(0, 120),
    name: String(tier.name || '').trim().slice(0, 120)
  };
  if (typeof tier.description === 'string' && tier.description.trim()) {
    out.description = tier.description.trim().slice(0, 200);
  }
  if (typeof tier.upgradeSubscriptionText === 'string' && tier.upgradeSubscriptionText.trim()) {
    out.upgradeSubscriptionText = tier.upgradeSubscriptionText.trim().slice(0, 300);
  }
  if (typeof tier.upgradeSubscriptionUri === 'string' && tier.upgradeSubscriptionUri.trim()) {
    out.upgradeSubscriptionUri = tier.upgradeSubscriptionUri.trim().slice(0, 500);
  }
  if (tier.multiplier === 5 || tier.multiplier === 20) {
    out.multiplier = tier.multiplier;
  }
  return out;
}

function sanitizeGroups(groups) {
  if (!Array.isArray(groups)) return [];
  return groups
    .filter(g => g && typeof g.displayName === 'string')
    .map(g => ({
      displayName: g.displayName.trim().slice(0, 120),
      buckets: Array.isArray(g.buckets)
        ? g.buckets
          .filter(b => b && b.disabled !== true)
          .map(b => {
            const remainingFraction = typeof b.remainingFraction === 'number' && Number.isFinite(b.remainingFraction)
              ? Math.max(0, Math.min(1, b.remainingFraction))
              : null;
            const rawResetMs = Number.isFinite(b.resetTimeMs) ? Math.floor(b.resetTimeMs) : null;
            const resetTimeMs = (remainingFraction != null && remainingFraction >= 1 && b.description === '') ? null : rawResetMs;
            return {
              bucketId: String(b.bucketId || '').slice(0, 120),
              window: b.window === 'weekly' || /weekly/i.test(b.bucketId || '') ? 'weekly' : '5h',
              remainingFraction,
              resetTimeMs
            };
          })
        : []
    }))
    .filter(g => g.displayName || g.buckets.length > 0);
}

function sanitizeModels(models) {
  if (!Array.isArray(models)) return [];
  return [...new Set(models.map(m => String(m || '').trim().slice(0, 80)).filter(Boolean))].slice(0, 64);
}

function sanitizeTags(tags) {
  if (!Array.isArray(tags)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of tags) {
    const clean = sanitizeText(raw, 80);
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
      if (out.length >= 32) break;
    }
  }
  return out;
}

function buildEnvelopeFromRefreshToken({ email, refreshToken, accessToken = '', expiry = '', authMethod = 'consumer' }) {
  const payload = {
    token: {
      access_token: typeof accessToken === 'string' ? accessToken.trim() : '',
      token_type: 'Bearer',
      refresh_token: refreshToken.trim(),
      expiry: typeof expiry === 'string' && expiry.trim() ? expiry.trim() : '0001-01-01T00:00:00Z'
    },
    auth_method: typeof authMethod === 'string' && authMethod.trim() ? authMethod.trim() : 'consumer',
    id_token_email: email
  };
  const buf = Buffer.from(JSON.stringify(payload), 'utf8');
  try {
    return `go-keyring-base64:${buf.toString('base64')}`;
  } finally {
    buf.fill(0);
  }
}

function isPowerOfTwo(n) {
  return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
}

function decodeBase64Strict(str) {
  if (typeof str !== 'string') return null;
  const compact = str.replace(/\s+/g, '');
  if (!compact || !BASE64_RE.test(compact)) return null;
  return Buffer.from(compact, 'base64');
}

function parseRawInput(rawInput) {
  if (typeof rawInput === 'string') {
    const trimmed = rawInput.trim();
    if (!trimmed) fail('empty-file', '导入文件内容为空');
    if (Buffer.byteLength(trimmed, 'utf8') > ACCOUNTS_IMPORT_MAX_BYTES) {
      fail('too-large', '导入文件过大（超过 16 MB 限制）');
    }
    try {
      return JSON.parse(trimmed);
    } catch {
      fail('invalid-json', '导入文件 JSON 格式无效');
    }
  }
  if (rawInput && typeof rawInput === 'object') {
    let serializedBytes = 0;
    try {
      serializedBytes = Buffer.byteLength(JSON.stringify(rawInput), 'utf8');
    } catch {
      fail('invalid-data', '导入数据格式无效');
    }
    if (serializedBytes > ACCOUNTS_IMPORT_MAX_BYTES) {
      fail('too-large', '导入文件过大（超过 16 MB 限制）');
    }
    return rawInput;
  }
  fail('invalid-data', '导入数据格式无效');
}

export function exportAccountsBundle(accounts = [], {
  readCredential = null,
  includeCredentials = true,
  password = '',
  pluginVersion = '',
  exportedAt = new Date().toISOString()
} = {}) {
  const realAccounts = (Array.isArray(accounts) ? accounts : []).filter(a =>
    a &&
    typeof a.email === 'string' &&
    EMAIL_RE.test(a.email.trim()) &&
    a.source !== 'preview' &&
    !String(a.id || '').startsWith('preview-')
  );
  if (realAccounts.length > ACCOUNTS_MAX_COUNT) {
    fail('too-many-accounts', `最多支持导出 ${ACCOUNTS_MAX_COUNT} 个账号`);
  }

  let credentialCount = 0;
  let missingCredentialCount = 0;
  const exportedAccounts = realAccounts.map(acct => {
    const entry = {
      email: acct.email.trim(),
      name: typeof acct.name === 'string' ? acct.name : '',
      alias: typeof acct.alias === 'string' ? acct.alias : '',
      ...(typeof acct.note === 'string' && acct.note ? { note: sanitizeText(acct.note, 80) } : {}),
      ...(typeof acct.group === 'string' && acct.group ? { group: sanitizeText(acct.group, 80) } : {}),
      ...(Array.isArray(acct.tags) && acct.tags.length ? { tags: sanitizeTags(acct.tags) } : {}),
      ...(sanitizeAvatarUrl(acct.avatarUrl) ? { avatarUrl: sanitizeAvatarUrl(acct.avatarUrl) } : {}),
      tier: sanitizeTier(acct.tier),
      groups: sanitizeGroups(acct.groups),
      ...(Array.isArray(acct.availableModels) && acct.availableModels.length ? { availableModels: sanitizeModels(acct.availableModels) } : {}),
      disabled: Boolean(acct.disabled),
      onboardingAccepted: Boolean(acct.onboardingAccepted),
      ...(typeof acct.isGcpTos === 'boolean' ? { isGcpTos: acct.isGcpTos } : {}),
      ...(Number.isFinite(acct.syncedAtMs) ? { syncedAtMs: Math.floor(acct.syncedAtMs) } : {}),
      ...(Number.isFinite(acct.quotaObservedAtMs) ? { quotaObservedAtMs: Math.floor(acct.quotaObservedAtMs) } : {}),
      ...(Number.isFinite(acct.lastUsedAtMs) ? { lastUsedAtMs: Math.floor(acct.lastUsedAtMs) } : {})
    };
    if (includeCredentials && typeof readCredential === 'function') {
      const cred = readCredential(acct);
      if (typeof cred === 'string' && cred.trim()) {
        entry.credential = cred;
        credentialCount++;
      } else {
        missingCredentialCount++;
      }
    }
    return entry;
  });

  const cleanPassword = typeof password === 'string' ? password : '';
  const baseMeta = {
    format: ACCOUNTS_EXPORT_FORMAT,
    schemaVersion: ACCOUNTS_EXPORT_SCHEMA_VERSION,
    pluginVersion: typeof pluginVersion === 'string' ? pluginVersion : '',
    exportedAt,
    accountCount: exportedAccounts.length,
    credentialCount
  };

  if (cleanPassword.length > 0) {
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = scryptSync(cleanPassword, salt, 32, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: SCRYPT_MAXMEM });
    const plainBuf = Buffer.from(JSON.stringify({ accounts: exportedAccounts }), 'utf8');
    let ciphertext;
    let tag;
    try {
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      cipher.setAAD(Buffer.from(AAD_PREFIX, 'utf8'));
      ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
      tag = cipher.getAuthTag();
    } finally {
      key.fill(0);
      plainBuf.fill(0);
    }
    return {
      payload: {
        ...baseMeta,
        encrypted: true,
        kdf: {
          algorithm: 'scrypt',
          N: SCRYPT_N,
          r: SCRYPT_R,
          p: SCRYPT_P,
          salt: salt.toString('base64')
        },
        cipher: {
          algorithm: 'aes-256-gcm',
          iv: iv.toString('base64'),
          tag: tag.toString('base64')
        },
        ciphertext: ciphertext.toString('base64')
      },
      encrypted: true,
      accountCount: exportedAccounts.length,
      credentialCount,
      missingCredentialCount
    };
  }

  return {
    payload: {
      ...baseMeta,
      encrypted: false,
      accounts: exportedAccounts
    },
    encrypted: false,
    accountCount: exportedAccounts.length,
    credentialCount,
    missingCredentialCount
  };
}

function decryptBundle(payload, password) {
  if (typeof password !== 'string' || !password.length) {
    fail('password-required', '该备份文件已加密，请输入解密密码', {
      accountCount: Number.isInteger(payload.accountCount) ? payload.accountCount : null,
      exportedAt: typeof payload.exportedAt === 'string' ? payload.exportedAt : ''
    });
  }
  const kdf = payload.kdf;
  const cipherInfo = payload.cipher;
  if (!kdf || typeof kdf !== 'object' || kdf.algorithm !== 'scrypt') {
    fail('invalid-data', '不支持的加密算法或密钥派生参数');
  }
  if (!cipherInfo || typeof cipherInfo !== 'object' || cipherInfo.algorithm !== 'aes-256-gcm') {
    fail('invalid-data', '不支持的加密算法');
  }
  const N = Number(kdf.N);
  const r = Number(kdf.r);
  const p = Number(kdf.p);
  if (!isPowerOfTwo(N) || N < 1024 || N > 131072 || !Number.isInteger(r) || r < 1 || r > 16 || !Number.isInteger(p) || p < 1 || p > 4) {
    fail('invalid-data', '密钥派生参数超出安全范围');
  }
  const salt = decodeBase64Strict(kdf.salt);
  const iv = decodeBase64Strict(cipherInfo.iv);
  const tag = decodeBase64Strict(cipherInfo.tag);
  const ciphertext = decodeBase64Strict(payload.ciphertext);
  if (!salt || salt.length < 8 || salt.length > 64 || !iv || iv.length !== 12 || !tag || tag.length !== 16 || !ciphertext || !ciphertext.length) {
    fail('invalid-data', '加密备份文件结构损坏');
  }

  const key = scryptSync(password, salt, 32, { N, r, p, maxmem: SCRYPT_MAXMEM });
  let plainBuf = null;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(AAD_PREFIX, 'utf8'));
    decipher.setAuthTag(tag);
    plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plainBuf.toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.accounts)) {
      fail('missing-accounts', '备份文件缺少有效的账号列表');
    }
    return parsed.accounts;
  } catch (error) {
    if (error?.code === 'missing-accounts') throw error;
    fail('invalid-password', '解密密码错误或备份文件已损坏');
  } finally {
    key.fill(0);
    plainBuf?.fill(0);
  }
}

export function inspectImportedAccountsBundle(rawInput) {
  const payload = parseRawInput(rawInput);
  if (Array.isArray(payload)) {
    return {
      format: 'generic-list',
      encrypted: false,
      accountCount: payload.length,
      exportedAt: ''
    };
  }
  if (!payload || typeof payload !== 'object') {
    fail('invalid-data', '导入数据格式无效');
  }
  if (payload.format === ACCOUNTS_EXPORT_FORMAT) {
    if (!Number.isInteger(payload.schemaVersion) || payload.schemaVersion < 1 || payload.schemaVersion > ACCOUNTS_EXPORT_SCHEMA_VERSION) {
      fail('unsupported-version', '不支持的账号备份版本');
    }
    const encrypted = payload.encrypted === true;
    const count = encrypted
      ? (Number.isInteger(payload.accountCount) ? payload.accountCount : null)
      : (Array.isArray(payload.accounts) ? payload.accounts.length : 0);
    return {
      format: ACCOUNTS_EXPORT_FORMAT,
      encrypted,
      accountCount: count,
      credentialCount: Number.isInteger(payload.credentialCount) ? payload.credentialCount : null,
      exportedAt: typeof payload.exportedAt === 'string' ? payload.exportedAt : ''
    };
  }
  if (typeof payload.format === 'string' && payload.format !== ACCOUNTS_EXPORT_FORMAT) {
    fail('invalid-format', '不支持的账号备份文件格式');
  }
  if (Array.isArray(payload.accounts)) {
    return {
      format: 'generic-list',
      encrypted: false,
      accountCount: payload.accounts.length,
      exportedAt: typeof payload.exportedAt === 'string' ? payload.exportedAt : ''
    };
  }
  fail('missing-accounts', '导入文件缺少有效的账号列表');
}

export function parseImportedAccountsBundle(rawInput, { password = '' } = {}) {
  const payload = parseRawInput(rawInput);
  let rawAccounts = null;
  let encrypted = false;
  let format = 'generic-list';

  if (Array.isArray(payload)) {
    rawAccounts = payload;
  } else if (payload && typeof payload === 'object') {
    if (payload.format === ACCOUNTS_EXPORT_FORMAT) {
      format = ACCOUNTS_EXPORT_FORMAT;
      if (!Number.isInteger(payload.schemaVersion) || payload.schemaVersion < 1 || payload.schemaVersion > ACCOUNTS_EXPORT_SCHEMA_VERSION) {
        fail('unsupported-version', '不支持的账号备份版本');
      }
      if (payload.encrypted === true) {
        encrypted = true;
        rawAccounts = decryptBundle(payload, password);
      } else {
        if (!Array.isArray(payload.accounts)) {
          fail('missing-accounts', '账号备份文件缺少有效的 accounts 数组');
        }
        rawAccounts = payload.accounts;
      }
    } else if (typeof payload.format === 'string') {
      fail('invalid-format', '不支持的账号备份文件格式');
    } else if (Array.isArray(payload.accounts)) {
      rawAccounts = payload.accounts;
    } else {
      fail('missing-accounts', '导入文件缺少有效的账号列表');
    }
  } else {
    fail('invalid-data', '导入数据格式无效');
  }

  if (!Array.isArray(rawAccounts) || rawAccounts.length === 0) {
    fail('no-accounts', '导入文件中未找到有效账号');
  }
  if (rawAccounts.length > ACCOUNTS_MAX_COUNT) {
    fail('too-many-accounts', `单次最多导入 ${ACCOUNTS_MAX_COUNT} 个账号`);
  }

  const byEmail = new Map();
  const warnings = [];

  for (const item of rawAccounts) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rawEmail = typeof item.email === 'string' ? item.email.trim() : '';
    const emailKey = normalizeEmail(rawEmail);
    if (!EMAIL_RE.test(emailKey)) {
      warnings.push('跳过邮箱格式无效的条目');
      continue;
    }

    let credential = '';
    if (typeof item.credential === 'string' && item.credential.trim()) {
      const credStr = item.credential.trim();
      if (Buffer.byteLength(credStr, 'utf8') > MAX_CREDENTIAL_BYTES) {
        warnings.push(`${rawEmail}: 凭据体积超过限制，已跳过凭据`);
      } else {
        const meta = extractCredentialMeta(credStr);
        if (meta.emailConflict) {
          warnings.push(`${rawEmail}: 凭据包含冲突邮箱，已跳过凭据`);
        } else if (meta.email && meta.email !== emailKey) {
          warnings.push(`${rawEmail}: 凭据归属 ${meta.email} 与账号不一致，已跳过凭据`);
        } else {
          credential = credStr;
        }
      }
    } else {
      const rt = (typeof item.refresh_token === 'string' && item.refresh_token.trim())
        || (typeof item.refreshToken === 'string' && item.refreshToken.trim())
        || '';
      if (rt) {
        credential = buildEnvelopeFromRefreshToken({
          email: rawEmail,
          refreshToken: rt,
          accessToken: typeof item.access_token === 'string' ? item.access_token : (typeof item.accessToken === 'string' ? item.accessToken : ''),
          expiry: typeof item.expiry === 'string' ? item.expiry : '',
          authMethod: typeof item.auth_method === 'string' ? item.auth_method : (typeof item.authMethod === 'string' ? item.authMethod : 'consumer')
        });
      }
    }

    const sanitized = {
      email: rawEmail,
      name: sanitizeText(item.name, 80) || rawEmail.split('@')[0],
      alias: sanitizeText(item.alias, 40),
      note: sanitizeText(item.note, 80),
      group: sanitizeText(item.group, 80),
      tags: sanitizeTags(item.tags),
      avatarUrl: sanitizeAvatarUrl(item.avatarUrl),
      tier: sanitizeTier(item.tier),
      groups: sanitizeGroups(item.groups),
      availableModels: sanitizeModels(item.availableModels),
      disabled: Boolean(item.disabled),
      onboardingAccepted: Boolean(item.onboardingAccepted),
      isGcpTos: typeof item.isGcpTos === 'boolean' ? item.isGcpTos : null,
      syncedAtMs: Number.isFinite(item.syncedAtMs) && item.syncedAtMs > 0 ? Math.floor(item.syncedAtMs) : null,
      quotaObservedAtMs: Number.isFinite(item.quotaObservedAtMs) && item.quotaObservedAtMs > 0
        ? Math.floor(item.quotaObservedAtMs)
        : (Number.isFinite(item.syncedAtMs) && item.syncedAtMs > 0 ? Math.floor(item.syncedAtMs) : null),
      lastUsedAtMs: Number.isFinite(item.lastUsedAtMs) && item.lastUsedAtMs > 0 ? Math.floor(item.lastUsedAtMs) : null,
      credential
    };

    const prev = byEmail.get(emailKey);
    if (!prev || (!prev.credential && sanitized.credential)) {
      byEmail.set(emailKey, sanitized);
    }
  }

  const accounts = [...byEmail.values()];
  if (!accounts.length) {
    fail('no-accounts', '导入文件中未找到可导入的有效账号');
  }

  return {
    format,
    encrypted,
    accounts,
    warnings
  };
}
