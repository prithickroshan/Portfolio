const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const MAX_PDF_BYTES = 5 * 1024 * 1024; // 5 MB
const COOKIE_NAME = 'portfolio_admin_session';
const OAUTH_STATE_COOKIE = 'portfolio_oauth_state';
const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours

const STORAGE_ROOT = path.join(__dirname, '..', '.private-storage');
const META_PATH = path.join(STORAGE_ROOT, 'metadata.json');
const FILES_DIR = path.join(STORAGE_ROOT, 'files');

const ACCESS_DENIED_MSG = 'Access denied. You are not authorized to access this dashboard.';

function getAuthorizedEmail() {
  return String(process.env.ADMIN_EMAIL || 'prithickr@gmail.com')
    .replace(/^['"]|['"]$/g, '')
    .trim()
    .toLowerCase();
}

function getAuthorizedEmails() {
  const raw = getAuthorizedEmail();
  const list = raw ? raw.split(',').map((s) => s.trim()).filter(Boolean) : [];
  if (!list.includes('prithickr@gmail.com')) list.push('prithickr@gmail.com');
  return list;
}

function isAuthorizedEmail(email) {
  if (!email || typeof email !== 'string') return false;
  const normalized = email.trim().toLowerCase();
  return getAuthorizedEmails().some((allowed) => safeTimingEqual(normalized, allowed));
}

function getAdminPassword() {
  return process.env.ADMIN_PASSWORD || '';
}

function getSessionSecret() {
  return process.env.SESSION_SECRET || process.env.ADMIN_PASSWORD || process.env.GOOGLE_CLIENT_SECRET || '';
}

function ensureStorage() {
  if (!fs.existsSync(FILES_DIR)) {
    fs.mkdirSync(FILES_DIR, { recursive: true });
  }
  if (!fs.existsSync(META_PATH)) {
    const initial = { published: null, draft: null, archive: [] };
    fs.writeFileSync(META_PATH, JSON.stringify(initial, null, 2), 'utf8');
  }
}

function readMeta() {
  ensureStorage();
  return JSON.parse(fs.readFileSync(META_PATH, 'utf8'));
}

function writeMeta(meta) {
  ensureStorage();
  fs.writeFileSync(META_PATH, JSON.stringify(meta, null, 2), 'utf8');
}

function safeTimingEqual(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyPassword(inputPassword) {
  const expected = getAdminPassword();
  if (!expected || !inputPassword) return false;
  return safeTimingEqual(inputPassword, expected);
}

function createSessionToken(email) {
  const secret = getSessionSecret();
  if (!secret) throw new Error('SESSION_SECRET or ADMIN_PASSWORD must be configured.');
  const exp = Date.now() + SESSION_TTL_MS;
  const emailB64 = Buffer.from(String(email).trim().toLowerCase(), 'utf8').toString('base64url');
  const nonce = crypto.randomBytes(16).toString('hex');
  const payload = `${exp}.${emailB64}.${nonce}`;
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function verifySessionToken(token) {
  const secret = getSessionSecret();
  if (!secret || !token || typeof token !== 'string') {
    return { valid: false, authorized: false, email: null };
  }
  const parts = token.split('.');
  if (parts.length !== 4) {
    return { valid: false, authorized: false, email: null };
  }
  const [expStr, emailB64, nonce, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() > exp) {
    return { valid: false, authorized: false, email: null };
  }
  const payload = `${expStr}.${emailB64}.${nonce}`;
  const expectedSig = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  if (!safeTimingEqual(sig, expectedSig)) {
    return { valid: false, authorized: false, email: null };
  }
  const email = Buffer.from(emailB64, 'base64url').toString('utf8');
  return {
    valid: true,
    authorized: isAuthorizedEmail(email),
    email
  };
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    out[key] = decodeURIComponent(val);
  }
  return out;
}

function getAuthState(req) {
  const cookies = parseCookies(req.headers.cookie || '');
  return verifySessionToken(cookies[COOKIE_NAME]);
}

function isAuthenticated(req) {
  const st = getAuthState(req);
  return st.valid && st.authorized;
}

function sanitizeFilename(name) {
  const base = path.basename(String(name || 'resume.pdf')).replace(/[^a-zA-Z0-9._-]/g, '_');
  return base.toLowerCase().endsWith('.pdf') ? base : `${base}.pdf`;
}

function validatePdfBuffer(buffer, mimeType, filename) {
  if (!buffer || !Buffer.isBuffer(buffer) || buffer.length === 0) {
    return 'Uploaded file is empty.';
  }
  if (buffer.length > MAX_PDF_BYTES) {
    return `File exceeds maximum allowed size of ${MAX_PDF_BYTES / (1024 * 1024)} MB.`;
  }
  if (filename && !String(filename).toLowerCase().endsWith('.pdf')) {
    return 'Only .pdf files are accepted.';
  }
  if (mimeType && mimeType !== 'application/pdf' && mimeType !== 'application/x-pdf') {
    return 'Invalid content type. Only application/pdf is accepted.';
  }
  const header = buffer.subarray(0, 5).toString('ascii');
  if (header !== '%PDF-') {
    return 'Invalid PDF file signature.';
  }
  return null;
}

function saveDraft(buffer, originalName) {
  const meta = readMeta();
  if (meta.draft && meta.draft.storageKey) {
    const oldPath = path.join(FILES_DIR, meta.draft.storageKey);
    if (fs.existsSync(oldPath)) fs.unlinkSync(oldPath);
  }
  const id = `draft_${Date.now()}_${crypto.randomBytes(6).toString('hex')}`;
  const storageKey = `${id}.pdf`;
  fs.writeFileSync(path.join(FILES_DIR, storageKey), buffer);

  meta.draft = {
    id,
    filename: sanitizeFilename(originalName),
    sizeBytes: buffer.length,
    uploadedAt: new Date().toISOString(),
    storageKey
  };
  writeMeta(meta);
  return publicMetaView(meta.draft);
}

function getDraftFile() {
  const meta = readMeta();
  if (!meta.draft || !meta.draft.storageKey) return null;
  const filePath = path.join(FILES_DIR, meta.draft.storageKey);
  if (!fs.existsSync(filePath)) return null;
  return { meta: meta.draft, buffer: fs.readFileSync(filePath) };
}

function deleteDraft() {
  const meta = readMeta();
  if (!meta.draft) return false;
  if (meta.draft.storageKey) {
    const filePath = path.join(FILES_DIR, meta.draft.storageKey);
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  }
  meta.draft = null;
  writeMeta(meta);
  return true;
}

function publishDraft() {
  const meta = readMeta();
  if (!meta.draft || !meta.draft.storageKey) {
    return { error: 'No unpublished draft available to publish.' };
  }
  if (meta.published) {
    meta.archive.unshift({
      ...meta.published,
      archivedAt: new Date().toISOString()
    });
  }
  meta.published = {
    id: `pub_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
    filename: meta.draft.filename,
    sizeBytes: meta.draft.sizeBytes,
    uploadedAt: meta.draft.uploadedAt,
    publishedAt: new Date().toISOString(),
    storageKey: meta.draft.storageKey
  };
  meta.draft = null;
  writeMeta(meta);
  return { published: publicMetaView(meta.published) };
}

function getPublishedFile() {
  const meta = readMeta();
  if (!meta.published || !meta.published.storageKey) return null;
  const filePath = path.join(FILES_DIR, meta.published.storageKey);
  if (!fs.existsSync(filePath)) return null;
  return { meta: meta.published, buffer: fs.readFileSync(filePath) };
}

function getArchiveFile(id) {
  const meta = readMeta();
  const item = meta.archive.find((a) => a.id === id);
  if (!item || !item.storageKey) return null;
  const filePath = path.join(FILES_DIR, item.storageKey);
  if (!fs.existsSync(filePath)) return null;
  return { meta: item, buffer: fs.readFileSync(filePath) };
}

function publicMetaView(item) {
  if (!item) return null;
  return {
    id: item.id,
    filename: item.filename,
    sizeBytes: item.sizeBytes,
    uploadedAt: item.uploadedAt,
    publishedAt: item.publishedAt || null,
    archivedAt: item.archivedAt || null
  };
}

function getAdminStatus() {
  const meta = readMeta();
  return {
    published: publicMetaView(meta.published),
    draft: publicMetaView(meta.draft),
    archive: meta.archive.map(publicMetaView)
  };
}

module.exports = {
  COOKIE_NAME,
  OAUTH_STATE_COOKIE,
  MAX_PDF_BYTES,
  ACCESS_DENIED_MSG,
  getAuthorizedEmail,
  isAuthorizedEmail,
  verifyPassword,
  createSessionToken,
  verifySessionToken,
  parseCookies,
  getAuthState,
  isAuthenticated,
  validatePdfBuffer,
  saveDraft,
  getDraftFile,
  deleteDraft,
  publishDraft,
  getPublishedFile,
  getArchiveFile,
  getAdminStatus
};
