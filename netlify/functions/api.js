const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const projectsStore = require('../../lib/projects-store');

const MAX_PDF_BYTES = 5 * 1024 * 1024;
const COOKIE_NAME = 'portfolio_admin_session';
const OAUTH_STATE_COOKIE = 'portfolio_oauth_state';
const SESSION_TTL_MS = 1000 * 60 * 60 * 12;
const ACCESS_DENIED_MSG = 'Access denied. You are not authorized to access this dashboard.';

function safeTimingEqual(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function getAuthorizedEmails() {
  const raw = String(process.env.ADMIN_EMAIL || 'prithickr@gmail.com')
    .replace(/^['"]|['"]$/g, '')
    .trim()
    .toLowerCase();
  const list = raw ? raw.split(',').map((s) => s.trim()).filter(Boolean) : [];
  if (!list.includes('prithickr@gmail.com')) list.push('prithickr@gmail.com');
  return list;
}

function isAuthorizedEmail(email) {
  if (!email || typeof email !== 'string') return false;
  const normalized = email.trim().toLowerCase();
  return getAuthorizedEmails().some((allowed) => safeTimingEqual(normalized, allowed));
}

function getSecret() {
  return process.env.SESSION_SECRET || process.env.ADMIN_PASSWORD || process.env.GOOGLE_CLIENT_SECRET || '';
}

function createSessionToken(email) {
  const secret = getSecret();
  const exp = Date.now() + SESSION_TTL_MS;
  const emailB64 = Buffer.from(String(email).trim().toLowerCase(), 'utf8').toString('base64url');
  const nonce = crypto.randomBytes(16).toString('hex');
  const payload = `${exp}.${emailB64}.${nonce}`;
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function verifySessionToken(token) {
  const secret = getSecret();
  if (!secret || !token) return { valid: false, authorized: false, email: null };
  const parts = String(token).split('.');
  if (parts.length !== 4) return { valid: false, authorized: false, email: null };
  const [expStr, emailB64, nonce, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() > exp) return { valid: false, authorized: false, email: null };
  const expectedSig = crypto.createHmac('sha256', secret).update(`${expStr}.${emailB64}.${nonce}`).digest('hex');
  if (!safeTimingEqual(sig, expectedSig)) return { valid: false, authorized: false, email: null };
  const email = Buffer.from(emailB64, 'base64url').toString('utf8');
  return { valid: true, authorized: isAuthorizedEmail(email), email };
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function sanitizeFilename(name) {
  const base = path.basename(String(name || 'resume.pdf')).replace(/[^a-zA-Z0-9._-]/g, '_');
  return base.toLowerCase().endsWith('.pdf') ? base : `${base}.pdf`;
}

function validatePdfBuffer(buffer, mimeType, filename) {
  if (!buffer || buffer.length === 0) return 'Uploaded file is empty.';
  if (buffer.length > MAX_PDF_BYTES) return 'File exceeds maximum allowed size of 5 MB.';
  if (filename && !String(filename).toLowerCase().endsWith('.pdf')) return 'Only .pdf files are accepted.';
  if (mimeType && mimeType !== 'application/pdf' && mimeType !== 'application/x-pdf') {
    return 'Invalid content type. Only application/pdf is accepted.';
  }
  if (buffer.subarray(0, 5).toString('ascii') !== '%PDF-') return 'Invalid PDF file signature.';
  return null;
}

async function getBlobStore(event) {
  const { connectLambda, getStore } = require('@netlify/blobs');
  if (event && event.blobs) {
    connectLambda(event);
  }
  return getStore({ name: 'private-resumes' });
}

async function readMeta(blobStore) {
  const raw = await blobStore.get('metadata.json', { type: 'json' });
  return raw || { published: null, draft: null, archive: [] };
}

function isGoogleConfigured() {
  return Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
}

function getGoogleRedirectUri(event) {
  if (process.env.GOOGLE_REDIRECT_URI) return process.env.GOOGLE_REDIRECT_URI;
  const host = event.headers.host || 'prithickroshan.netlify.app';
  const proto = event.headers['x-forwarded-proto'] || 'https';
  return `${proto}://${host}/api/admin/google/callback`;
}

function makeCookie(name, val, maxAgeSec) {
  return `${name}=${encodeURIComponent(val)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}; Secure`;
}

exports.handler = async (event) => {
  const rawPath = event.path.replace(/^\/\.netlify\/functions\/api/, '') || '/';
  const method = event.httpMethod;
  const cookies = parseCookies(event.headers.cookie || event.headers.Cookie || '');
  const auth = verifySessionToken(cookies[COOKIE_NAME]);

  const json = (statusCode, body, headers = {}) => ({
    statusCode,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
    body: JSON.stringify(body)
  });

  if (method === 'GET' && rawPath === '/api/admin/auth-methods') {
    return json(200, { googleEnabled: isGoogleConfigured() });
  }

  if (method === 'GET' && (rawPath === '/admin' || rawPath === '/admin/')) {
    if (auth.valid && !auth.authorized) {
      console.info('[admin] stale/unauthorized session cleared', {
        adminEmailConfigured: Boolean(process.env.ADMIN_EMAIL),
        emailMatch: false
      });
      return {
        statusCode: 403,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': makeCookie(COOKIE_NAME, '', 0),
          'Cache-Control': 'no-store'
        },
        body: `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Access Denied</title></head><body style="background:#0B0D10;color:#F1F3F5;font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0"><div style="max-width:420px;background:#151921;border:1px solid rgba(248,113,113,0.3);border-radius:10px;padding:2rem;text-align:center"><h1 style="color:#F87171;font-size:1.15rem">403 Forbidden</h1><p style="color:#9BA3B0;margin:.75rem 0 1.25rem">${ACCESS_DENIED_MSG}</p><a href="/admin" style="color:#60A5FA;margin-right:1rem">Try Again</a><a href="/" style="color:#9BA3B0">Portfolio</a></div></body></html>`
      };
    }
    const viewName = auth.valid && auth.authorized ? 'admin-dashboard.html' : 'admin-login.html';
    const html = fs.readFileSync(path.join(__dirname, '..', '..', 'private-views', viewName), 'utf8');
    return {
      statusCode: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
      body: html
    };
  }

  if (method === 'GET' && rawPath === '/api/admin/google/start') {
    if (!isGoogleConfigured()) return json(404, { error: 'Google OAuth is not configured.' });
    const state = crypto.randomBytes(24).toString('hex');
    const params = new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID,
      redirect_uri: getGoogleRedirectUri(event),
      response_type: 'code',
      scope: 'openid email profile',
      state,
      prompt: 'select_account'
    });
    return {
      statusCode: 302,
      headers: {
        Location: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
        'Set-Cookie': makeCookie(OAUTH_STATE_COOKIE, state, 600),
        'Cache-Control': 'no-store'
      },
      body: ''
    };
  }

  if (method === 'GET' && rawPath === '/api/admin/google/callback') {
    if (!isGoogleConfigured()) return json(404, { error: 'Google OAuth is not configured.' });
    const qs = event.queryStringParameters || {};
    if (!qs.code || !qs.state || !cookies[OAUTH_STATE_COOKIE] || cookies[OAUTH_STATE_COOKIE] !== qs.state) {
      return json(400, { error: 'Invalid OAuth state.' });
    }
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: qs.code,
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: getGoogleRedirectUri(event),
        grant_type: 'authorization_code'
      })
    });
    const tokenData = await tokenRes.json();
    if (!tokenRes.ok || !tokenData.access_token) return json(401, { error: 'Google authentication failed.' });

    const userRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const userData = await userRes.json();
    if (!userRes.ok || !userData.email || !userData.email_verified) {
      return json(401, { error: 'Verified email is required.' });
    }
    const emailMatch = isAuthorizedEmail(userData.email);
    console.info('[admin-oauth]', {
      adminEmailConfigured: Boolean(process.env.ADMIN_EMAIL),
      emailMatch
    });
    if (!emailMatch) {
      return {
        statusCode: 403,
        multiValueHeaders: { 'Set-Cookie': [makeCookie(OAUTH_STATE_COOKIE, '', 0), makeCookie(COOKIE_NAME, '', 0)] },
        headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
        body: `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Access Denied</title></head><body style="background:#0B0D10;color:#F1F3F5;font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0"><div style="max-width:420px;background:#151921;border:1px solid rgba(248,113,113,0.3);border-radius:10px;padding:2rem;text-align:center"><h1 style="color:#F87171;font-size:1.15rem">403 Forbidden</h1><p style="color:#9BA3B0">${ACCESS_DENIED_MSG}</p><a href="/" style="color:#60A5FA">Return to Portfolio</a></div></body></html>`
      };
    }
    const sessionToken = createSessionToken(userData.email);
    return {
      statusCode: 302,
      multiValueHeaders: { 'Set-Cookie': [makeCookie(OAUTH_STATE_COOKIE, '', 0), makeCookie(COOKIE_NAME, sessionToken, 43200)] },
      headers: { Location: '/admin', 'Cache-Control': 'no-store' },
      body: ''
    };
  }

  if (method === 'POST' && rawPath === '/api/admin/login') {
    let rawBody = event.body || '{}';
    if (event.isBase64Encoded && event.body) {
      rawBody = Buffer.from(event.body, 'base64').toString('utf8');
    }
    let body = {};
    try { body = JSON.parse(rawBody); } catch {}
    const emailMatch = Boolean(body.email && isAuthorizedEmail(body.email));
    const expected = process.env.ADMIN_PASSWORD || '';
    if (!emailMatch) {
      console.info('[admin-login]', {
        stage: 'email_check_failed',
        adminEmailConfigured: Boolean(process.env.ADMIN_EMAIL),
        adminPasswordConfigured: Boolean(expected),
        sessionSecretConfigured: Boolean(process.env.SESSION_SECRET),
        submittedEmailPresent: Boolean(body.email),
        emailMatch: false
      });
      return json(403, { error: ACCESS_DENIED_MSG }, { 'Set-Cookie': makeCookie(COOKIE_NAME, '', 0) });
    }
    if (!expected) {
      console.info('[admin-login]', { stage: 'password_env_missing', adminEmailConfigured: Boolean(process.env.ADMIN_EMAIL), emailMatch: true });
      return json(500, { error: 'ADMIN_PASSWORD is not configured.' });
    }
    if (!body.password || !safeTimingEqual(body.password, expected)) {
      console.info('[admin-login]', { stage: 'password_check_failed', adminEmailConfigured: Boolean(process.env.ADMIN_EMAIL), emailMatch: true });
      return json(401, { error: 'Invalid credentials.' });
    }
    console.info('[admin-login]', { stage: 'login_success', adminEmailConfigured: Boolean(process.env.ADMIN_EMAIL), emailMatch: true });
    const token = createSessionToken(body.email);
    return json(200, { ok: true }, { 'Set-Cookie': makeCookie(COOKIE_NAME, token, 43200) });
  }

  if (method === 'POST' && rawPath === '/api/admin/logout') {
    return json(200, { ok: true }, { 'Set-Cookie': makeCookie(COOKIE_NAME, '', 0) });
  }

async function readProjectsBlob(blobStore) {
  const raw = await blobStore.get('projects.json', { type: 'json' });
  if (!raw || !Array.isArray(raw)) {
    await blobStore.setJSON('projects.json', projectsStore.DEFAULT_PROJECTS);
    return projectsStore.sortProjects(projectsStore.DEFAULT_PROJECTS);
  }
  return projectsStore.sortProjects(raw);
}

  if (method === 'GET' && rawPath === '/api/projects') {
    const blobStore = await getBlobStore(event);
    const list = await readProjectsBlob(blobStore);
    return json(200, { projects: list.filter((p) => p.status === 'published') });
  }

  if (method === 'GET' && rawPath.startsWith('/api/projects/image/')) {
    const id = path.basename(decodeURIComponent(rawPath.slice('/api/projects/image/'.length)));
    const blobStore = await getBlobStore(event);
    const list = await readProjectsBlob(blobStore);
    const isPubImg = list.some((p) => p.status === 'published' && p.imageUrl === `/api/projects/image/${id}`);
    if (!isPubImg) return json(404, { error: 'Image not found' });
    const imgMeta = await blobStore.get(`project-images/${id}.meta.json`, { type: 'json' });
    const data = await blobStore.get(`project-images/${id}`, { type: 'arrayBuffer' });
    if (!data) return json(404, { error: 'Image not found' });
    return {
      statusCode: 200,
      isBase64Encoded: true,
      headers: { 'Content-Type': (imgMeta && imgMeta.contentType) || 'image/png', 'Cache-Control': 'public, max-age=300' },
      body: Buffer.from(data).toString('base64')
    };
  }

  if (method === 'GET' && rawPath === '/api/resume/download') {
    const blobStore = await getBlobStore(event);
    const meta = await readMeta(blobStore);
    if (!meta.published) return json(404, { error: 'No published resume is available yet.' });
    const data = await blobStore.get(meta.published.storageKey, { type: 'arrayBuffer' });
    if (!data) return json(404, { error: 'Published resume file not found.' });
    return {
      statusCode: 200,
      isBase64Encoded: true,
      headers: {
        'Content-Type': 'application/pdf',
        'Content-Disposition': `attachment; filename="${meta.published.filename}"`,
        'Cache-Control': 'no-store'
      },
      body: Buffer.from(data).toString('base64')
    };
  }

  if (rawPath.startsWith('/api/admin/')) {
    if (!auth.valid) return json(401, { error: 'Unauthorized' });
    if (!auth.authorized) return json(403, { error: ACCESS_DENIED_MSG });
    const blobStore = await getBlobStore(event);
    const meta = await readMeta(blobStore);

    if (method === 'GET' && rawPath === '/api/admin/status') return json(200, meta);

    // ─── ADMIN PROJECTS CMS ───
    if (method === 'GET' && rawPath === '/api/admin/projects') {
      const list = await readProjectsBlob(blobStore);
      return json(200, { projects: list });
    }

    if (method === 'POST' && rawPath === '/api/admin/projects/upload-image') {
      const buf = event.isBase64Encoded ? Buffer.from(event.body || '', 'base64') : Buffer.from(event.body || '', 'binary');
      const contentType = String(event.headers['content-type'] || event.headers['Content-Type'] || '').split(';')[0].trim().toLowerCase();
      const check = projectsStore.validateImageBuffer(buf, contentType);
      if (check.error) return json(400, { error: check.error });
      const id = `img_${Date.now()}_${crypto.randomBytes(5).toString('hex')}.${check.ext}`;
      await blobStore.set(`project-images/${id}`, buf);
      await blobStore.setJSON(`project-images/${id}.meta.json`, { contentType: check.contentType });
      return json(200, { imageUrl: `/api/projects/image/${id}` });
    }

    if (method === 'GET' && rawPath.startsWith('/api/admin/projects/image/')) {
      const id = path.basename(decodeURIComponent(rawPath.slice('/api/admin/projects/image/'.length)));
      const imgMeta = await blobStore.get(`project-images/${id}.meta.json`, { type: 'json' });
      const data = await blobStore.get(`project-images/${id}`, { type: 'arrayBuffer' });
      if (!data) return json(404, { error: 'Image not found' });
      return {
        statusCode: 200,
        isBase64Encoded: true,
        headers: { 'Content-Type': (imgMeta && imgMeta.contentType) || 'image/png', 'Cache-Control': 'no-store' },
        body: Buffer.from(data).toString('base64')
      };
    }

    if (method === 'POST' && rawPath === '/api/admin/projects/reorder') {
      let rawBody = event.body || '{}';
      if (event.isBase64Encoded && event.body) rawBody = Buffer.from(event.body, 'base64').toString('utf8');
      let body = {};
      try { body = JSON.parse(rawBody); } catch {}
      if (!Array.isArray(body.orderedIds)) return json(400, { error: 'orderedIds array is required.' });
      const list = await readProjectsBlob(blobStore);
      const orderMap = new Map(body.orderedIds.map((id, idx) => [id, idx + 1]));
      const updated = projectsStore.sortProjects(list.map((p) => (orderMap.has(p.id) ? { ...p, displayOrder: orderMap.get(p.id) } : p)));
      await blobStore.setJSON('projects.json', updated);
      return json(200, { projects: updated });
    }

    if (method === 'POST' && rawPath === '/api/admin/projects') {
      let rawBody = event.body || '{}';
      if (event.isBase64Encoded && event.body) rawBody = Buffer.from(event.body, 'base64').toString('utf8');
      let body = {};
      try { body = JSON.parse(rawBody); } catch {}
      const resObj = projectsStore.validateAndBuildProject(body, null);
      if (resObj.error) return json(400, { error: resObj.error });
      const list = await readProjectsBlob(blobStore);
      list.push(resObj.project);
      const sorted = projectsStore.sortProjects(list);
      await blobStore.setJSON('projects.json', sorted);
      return json(201, { project: resObj.project });
    }

    if (rawPath.startsWith('/api/admin/projects/')) {
      const rest = rawPath.slice('/api/admin/projects/'.length);
      const list = await readProjectsBlob(blobStore);
      if (method === 'POST' && rest.endsWith('/duplicate')) {
        const id = decodeURIComponent(rest.slice(0, -'/duplicate'.length));
        const orig = list.find((p) => p.id === id);
        if (!orig) return json(404, { error: 'Project not found.' });
        const copyRes = projectsStore.validateAndBuildProject({
          ...orig,
          title: `${orig.title} (Copy)`,
          status: 'draft',
          displayOrder: list.length + 1
        }, null);
        list.push(copyRes.project);
        await blobStore.setJSON('projects.json', projectsStore.sortProjects(list));
        return json(201, { project: copyRes.project });
      }
      const id = decodeURIComponent(rest);
      const idx = list.findIndex((p) => p.id === id);
      if (idx === -1) return json(404, { error: 'Project not found.' });

      if (method === 'PUT') {
        let rawBody = event.body || '{}';
        if (event.isBase64Encoded && event.body) rawBody = Buffer.from(event.body, 'base64').toString('utf8');
        let body = {};
        try { body = JSON.parse(rawBody); } catch {}
        const resObj = projectsStore.validateAndBuildProject(body, list[idx]);
        if (resObj.error) return json(400, { error: resObj.error });
        list[idx] = resObj.project;
        await blobStore.setJSON('projects.json', projectsStore.sortProjects(list));
        return json(200, { project: resObj.project });
      }

      if (method === 'DELETE') {
        list.splice(idx, 1);
        await blobStore.setJSON('projects.json', projectsStore.sortProjects(list));
        return json(200, { deleted: true });
      }
    }

    if (method === 'POST' && rawPath === '/api/admin/upload') {
      const buf = event.isBase64Encoded ? Buffer.from(event.body || '', 'base64') : Buffer.from(event.body || '', 'binary');
      const filename = decodeURIComponent(event.headers['x-filename'] || 'resume.pdf');
      const contentType = String(event.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      const err = validatePdfBuffer(buf, contentType, filename);
      if (err) return json(400, { error: err });

      if (meta.draft && meta.draft.storageKey) await blobStore.delete(meta.draft.storageKey);
      const id = `draft_${Date.now()}_${crypto.randomBytes(6).toString('hex')}`;
      const storageKey = `${id}.pdf`;
      await blobStore.set(storageKey, buf);
      meta.draft = { id, filename: sanitizeFilename(filename), sizeBytes: buf.length, uploadedAt: new Date().toISOString(), storageKey };
      await blobStore.setJSON('metadata.json', meta);
      return json(200, { draft: meta.draft });
    }

    if (method === 'GET' && rawPath === '/api/admin/preview') {
      if (!meta.draft) return json(404, { error: 'No unpublished draft available.' });
      const data = await blobStore.get(meta.draft.storageKey, { type: 'arrayBuffer' });
      if (!data) return json(404, { error: 'Draft file not found.' });
      return {
        statusCode: 200,
        isBase64Encoded: true,
        headers: { 'Content-Type': 'application/pdf', 'Content-Disposition': `inline; filename="${meta.draft.filename}"`, 'Cache-Control': 'no-store' },
        body: Buffer.from(data).toString('base64')
      };
    }

    if (method === 'POST' && rawPath === '/api/admin/publish') {
      if (!meta.draft) return json(400, { error: 'No unpublished draft available to publish.' });
      if (meta.published) meta.archive.unshift({ ...meta.published, archivedAt: new Date().toISOString() });
      meta.published = {
        id: `pub_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
        filename: meta.draft.filename,
        sizeBytes: meta.draft.sizeBytes,
        uploadedAt: meta.draft.uploadedAt,
        publishedAt: new Date().toISOString(),
        storageKey: meta.draft.storageKey
      };
      meta.draft = null;
      await blobStore.setJSON('metadata.json', meta);
      return json(200, { published: meta.published });
    }

    if (method === 'DELETE' && rawPath === '/api/admin/draft') {
      if (meta.draft && meta.draft.storageKey) await blobStore.delete(meta.draft.storageKey);
      meta.draft = null;
      await blobStore.setJSON('metadata.json', meta);
      return json(200, { deleted: true });
    }

    if (method === 'GET' && rawPath.startsWith('/api/admin/archive/')) {
      const id = decodeURIComponent(rawPath.slice('/api/admin/archive/'.length));
      const item = (meta.archive || []).find((a) => a.id === id);
      if (!item) return json(404, { error: 'Archived version not found.' });
      const data = await blobStore.get(item.storageKey, { type: 'arrayBuffer' });
      if (!data) return json(404, { error: 'Archived file not found.' });
      return {
        statusCode: 200,
        isBase64Encoded: true,
        headers: { 'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="${item.filename}"`, 'Cache-Control': 'no-store' },
        body: Buffer.from(data).toString('base64')
      };
    }
  }

  return json(404, { error: 'Not found' });
};
