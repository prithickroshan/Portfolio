const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const store = require('./lib/resume-store');
const projectsStore = require('./lib/projects-store');

const PORT = Number(process.env.PORT) || 8765;
const ROOT_DIR = __dirname;
const INDEX_PATH = path.join(ROOT_DIR, 'index.html');
const LOGIN_PATH = path.join(ROOT_DIR, 'private-views', 'admin-login.html');
const DASHBOARD_PATH = path.join(ROOT_DIR, 'private-views', 'admin-dashboard.html');

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendHtml(res, status, filePath) {
  const html = fs.readFileSync(filePath, 'utf8');
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(html);
}

function sendAccessDeniedHtml(res) {
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><meta name="robots" content="noindex,nofollow"><title>Access Denied</title><style>body{background:#0B0D10;color:#F1F3F5;font-family:-apple-system,BlinkMacSystemFont,'Inter',sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.5rem;margin:0}.box{max-width:420px;background:#151921;border:1px solid rgba(248,113,113,0.3);border-radius:10px;padding:2rem;text-align:center}h1{font-size:1.15rem;color:#F87171;margin:0 0 .6rem}p{color:#9BA3B0;font-size:.9rem;margin:0 0 1.25rem}a{color:#60A5FA;text-decoration:none;font-size:.85rem}</style></head><body><div class="box"><h1>403 Forbidden</h1><p>${store.ACCESS_DENIED_MSG}</p><a href="/">Return to Portfolio</a></div></body></html>`;
  res.writeHead(403, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(html);
}

function readBodyBuffer(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function cookieHeader(name, value, maxAgeSec) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  return `${name}=${encodeURIComponent(value)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}${secure}`;
}

function isGoogleConfigured() {
  return Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
}

function getGoogleRedirectUri(req) {
  if (process.env.GOOGLE_REDIRECT_URI) return process.env.GOOGLE_REDIRECT_URI;
  const proto = req.headers['x-forwarded-proto'] || 'http';
  const host = req.headers.host || `localhost:${PORT}`;
  return `${proto}://${host}/api/admin/google/callback`;
}

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = reqUrl.pathname;

  try {
    // Public portfolio page
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return sendHtml(res, 200, INDEX_PATH);
    }

    // Public published projects API
    if (req.method === 'GET' && pathname === '/api/projects') {
      return sendJson(res, 200, { projects: projectsStore.getPublishedProjects() });
    }

    // Public project image (only if referenced by a published project)
    if (req.method === 'GET' && pathname.startsWith('/api/projects/image/')) {
      const id = decodeURIComponent(pathname.slice('/api/projects/image/'.length));
      const isPublishedImg = projectsStore.getPublishedProjects().some((p) => p.imageUrl === `/api/projects/image/${id}`);
      if (!isPublishedImg) {
        return sendJson(res, 404, { error: 'Image not found' });
      }
      const img = projectsStore.getImageLocal(id);
      if (!img) return sendJson(res, 404, { error: 'Image not found' });
      res.writeHead(200, { 'Content-Type': img.contentType, 'Cache-Control': 'public, max-age=300' });
      return res.end(img.buffer);
    }

    // Stable public resume download (published version only, no login required)
    if (req.method === 'GET' && pathname === '/api/resume/download') {
      const pub = store.getPublishedFile();
      if (!pub) {
        return sendJson(res, 404, { error: 'No published resume is available yet.' });
      }
      res.writeHead(200, {
        'Content-Type': 'application/pdf',
        'Content-Disposition': `attachment; filename="${pub.meta.filename}"`,
        'Content-Length': pub.buffer.length,
        'Cache-Control': 'no-store'
      });
      return res.end(pub.buffer);
    }

    // Auth methods discovery (boolean only, never exposes emails or secrets)
    if (req.method === 'GET' && pathname === '/api/admin/auth-methods') {
      return sendJson(res, 200, { googleEnabled: isGoogleConfigured() });
    }

    // Protected /admin route
    if (req.method === 'GET' && (pathname === '/admin' || pathname === '/admin/')) {
      const auth = store.getAuthState(req);
      if (!auth.valid) {
        return sendHtml(res, 200, LOGIN_PATH);
      }
      if (!auth.authorized) {
        return sendAccessDeniedHtml(res);
      }
      return sendHtml(res, 200, DASHBOARD_PATH);
    }

    // Google OAuth Start
    if (req.method === 'GET' && pathname === '/api/admin/google/start') {
      if (!isGoogleConfigured()) {
        return sendJson(res, 404, { error: 'Google OAuth is not configured.' });
      }
      const state = crypto.randomBytes(24).toString('hex');
      const params = new URLSearchParams({
        client_id: process.env.GOOGLE_CLIENT_ID,
        redirect_uri: getGoogleRedirectUri(req),
        response_type: 'code',
        scope: 'openid email profile',
        state,
        prompt: 'select_account'
      });
      res.writeHead(302, {
        'Location': `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
        'Set-Cookie': cookieHeader(store.OAUTH_STATE_COOKIE, state, 600),
        'Cache-Control': 'no-store'
      });
      return res.end();
    }

    // Google OAuth Callback (strict email verification)
    if (req.method === 'GET' && pathname === '/api/admin/google/callback') {
      if (!isGoogleConfigured()) {
        return sendJson(res, 404, { error: 'Google OAuth is not configured.' });
      }
      const code = reqUrl.searchParams.get('code');
      const state = reqUrl.searchParams.get('state');
      const cookies = store.parseCookies(req.headers.cookie || '');
      if (!code || !state || !cookies[store.OAUTH_STATE_COOKIE] || cookies[store.OAUTH_STATE_COOKIE] !== state) {
        return sendJson(res, 400, { error: 'Invalid OAuth state.' });
      }

      const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code,
          client_id: process.env.GOOGLE_CLIENT_ID,
          client_secret: process.env.GOOGLE_CLIENT_SECRET,
          redirect_uri: getGoogleRedirectUri(req),
          grant_type: 'authorization_code'
        })
      });
      const tokenData = await tokenRes.json();
      if (!tokenRes.ok || !tokenData.access_token) {
        return sendJson(res, 401, { error: 'Google authentication failed.' });
      }

      const userRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
        headers: { 'Authorization': `Bearer ${tokenData.access_token}` }
      });
      const userData = await userRes.json();
      if (!userRes.ok || !userData.email || !userData.email_verified) {
        return sendJson(res, 401, { error: 'Verified email is required.' });
      }

      // Strictly reject any authenticated email other than ADMIN_EMAIL
      if (!store.isAuthorizedEmail(userData.email)) {
        res.writeHead(403, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': [
            cookieHeader(store.OAUTH_STATE_COOKIE, '', 0),
            cookieHeader(store.COOKIE_NAME, '', 0)
          ],
          'Cache-Control': 'no-store'
        });
        return res.end(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Access Denied</title><style>body{background:#0B0D10;color:#F1F3F5;font-family:-apple-system,BlinkMacSystemFont,'Inter',sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.5rem;margin:0}.box{max-width:420px;background:#151921;border:1px solid rgba(248,113,113,0.3);border-radius:10px;padding:2rem;text-align:center}h1{font-size:1.15rem;color:#F87171;margin:0 0 .6rem}p{color:#9BA3B0;font-size:.9rem;margin:0 0 1.25rem}a{color:#60A5FA;text-decoration:none;font-size:.85rem}</style></head><body><div class="box"><h1>403 Forbidden</h1><p>${store.ACCESS_DENIED_MSG}</p><a href="/">Return to Portfolio</a></div></body></html>`);
      }

      const sessionToken = store.createSessionToken(userData.email);
      res.writeHead(302, {
        'Location': '/admin',
        'Set-Cookie': [
          cookieHeader(store.OAUTH_STATE_COOKIE, '', 0),
          cookieHeader(store.COOKIE_NAME, sessionToken, 43200)
        ],
        'Cache-Control': 'no-store'
      });
      return res.end();
    }

    // Email + Password Login (strictly restricted to ADMIN_EMAIL)
    if (req.method === 'POST' && pathname === '/api/admin/login') {
      if (!process.env.ADMIN_PASSWORD) {
        return sendJson(res, 500, { error: 'ADMIN_PASSWORD is not configured on the server.' });
      }
      const raw = await readBodyBuffer(req, 8192);
      let body = {};
      try { body = JSON.parse(raw.toString('utf8')); } catch {}

      if (!body.email || !store.isAuthorizedEmail(body.email)) {
        return sendJson(res, 403, { error: store.ACCESS_DENIED_MSG }, {
          'Set-Cookie': cookieHeader(store.COOKIE_NAME, '', 0)
        });
      }
      if (!store.verifyPassword(body.password)) {
        return sendJson(res, 401, { error: 'Invalid credentials.' });
      }
      const token = store.createSessionToken(body.email);
      return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieHeader(store.COOKIE_NAME, token, 43200) });
    }

    // Admin logout
    if (req.method === 'POST' && pathname === '/api/admin/logout') {
      return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieHeader(store.COOKIE_NAME, '', 0) });
    }

    // All remaining /api/admin/* endpoints require valid session AND exact ADMIN_EMAIL match
    if (pathname.startsWith('/api/admin/')) {
      const auth = store.getAuthState(req);
      if (!auth.valid) {
        return sendJson(res, 401, { error: 'Unauthorized' });
      }
      if (!auth.authorized) {
        return sendJson(res, 403, { error: store.ACCESS_DENIED_MSG });
      }

      if (req.method === 'GET' && pathname === '/api/admin/status') {
        return sendJson(res, 200, store.getAdminStatus());
      }

      // ─── ADMIN PROJECTS CMS ───
      if (req.method === 'GET' && pathname === '/api/admin/projects') {
        return sendJson(res, 200, { projects: projectsStore.readProjects() });
      }

      if (req.method === 'POST' && pathname === '/api/admin/projects/upload-image') {
        let buf;
        try {
          buf = await readBodyBuffer(req, projectsStore.MAX_IMAGE_BYTES + 1024);
        } catch (err) {
          if (err.message === 'PAYLOAD_TOO_LARGE') {
            return sendJson(res, 413, { error: 'Image exceeds maximum allowed size of 2 MB.' });
          }
          throw err;
        }
        const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
        const check = projectsStore.validateImageBuffer(buf, contentType);
        if (check.error) return sendJson(res, 400, { error: check.error });
        const imageUrl = projectsStore.saveImageLocal(buf, check.ext, check.contentType);
        return sendJson(res, 200, { imageUrl });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/admin/projects/image/')) {
        const id = decodeURIComponent(pathname.slice('/api/admin/projects/image/'.length));
        const img = projectsStore.getImageLocal(id);
        if (!img) return sendJson(res, 404, { error: 'Image not found' });
        res.writeHead(200, { 'Content-Type': img.contentType, 'Cache-Control': 'no-store' });
        return res.end(img.buffer);
      }

      if (req.method === 'POST' && pathname === '/api/admin/projects/reorder') {
        const raw = await readBodyBuffer(req, 16384);
        let body = {};
        try { body = JSON.parse(raw.toString('utf8')); } catch {}
        if (!Array.isArray(body.orderedIds)) {
          return sendJson(res, 400, { error: 'orderedIds array is required.' });
        }
        const list = projectsStore.readProjects();
        const orderMap = new Map(body.orderedIds.map((id, idx) => [id, idx + 1]));
        const updated = list.map((p) => (orderMap.has(p.id) ? { ...p, displayOrder: orderMap.get(p.id) } : p));
        projectsStore.writeProjects(updated);
        return sendJson(res, 200, { projects: projectsStore.readProjects() });
      }

      if (req.method === 'POST' && pathname === '/api/admin/projects') {
        const raw = await readBodyBuffer(req, 65536);
        let body = {};
        try { body = JSON.parse(raw.toString('utf8')); } catch {}
        const resObj = projectsStore.validateAndBuildProject(body, null);
        if (resObj.error) return sendJson(res, 400, { error: resObj.error });
        const list = projectsStore.readProjects();
        list.push(resObj.project);
        projectsStore.writeProjects(list);
        return sendJson(res, 201, { project: resObj.project });
      }

      if (pathname.startsWith('/api/admin/projects/')) {
        const rest = pathname.slice('/api/admin/projects/'.length);
        if (req.method === 'POST' && rest.endsWith('/duplicate')) {
          const id = decodeURIComponent(rest.slice(0, -'/duplicate'.length));
          const list = projectsStore.readProjects();
          const orig = list.find((p) => p.id === id);
          if (!orig) return sendJson(res, 404, { error: 'Project not found.' });
          const copyRes = projectsStore.validateAndBuildProject({
            ...orig,
            title: `${orig.title} (Copy)`,
            status: 'draft',
            displayOrder: list.length + 1
          }, null);
          list.push(copyRes.project);
          projectsStore.writeProjects(list);
          return sendJson(res, 201, { project: copyRes.project });
        }
        const id = decodeURIComponent(rest);
        const list = projectsStore.readProjects();
        const idx = list.findIndex((p) => p.id === id);
        if (idx === -1) return sendJson(res, 404, { error: 'Project not found.' });

        if (req.method === 'PUT') {
          const raw = await readBodyBuffer(req, 65536);
          let body = {};
          try { body = JSON.parse(raw.toString('utf8')); } catch {}
          const resObj = projectsStore.validateAndBuildProject(body, list[idx]);
          if (resObj.error) return sendJson(res, 400, { error: resObj.error });
          list[idx] = resObj.project;
          projectsStore.writeProjects(list);
          return sendJson(res, 200, { project: resObj.project });
        }

        if (req.method === 'DELETE') {
          list.splice(idx, 1);
          projectsStore.writeProjects(list);
          return sendJson(res, 200, { deleted: true });
        }
      }

      if (req.method === 'POST' && pathname === '/api/admin/upload') {
        let buf;
        try {
          buf = await readBodyBuffer(req, store.MAX_PDF_BYTES + 1024);
        } catch (err) {
          if (err.message === 'PAYLOAD_TOO_LARGE') {
            return sendJson(res, 413, { error: 'File exceeds maximum allowed size of 5 MB.' });
          }
          throw err;
        }
        const filename = decodeURIComponent(req.headers['x-filename'] || 'resume.pdf');
        const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
        const validationError = store.validatePdfBuffer(buf, contentType, filename);
        if (validationError) {
          return sendJson(res, 400, { error: validationError });
        }
        const draft = store.saveDraft(buf, filename);
        return sendJson(res, 200, { draft });
      }

      if (req.method === 'GET' && pathname === '/api/admin/preview') {
        const draft = store.getDraftFile();
        if (!draft) {
          return sendJson(res, 404, { error: 'No unpublished draft available.' });
        }
        res.writeHead(200, {
          'Content-Type': 'application/pdf',
          'Content-Disposition': `inline; filename="${draft.meta.filename}"`,
          'Content-Length': draft.buffer.length,
          'Cache-Control': 'no-store'
        });
        return res.end(draft.buffer);
      }

      if (req.method === 'POST' && pathname === '/api/admin/publish') {
        const result = store.publishDraft();
        if (result.error) {
          return sendJson(res, 400, { error: result.error });
        }
        return sendJson(res, 200, result);
      }

      if (req.method === 'DELETE' && pathname === '/api/admin/draft') {
        const deleted = store.deleteDraft();
        return sendJson(res, 200, { deleted });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/admin/archive/')) {
        const id = decodeURIComponent(pathname.slice('/api/admin/archive/'.length));
        const item = store.getArchiveFile(id);
        if (!item) {
          return sendJson(res, 404, { error: 'Archived version not found.' });
        }
        res.writeHead(200, {
          'Content-Type': 'application/pdf',
          'Content-Disposition': `attachment; filename="${item.meta.filename}"`,
          'Content-Length': item.buffer.length,
          'Cache-Control': 'no-store'
        });
        return res.end(item.buffer);
      }

      return sendJson(res, 404, { error: 'Not found' });
    }

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
  } catch (err) {
    console.error('Server error:', err);
    sendJson(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, () => {
  console.log(`Portfolio server running at http://localhost:${PORT}`);
});
