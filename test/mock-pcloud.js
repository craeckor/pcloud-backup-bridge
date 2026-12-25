import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';

/**
 * In-memory pCloud API double used by the test suite.
 * Implements the subset of methods the bridge relies on.
 */
// Ports the WHATWG Fetch spec forbids (undici refuses to connect with "bad
// port"). Windows' default dynamic range starts at 1024 and can hand one out
// for listen(0), which made a test flake with "fetch failed ... bad port".
const FETCH_BLOCKED_PORTS = new Set([
  1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79,
  87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137,
  139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532,
  540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723,
  2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6667, 6665, 6666, 6668, 6669,
  6679, 6697, 10080,
]);

/** Binds a server on loopback, retrying if the OS chose a Fetch-blocked port. */
export async function listenOnFetchablePort(server, host = '127.0.0.1') {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        server.off('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        server.off('error', onError);
        resolve();
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(0, host);
    });
    const { port } = server.address();
    if (!FETCH_BLOCKED_PORTS.has(port)) return server;
    await new Promise((resolve) => server.close(resolve));
  }
  throw new Error('could not bind a port that fetch will connect to');
}

export class MockPCloud {
  constructor({
    auth = 'test-token',
    username = 'user',
    password = 'pass',
    tfaCode = '',
    tfaSecret = '',
    quota = 10 * 1024 ** 4,
  } = {}) {
    this.auth = auth;
    this.username = username;
    this.password = password;
    // When tfaCode (or tfaSecret) is set, /login answers 2297 and expects
    // /tfa_login with the 6 digit code, exactly like a 2FA-enabled account.
    this.tfaCode = tfaCode;
    this.tfaSecret = tfaSecret;
    this.tfaTokens = new Set();
    this.quota = quota;
    this.files = new Map(); // fileid -> { fileid, name, folderid, data, created, modified, hash }
    this.folders = new Map([[0, { folderid: 0, name: '/', parent: null }]]);
    this.nextFileId = 1000;
    this.nextFolderId = 100;
    this.calls = [];
    this.server = createServer((req, res) => {
      const url = new URL(req.url, `http://${req.headers.host}`);
      const download = /^\/download\/(\d+)$/.exec(url.pathname);
      if (download) {
        this.handleDownload(req, res, Number(download[1]));
        return;
      }
      this._handle(req, res);
    });
    this.failNext = null;
    // Optional artificial latency, used by tests that need a request to stay
    // in flight (e.g. exercising the concurrency cap).
    this.delayMs = 0;
    this.delayMethods = [];
  }

  async listen() {
    await listenOnFetchablePort(this.server);
    const { port } = this.server.address();
    this.port = port;
    this.host = `127.0.0.1:${port}`;
    return this;
  }

  async close() {
    // Destroy keep-alive sockets before closing, otherwise the listener can
    // linger and a later test's ephemeral port may collide with a stale
    // connection, producing intermittent "fetch failed" errors.
    this.server.closeAllConnections?.();
    await new Promise((resolve) => this.server.close(resolve));
  }

  _json(res, status, payload) {
    const body = Buffer.from(JSON.stringify(payload));
    res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': body.length });
    res.end(body);
  }

  _folderPath(folderid) {
    const parts = [];
    let cur = this.folders.get(folderid);
    while (cur && cur.parent !== null) {
      parts.unshift(cur.name);
      cur = this.folders.get(cur.parent);
    }
    return `/${parts.join('/')}`;
  }

  _meta(file) {
    return {
      id: `f${file.fileid}`,
      fileid: file.fileid,
      name: file.name,
      parentfolderid: file.folderid,
      isfolder: false,
      ismine: true,
      isshared: false,
      size: file.data.length,
      hash: file.hash,
      created: file.created,
      modified: file.modified,
      contenttype: 'application/octet-stream',
      icon: 'file',
      category: 0,
      thumb: false,
      path: `${this._folderPath(file.folderid)}/${file.name}`.replace('//', '/'),
    };
  }

  _folderMeta(folder, withContents = false) {
    const meta = {
      id: `d${folder.folderid}`,
      folderid: folder.folderid,
      parentfolderid: folder.parent ?? 0,
      name: folder.folderid === 0 ? '/' : folder.name,
      isfolder: true,
      ismine: true,
      isshared: false,
      icon: 'folder',
      thumb: false,
      created: new Date(0).toUTCString(),
      modified: new Date(0).toUTCString(),
      path: this._folderPath(folder.folderid),
    };
    if (withContents) {
      meta.contents = [
        ...[...this.folders.values()]
          .filter((f) => f.parent === folder.folderid)
          .map((f) => this._folderMeta(f, false)),
        ...[...this.files.values()]
          .filter((f) => f.folderid === folder.folderid)
          .map((f) => this._meta(f)),
      ];
    }
    return meta;
  }

  _hashOf(buf) {
    // pCloud returns a 64 bit hash; any stable value works for the mock.
    let h = 0n;
    for (let i = 0; i < buf.length; i += 1) h = (h * 31n + BigInt(buf[i])) % 2n ** 63n;
    return Number(h);
  }

  async _handle(req, res) {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const method = url.pathname.replace(/^\//, '');

    // Login endpoints take their parameters in a form-encoded body, not the
    // query string (a password in a URL is recorded everywhere).
    let bodyParams = {};
    if (req.method === 'POST' && /x-www-form-urlencoded/i.test(req.headers['content-type'] || '')) {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      bodyParams = Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString('utf8')));
    }
    const query = { ...Object.fromEntries(url.searchParams), ...bodyParams };
    this.calls.push({ method, query, fromBody: bodyParams });

    if (this.delayMs && this.delayMethods?.includes(method)) {
      await new Promise((r) => setTimeout(r, this.delayMs));
    }

    if (this.failNext && this.failNext.method === method) {
      const { result, times = 1 } = this.failNext;
      this.failNext.times = times - 1;
      if (this.failNext.times <= 0) this.failNext = null;
      return this._json(res, 200, { result, error: 'injected failure' });
    }

    if (method === 'getapiserver') {
      return this._json(res, 200, { result: 0, api: [this.host], binapi: [] });
    }

    if (method === 'login') {
      if (query.username !== this.username || query.password !== this.password) {
        return this._json(res, 200, { result: 2000, error: 'Log in failed.' });
      }
      if (this.tfaCode || this.tfaSecret) {
        const token = `tfa-${this.tfaTokens.size + 1}`;
        this.tfaTokens.add(token);
        return this._json(res, 200, {
          result: 2297,
          userid: 42,
          tfatype: 2,
          token,
          hasdevices: true,
          error: 'Two factor authentication required.',
        });
      }
      return this._json(res, 200, { result: 0, auth: this.auth, userid: 42, email: 'test@example.com' });
    }

    if (method === 'tfa_login') {
      if (!this.tfaTokens.has(String(query.token ?? ''))) {
        return this._json(res, 200, { result: 2000, error: 'Log in failed.' });
      }
      const { totpCode } = await import('../src/pcloud/totp.js');
      const expected = this.tfaCode || totpCode(this.tfaSecret);
      if (String(query.code ?? '') !== expected) {
        return this._json(res, 200, { result: 2012, error: "Invalid 'code' provided." });
      }
      this.tfaTokens.delete(query.token);
      return this._json(res, 200, { result: 0, auth: this.auth, userid: 42, email: 'test@example.com' });
    }

    const auth = query.auth ?? query.access_token;
    // Login must not carry an old token: getauth is an unauthenticated call.
    if (method === 'userinfo' && query.getauth && auth) {
      return this._json(res, 200, { result: 2000, error: 'Log in failed.' });
    }
    if (method === 'userinfo' && !auth && query.getauth) {
      // Legacy getauth login: pCloud requires username/password on the call.
      const u = query.username;
      const p = query.password;
      if (u !== this.username || p !== this.password) {
        return this._json(res, 200, { result: 1000, error: 'Log in required.' });
      }
    } else if (method !== 'userinfo' || auth) {
      if (auth !== this.auth) return this._json(res, 200, { result: 1000, error: 'Log in required.' });
    }

    switch (method) {
      case 'userinfo':
        return this._json(res, 200, {
          result: 0,
          auth: this.auth,
          userid: 42,
          email: 'test@example.com',
          emailverified: true,
          premium: true,
          premiumexpires: 'Fri, 01 Jan 2100 00:00:00 +0000',
          quota: this.quota,
          usedquota: [...this.files.values()].reduce((a, f) => a + f.data.length, 0),
          language: 'en',
        });

      case 'createfolderifnotexists':
      case 'createfolder': {
        const parent = Number(url.searchParams.get('folderid') ?? 0);
        const name = url.searchParams.get('name');
        if (!this.folders.has(parent)) return this._json(res, 200, { result: 2005, error: 'Directory does not exist.' });
        const existing = [...this.folders.values()].find((f) => f.parent === parent && f.name === name);
        if (existing) {
          if (method === 'createfolder') return this._json(res, 200, { result: 2004, error: 'Already exists.' });
          return this._json(res, 200, { result: 0, created: false, metadata: this._folderMeta(existing) });
        }
        const folder = { folderid: this.nextFolderId++, name, parent };
        this.folders.set(folder.folderid, folder);
        return this._json(res, 200, { result: 0, created: true, metadata: this._folderMeta(folder) });
      }

      case 'listfolder': {
        const id = Number(url.searchParams.get('folderid') ?? 0);
        const folder = this.folders.get(id);
        if (!folder) return this._json(res, 200, { result: 2005, error: 'Directory does not exist.' });
        const recursive = url.searchParams.get('recursive') === '1';
        const nofiles = url.searchParams.get('nofiles') === '1';
        const build = (f) => {
          const meta = this._folderMeta(f, true);
          if (nofiles) meta.contents = meta.contents.filter((c) => c.isfolder);
          if (recursive) {
            for (const child of meta.contents) {
              if (child.isfolder) {
                const childFolder = this.folders.get(child.folderid);
                Object.assign(child, build(childFolder));
              }
            }
          }
          return meta;
        };
        return this._json(res, 200, { result: 0, metadata: build(folder) });
      }

      case 'uploadfile':
        return this._handleUpload(req, res, url);

      case 'stat': {
        const id = Number(url.searchParams.get('fileid'));
        const file = this.files.get(id);
        if (!file) return this._json(res, 200, { result: 2009, error: 'File not found.' });
        return this._json(res, 200, { result: 0, metadata: this._meta(file) });
      }

      case 'deletefile': {
        const id = Number(url.searchParams.get('fileid'));
        const file = this.files.get(id);
        if (!file) return this._json(res, 200, { result: 2009, error: 'File not found.' });
        this.files.delete(id);
        return this._json(res, 200, { result: 0, metadata: { ...this._meta(file), isdeleted: true } });
      }

      case 'getfilelink': {
        const id = Number(url.searchParams.get('fileid'));
        const file = this.files.get(id);
        if (!file) return this._json(res, 200, { result: 2009, error: 'File not found.' });
        return this._json(res, 200, {
          result: 0,
          path: `/download/${id}`,
          hosts: [this.host],
          expires: new Date(Date.now() + 3600_000).toUTCString(),
        });
      }

      case 'listrevisions': {
        const id = Number(url.searchParams.get('fileid'));
        const file = this.files.get(id);
        if (!file) return this._json(res, 200, { result: 2009, error: 'File not found.' });
        return this._json(res, 200, {
          result: 0,
          revisions: (file.revisions ?? []).map((r, i) => ({
            revisionid: i + 1,
            size: r.length,
            created: file.created,
          })),
          metadata: this._meta(file),
        });
      }

      case 'checksumfile': {
        const id = Number(url.searchParams.get('fileid'));
        const file = this.files.get(id);
        if (!file) return this._json(res, 200, { result: 2009, error: 'File not found.' });
        const { createHash } = await import('node:crypto');
        return this._json(res, 200, {
          result: 0,
          sha1: createHash('sha1').update(file.data).digest('hex'),
          sha256: createHash('sha256').update(file.data).digest('hex'),
          metadata: this._meta(file),
        });
      }

      default:
        return this._json(res, 200, { result: 1001, error: `Unknown method ${method}` });
    }
  }

  async _handleUpload(req, res, url) {
    // pCloud rejects a chunked upload with HTTP 501: the Content-Length must be
    // known before the body is sent. The mock models this so a regression in
    // the client's size handling (which would silently send a chunked body)
    // fails here instead of only in production.
    if (req.headers['transfer-encoding'] !== undefined) {
      res.writeHead(501, { 'Content-Type': 'text/plain' });
      res.end('Chunked uploads are not supported');
      return;
    }
    const declared = Number(req.headers['content-length']);
    if (!Number.isFinite(declared) || declared <= 0) {
      res.writeHead(501, { 'Content-Type': 'text/plain' });
      res.end('Content-Length is required');
      return;
    }

    const chunks = [];
    let received = 0;
    // A client that aborts mid-upload makes `req` emit 'error'. For-await does
    // not swallow that into the iterator, so the rejection escaped as an
    // unhandledRejection and killed the test process. Catch it explicitly.
    try {
      for await (const chunk of req) {
        received += chunk.length;
        chunks.push(chunk);
      }
    } catch {
      if (!res.headersSent) {
        res.writeHead(400, { 'Content-Type': 'text/plain' });
        res.end('Aborted');
      }
      return;
    }
    if (received !== declared) {
      // A lying Content-Length would corrupt the stored object.
      return this._json(res, 200, { result: 1001, error: 'Content-Length mismatch' });
    }
    const body = Buffer.concat(chunks);

    const contentType = req.headers['content-type'] || '';
    // Linear scan for `boundary=`: a greedy `boundary=(.+)$` regex backtracks
    // quadratically on a long repeated value (CodeQL js/polynomial-redos).
    const boundaryAt = contentType.indexOf('boundary=');
    const boundary = boundaryAt === -1 ? '' : contentType.slice(boundaryAt + 'boundary='.length);
    if (!boundary) return this._json(res, 200, { result: 1001, error: 'No boundary' });

    const parts = splitMultipart(body, boundary);
    const fields = {};
    let fileData = null;
    let filename = null;
    for (const part of parts) {
      if (part.filename !== undefined) {
        fileData = part.data;
        filename = part.filename;
      } else {
        fields[part.name] = part.data.toString('utf8');
      }
    }
    if (!fileData) return this._json(res, 200, { result: 1001, error: 'No file' });

    // Record the multipart fields for assertions (nopartial, mtime, ...).
    this.lastUploadFields = fields;
    const folderid = Number(fields.folderid ?? 0);
    if (!this.folders.has(folderid)) return this._json(res, 200, { result: 2005, error: 'Directory does not exist.' });

    const existing = [...this.files.values()].find((f) => f.folderid === folderid && f.name === filename);
    const now = new Date().toUTCString();
    if (existing) {
      existing.revisions = existing.revisions ?? [];
      existing.revisions.push(existing.data);
      existing.data = fileData;
      existing.hash = this._hashOf(fileData);
      existing.modified = now;
      return this._json(res, 200, { result: 0, fileids: [existing.fileid], metadata: [this._meta(existing)] });
    }

    const file = {
      fileid: this.nextFileId++,
      name: filename,
      folderid,
      data: fileData,
      created: now,
      modified: now,
      hash: this._hashOf(fileData),
    };
    this.files.set(file.fileid, file);
    return this._json(res, 200, { result: 0, fileids: [file.fileid], metadata: [this._meta(file)] });
  }

  /** Serves download links on the same server. */
  handleDownload(req, res, id) {
    const file = this.files.get(id);
    if (!file) {
      res.writeHead(404);
      res.end();
      return;
    }
    const range = req.headers.range;
    if (range) {
      const m = /bytes=(\d+)-(\d*)/.exec(range);
      if (!m) {
        res.writeHead(416);
        res.end();
        return;
      }
      const start = Number(m[1]);
      const end = m[2] ? Number(m[2]) : file.data.length - 1;
      const slice = file.data.subarray(start, end + 1);
      res.writeHead(206, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': slice.length,
        'Content-Range': `bytes ${start}-${end}/${file.data.length}`,
      });
      res.end(slice);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': file.data.length });
    res.end(file.data);
  }
}

function splitMultipart(body, boundary) {
  const delimiter = Buffer.from(`--${boundary}`);
  const parts = [];
  let index = body.indexOf(delimiter);
  while (index !== -1) {
    const start = index + delimiter.length;
    if (body.subarray(start, start + 2).toString() === '--') break;
    const next = body.indexOf(delimiter, start);
    if (next === -1) break;
    const raw = body.subarray(start + 2, next - 2); // strip leading CRLF and trailing CRLF
    const headerEnd = raw.indexOf('\r\n\r\n');
    const headerText = raw.subarray(0, headerEnd).toString('utf8');
    const data = raw.subarray(headerEnd + 4);
    const nameMatch = /name="([^"]*)"/.exec(headerText);
    const fileMatch = /filename="([^"]*)"/.exec(headerText);
    parts.push({
      name: nameMatch?.[1],
      filename: fileMatch?.[1],
      data,
    });
    index = next;
  }
  return parts;
}
