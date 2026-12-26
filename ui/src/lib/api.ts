export interface BackupEntry {
  id: number;
  name: string;
  size?: number;
  encryptedSize?: number;
  plaintextSize?: number;
  sha256?: string;
  createdAt?: string;
  // pCloud metadata datetimes (docs.pcloud.com/structures/metadata.html) are
  // formatted strings ("Wed, 02 Oct 2013 14:29:11 +0000"), not unix seconds.
  modified?: string;
  created?: string;
  source?: string;
  note?: string;
  encrypted?: boolean;
  metadataError?: string;
  metadata?: {
    name?: string;
    createdAt?: string;
    source?: string;
    note?: string;
  };
}

export interface FolderEntry {
  id: number;
  path: string;
  modified?: number;
}

export interface HealthSnapshot {
  status: 'ok' | 'degraded' | 'error';
  reasons?: string[];
  uptimeSeconds?: number;
  upstream?: {
    lastSuccessAt?: string | null;
    lastSuccessMethod?: string | null;
    consecutiveFailures?: number;
    totalCalls?: number;
    totalFailures?: number;
    authFailed?: boolean;
    lastError?: { at?: string; code?: string } | null;
  };
  transfers?: {
    uploadsActive?: number;
    downloadsActive?: number;
    uploadsFailed?: number;
    downloadsFailed?: number;
  };
  encryption?: boolean;
}

export interface BridgeInfo {
  account?: {
    email?: string;
    userId?: number;
    premium?: boolean;
    premiumExpires?: string;
    quota?: number;
    usedQuota?: number;
    freeQuota?: number;
    location?: string;
    apiHost?: string;
  };
  bridge?: {
    backupFolder?: string;
    encryption?: boolean;
    encryptionMode?: string;
    retention?: Record<string, number>;
    version?: number;
  };
}

interface Settled<T> {
  ok: boolean;
  data?: T;
  error?: { code: string; message: string };
}

export interface OverviewResponse {
  generatedAt: string;
  health: Settled<HealthSnapshot>;
  info: Settled<BridgeInfo>;
  backups: Settled<{ count: number; backups: BackupEntry[] }>;
  folders: Settled<{ root: string; rootId: number; count: number; folders: FolderEntry[] }>;
}

export interface AuthStatus {
  authenticated: boolean;
  user: { username: string } | null;
  usersConfigured: boolean;
}

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: {
      Accept: 'application/json',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers ?? {}),
    },
  });
  let payload: any = null;
  const text = await res.text();
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }
  if (!res.ok) {
    const code = payload?.error?.code ?? 'request_failed';
    const message = payload?.error?.message ?? `Request failed with HTTP ${res.status}`;
    throw new ApiError(res.status, code, message);
  }
  return payload as T;
}

export const api = {
  authStatus: () => request<AuthStatus>('/auth/status'),
  session: () => request<{ user: { username: string }; expiresAt: string }>('/auth/session'),
  login: (username: string, password: string) =>
    request<{ authenticated: boolean; user: { username: string } }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<{ authenticated: boolean }>('/auth/logout', { method: 'POST' }),
  overview: () => request<OverviewResponse>('/api/overview'),
  health: () => request<{ generatedAt: string; health: Settled<HealthSnapshot>; info: Settled<BridgeInfo> }>('/api/health'),
  backups: (query?: { prefix?: string; recursive?: boolean; metadata?: boolean }) => {
    const params = new URLSearchParams();
    if (query?.prefix) params.set('prefix', query.prefix);
    if (query?.recursive !== undefined) params.set('recursive', String(query.recursive));
    if (query?.metadata !== undefined) params.set('metadata', String(query.metadata));
    const suffix = params.toString() ? `?${params.toString()}` : '';
    return request<{ count: number; backups: BackupEntry[] }>(`/api/backups${suffix}`);
  },
  meta: (id: number) => request<Record<string, unknown>>(`/api/backups/${id}/meta`),
  revisions: (id: number) =>
    request<{ id: number; revisions: Array<{ revisionId: number; size: number; created: string }> }>(
      `/api/backups/${id}/revisions`,
    ),
  verify: (id: number, username: string, password: string) =>
    request<{ id: number; ok: boolean; size: number; sha256: string | null; encrypted: boolean }>(
      `/api/backups/${id}/verify`,
      { method: 'POST', body: JSON.stringify({ username, password }) },
    ),
  remove: (id: number, username: string, password: string) =>
    request<{ id: number; deleted: boolean; name?: string }>(`/api/backups/${id}`, {
      method: 'DELETE',
      body: JSON.stringify({ username, password }),
    }),
};

export async function downloadBackup(id: number, username: string, password: string, fallbackName: string) {
  const res = await fetch(`/api/backups/${id}/download`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', Accept: 'application/octet-stream' },
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) {
    let code = 'request_failed';
    let message = `Download failed with HTTP ${res.status}`;
    try {
      const payload = await res.json();
      code = payload?.error?.code ?? code;
      message = payload?.error?.message ?? message;
    } catch {
      // non-JSON error body
    }
    throw new ApiError(res.status, code, message);
  }
  const disposition = res.headers.get('Content-Disposition') ?? '';
  const utf8 = /filename\*=UTF-8''([^;]+)/i.exec(disposition);
  const quoted = /filename="([^"]+)"/i.exec(disposition);
  let filename = fallbackName;
  if (utf8) {
    try {
      filename = decodeURIComponent(utf8[1]);
    } catch {
      // keep fallback
    }
  } else if (quoted) {
    filename = quoted[1];
  }
  // Stream straight to disk when the browser supports the File System Access
  // API: res.blob() buffered the entire plaintext backup in the tab, which
  // OOMs on multi-GB archives. Fall back to the Blob path elsewhere.
  const picker = (window as unknown as { showSaveFilePicker?: (opts: unknown) => Promise<any> })
    .showSaveFilePicker;
  if (res.body && typeof picker === 'function') {
    try {
      const handle = await picker.call(window, { suggestedName: filename || `backup-${id}.bin` });
      const writable = await handle.createWritable();
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        await writable.write(value);
      }
      await writable.close();
      return;
    } catch (err) {
      // User cancelled the picker, or streaming failed: fall back to Blob
      // only when the picker itself was not used.
      if ((err as { name?: string })?.name === 'AbortError') return;
      // Otherwise fall through with a fresh request.
      const retry = await fetch(`/api/backups/${id}/download`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', Accept: 'application/octet-stream' },
        body: JSON.stringify({ username, password }),
      });
      if (!retry.ok) throw new ApiError(retry.status, 'request_failed', `Download failed with HTTP ${retry.status}`);
      await saveBlob(await retry.blob(), filename || `backup-${id}.bin`);
      return;
    }
  }
  await saveBlob(await res.blob(), filename || `backup-${id}.bin`);
}

async function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
}
