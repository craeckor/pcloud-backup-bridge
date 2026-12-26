import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Archive,
  CheckCircle2,
  ChevronRight,
  Cloud,
  Download,
  FolderOpen,
  HardDrive,
  KeyRound,
  Loader2,
  LogOut,
  Moon,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Sun,
  Trash2,
  Search,
  XCircle,
} from 'lucide-react';
import { toast } from 'sonner';
import { api, ApiError, downloadBackup, type AuthStatus, type BackupEntry, type OverviewResponse } from '@/lib/api';
import { cn, formatBytes, formatDate, formatDuration, relativeTime } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';

type ActionKind = 'verify' | 'download' | 'delete';

interface FolderNode {
  path: string;
  label: string;
  depth: number;
  count: number;
  files: BackupEntry[];
  children: string[];
}

function useTheme() {
  const [dark, setDark] = useState<boolean>(() => {
    try {
      const stored = localStorage.getItem('pcb-ui-theme');
      if (stored === 'dark') return true;
      if (stored === 'light') return false;
    } catch {
      // storage could be unavailable
    }
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false;
  });
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    localStorage.setItem('pcb-ui-theme', dark ? 'dark' : 'light');
  }, [dark]);
  return { dark, toggle: () => setDark((v) => !v) };
}

function statusVariant(status: string | undefined): 'success' | 'warning' | 'destructive' | 'secondary' {
  if (status === 'ok') return 'success';
  if (status === 'degraded') return 'warning';
  if (status === 'error') return 'destructive';
  return 'secondary';
}

function statusLabel(status: string | undefined) {
  if (status === 'ok') return 'Healthy';
  if (status === 'degraded') return 'Degraded';
  if (status === 'error') return 'Error';
  return 'Unknown';
}

function buildFolders(backups: BackupEntry[]): Map<string, FolderNode> {
  const nodes = new Map<string, FolderNode>();
  const ensure = (path: string) => {
    let node = nodes.get(path);
    if (!node) {
      const segments = path ? path.split('/') : [];
      node = {
        path,
        label: segments.length ? segments[segments.length - 1] : 'All backups',
        depth: segments.length,
        count: 0,
        files: [],
        children: [],
      };
      nodes.set(path, node);
      if (path) {
        const parent = segments.slice(0, -1).join('/');
        const parentNode = ensure(parent);
        if (!parentNode.children.includes(path)) parentNode.children.push(path);
      }
    }
    return node;
  };
  ensure('');
  for (const backup of backups) {
    const parts = backup.name.split('/');
    parts.pop();
    ensure('').count += 1;
    let current = '';
    for (const segment of parts) {
      current = current ? `${current}/${segment}` : segment;
      ensure(current).count += 1;
    }
    ensure(current).files.push(backup);
  }
  for (const node of nodes.values()) node.children.sort((a, b) => a.localeCompare(b));
  return nodes;
}

function FolderTree({
  nodes,
  parent,
  selected,
  expanded,
  onSelect,
  onToggle,
}: {
  nodes: Map<string, FolderNode>;
  parent: string;
  selected: string;
  expanded: Set<string>;
  onSelect: (path: string) => void;
  onToggle: (path: string) => void;
}) {
  const node = nodes.get(parent);
  if (!node) return null;
  const isExpanded = expanded.has(parent);
  return (
    <div className="grid gap-0.5">
      <div
        className={cn(
          'hover:bg-accent flex w-full min-w-0 items-center gap-1 rounded-md pr-1.5 text-sm transition-colors',
          selected === parent && 'bg-accent font-medium',
        )}
        style={{ paddingLeft: `${6 + node.depth * 14}px`, paddingTop: '6px', paddingBottom: '6px' }}
      >
        {node.children.length > 0 ? (
          <button
            type="button"
            aria-label={isExpanded ? `Collapse ${node.label}` : `Expand ${node.label}`}
            aria-expanded={isExpanded}
            className="text-muted-foreground hover:text-foreground flex size-4 shrink-0 items-center justify-center rounded"
            onClick={(event) => {
              event.stopPropagation();
              onToggle(parent);
            }}
          >
            <ChevronRight className={cn('size-3.5 transition-transform', isExpanded && 'rotate-90')} />
          </button>
        ) : (
          <span className="size-4 shrink-0" />
        )}
        <button
          type="button"
          onClick={() => onSelect(parent)}
          className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
          title={parent || 'All backups'}
        >
          {parent === '' && <FolderOpen className="text-muted-foreground size-3.5 shrink-0" />}
          <span className="min-w-0 flex-1 truncate">{node.label}</span>
        </button>
        <Badge variant="secondary" className="max-w-14 shrink-0 px-1.5 text-[11px] tabular-nums">
          {node.count}
        </Badge>
      </div>
      {isExpanded &&
        node.children.map((child) => (
          <FolderTree
            key={child}
            nodes={nodes}
            parent={child}
            selected={selected}
            expanded={expanded}
            onSelect={onSelect}
            onToggle={onToggle}
          />
        ))}
    </div>
  );
}

function LoginView({
  onSuccess,
  usersConfigured,
}: {
  onSuccess: () => void;
  usersConfigured: boolean;
}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.login(username, password);
      toast.success('Signed in');
      onSuccess();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(circle_at_top,color-mix(in_oklab,var(--primary)_12%,transparent),transparent_60%)] p-4">
      <Card className="w-full max-w-md shadow-lg">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="bg-primary text-primary-foreground flex size-10 items-center justify-center rounded-lg shadow-sm">
              <Cloud className="size-5" />
            </div>
            <div>
              <CardTitle className="text-xl">pCloud Backup</CardTitle>
              <CardDescription>Dashboard sign-in</CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {!usersConfigured && (
            <div className="mb-4 rounded-md border border-[color-mix(in_oklab,var(--warning)_40%,transparent)] bg-[color-mix(in_oklab,var(--warning)_12%,transparent)] p-3 text-sm">
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-[var(--warning)]" />
                <div>
                  No dashboard users exist yet. Set <code>UI_ADMIN_USERNAME</code> and{' '}
                  <code>UI_ADMIN_PASSWORD</code>, or run <code>pcloud-ui user add &lt;name&gt;</code>.
                </div>
              </div>
            </div>
          )}
          <form onSubmit={submit} className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="login-username">Username</Label>
              <Input
                id="login-username"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                autoFocus
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="login-password">Password</Label>
              <Input
                id="login-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
            {error && (
              <div className="text-destructive flex items-center gap-2 text-sm" role="alert">
                <XCircle className="size-4" />
                {error}
              </div>
            )}
            <Button type="submit" disabled={busy} className="w-full">
              {busy ? <Loader2 className="animate-spin" /> : <KeyRound />}
              Sign in
            </Button>
            <p className="text-muted-foreground text-center text-xs">
              Sessions use an HttpOnly cookie. Users are stored with Argon2id password hashes.
            </p>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}

function StatCard({
  icon,
  label,
  value,
  hint,
  tone = 'default',
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  hint?: string;
  tone?: 'default' | 'success' | 'warning' | 'destructive';
}) {
  const toneClass =
    tone === 'success'
      ? 'text-[var(--success)] bg-[color-mix(in_oklab,var(--success)_12%,transparent)]'
      : tone === 'warning'
        ? 'text-[var(--warning)] bg-[color-mix(in_oklab,var(--warning)_14%,transparent)]'
        : tone === 'destructive'
          ? 'text-destructive bg-destructive/10'
          : 'text-primary bg-primary/10';
  return (
    <Card className="gap-4 py-5">
      <CardContent className="flex items-start gap-4">
        <div className={cn('flex size-10 shrink-0 items-center justify-center rounded-lg', toneClass)}>{icon}</div>
        <div className="min-w-0">
          <div className="text-muted-foreground text-xs font-medium uppercase tracking-wide">{label}</div>
          <div className="truncate text-2xl font-semibold">{value}</div>
          {hint && <div className="text-muted-foreground mt-0.5 truncate text-xs">{hint}</div>}
        </div>
      </CardContent>
    </Card>
  );
}

function ActionDialog({
  action,
  backup,
  defaultUsername,
  onClose,
  onDone,
}: {
  action: ActionKind;
  backup: BackupEntry;
  defaultUsername: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const [username, setUsername] = useState(defaultUsername);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const title =
    action === 'verify' ? 'Verify backup integrity' : action === 'download' ? 'Download backup' : 'Delete backup';
  const description =
    action === 'verify'
      ? 'The backup is streamed and decrypted; its size and SHA-256 are checked against the container terminator.'
      : action === 'download'
        ? 'The backup is decrypted by the bridge and streamed to your browser.'
        : 'This permanently removes the object from pCloud (revisions may remain for a while). This cannot be undone.';
  const confirmLabel = action === 'verify' ? 'Verify' : action === 'download' ? 'Download' : 'Delete permanently';

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (action === 'verify') {
        const result = await api.verify(backup.id, username, password);
        toast.success(
          result.ok
            ? `Verified ${backup.name} — ${formatBytes(result.size)}`
            : `Verification did not pass for ${backup.name}`,
        );
      } else if (action === 'download') {
        toast.message('Starting download…');
        await downloadBackup(backup.id, username, password, backup.name.split('/').pop() || `backup-${backup.id}`);
        toast.success(`Downloaded ${backup.name}`);
      } else {
        await api.remove(backup.id, username, password);
        toast.success(`Deleted ${backup.name}`);
      }
      onDone();
      onClose();
    } catch (err) {
      const message = err instanceof ApiError ? err.message : 'Action failed';
      setError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            {description}
            <span className="mt-2 block font-medium text-foreground">{backup.name}</span>
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="grid gap-4">
          <div className="grid gap-2">
            <Label htmlFor="action-username">Username</Label>
            <Input
              id="action-username"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="action-password">Password</Label>
            <Input
              id="action-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoFocus
            />
            <p className="text-muted-foreground text-xs">
              Re-enter your dashboard credentials to {action === 'delete' ? 'delete' : action} this backup.
            </p>
          </div>
          {error && (
            <div className="text-destructive flex items-center gap-2 text-sm" role="alert">
              <XCircle className="size-4" />
              {error}
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" variant={action === 'delete' ? 'destructive' : 'default'} disabled={busy}>
              {busy ? <Loader2 className="animate-spin" /> : null}
              {confirmLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function BackupRow({
  backup,
  onAction,
}: {
  backup: BackupEntry;
  onAction: (action: ActionKind, backup: BackupEntry) => void;
}) {
  const size = backup.plaintextSize ?? backup.size;
  const created =
    backup.createdAt ??
    backup.metadata?.createdAt ??
    backup.created ??
    (typeof backup.modified === 'number' ? backup.modified * 1000 : backup.modified);
  return (
    <TableRow>
      <TableCell className="max-w-[320px]">
        <div className="flex items-center gap-2">
          <Archive className="text-muted-foreground size-4 shrink-0" />
          <div className="min-w-0">
            <div className="truncate font-medium" title={backup.name}>
              {backup.name}
            </div>
            {backup.metadataError && (
              <div className="text-destructive truncate text-xs" title={backup.metadataError}>
                Metadata unreadable
              </div>
            )}
          </div>
        </div>
      </TableCell>
      <TableCell className="tabular-nums">{formatBytes(size)}</TableCell>
      <TableCell className="text-muted-foreground">
        {formatDate(created)} <span className="ml-1 text-xs">({relativeTime(created)})</span>
      </TableCell>
      <TableCell>
        {backup.source ? <span className="text-sm">{backup.source}</span> : <span className="text-muted-foreground">—</span>}
      </TableCell>
      <TableCell>
        {backup.encrypted ? (
          <Badge variant="success">
            <ShieldCheck className="size-3" /> Encrypted
          </Badge>
        ) : (
          <Badge variant="warning">Plaintext</Badge>
        )}
      </TableCell>
      <TableCell className="text-right">
        <div className="flex justify-end gap-1">
          <Button size="sm" variant="ghost" onClick={() => onAction('verify', backup)} title="Verify integrity">
            <CheckCircle2 /> Verify
          </Button>
          <Button size="sm" variant="ghost" onClick={() => onAction('download', backup)} title="Download backup">
            <Download /> Download
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="text-destructive hover:text-destructive"
            onClick={() => onAction('delete', backup)}
            title="Delete backup"
          >
            <Trash2 /> Delete
          </Button>
        </div>
      </TableCell>
    </TableRow>
  );
}

function Dashboard({
  user,
  onLogout,
  dark,
  toggleTheme,
}: {
  user: string;
  onLogout: () => void;
  dark: boolean;
  toggleTheme: () => void;
}) {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedFolder, setSelectedFolder] = useState('');
  const [expandedFolders, setExpandedFolders] = useState<Set<string>>(() => new Set());
  const [query, setQuery] = useState('');
  const [visibleLimit, setVisibleLimit] = useState(200);
  const [action, setAction] = useState<{ kind: ActionKind; backup: BackupEntry } | null>(null);
  const [deleteConfirm, setDeleteConfirm] = useState<BackupEntry | null>(null);

  const load = useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const next = await api.overview();
      setData(next);
      setError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onLogout();
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Could not load dashboard data');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [onLogout]);

  useEffect(() => {
    let cancelled = false;
    let timer = 0;
    // Schedule the next poll AFTER the previous one finishes. A slow overview
    // (10k backups, cold metadata cache) used to overlap with the next
    // setInterval tick and stack requests.
    const tick = async () => {
      await load();
      if (!cancelled) timer = window.setTimeout(tick, 30_000);
    };
    load();
    timer = window.setTimeout(tick, 30_000);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [load]);

  const backups = data?.backups.ok ? data.backups.data?.backups ?? [] : [];
  const folders = useMemo(() => buildFolders(backups), [backups]);

  const visible = useMemo(() => {
    const prefix = selectedFolder;
    const needle = query.trim().toLowerCase();
    return backups
      .filter((b) => !prefix || b.name === prefix || b.name.startsWith(`${prefix}/`))
      .filter((b) => {
        if (!needle) return true;
        return (
          b.name.toLowerCase().includes(needle) ||
          (b.source ?? '').toLowerCase().includes(needle) ||
          (b.note ?? '').toLowerCase().includes(needle)
        );
      })
      .sort((a, b) => String(a.name).localeCompare(String(b.name)));
  }, [backups, selectedFolder, query]);

  const health = data?.health.ok ? data.health.data : undefined;
  const info = data?.info.ok ? data.info.data : undefined;
  const account = info?.account;
  const bridge = info?.bridge;
  const totalSize = backups.reduce((sum, b) => sum + (b.plaintextSize ?? b.size ?? 0), 0);
  const quotaUsed = account?.usedQuota ?? 0;
  const quotaTotal = account?.quota ?? 0;
  const quotaPercent = quotaTotal > 0 ? Math.min(100, (quotaUsed / quotaTotal) * 100) : 0;

  const triggerAction = (kind: ActionKind, backup: BackupEntry) => {
    if (kind === 'delete') setDeleteConfirm(backup);
    else setAction({ kind, backup });
  };

  const toggleFolder = useCallback((path: string) => {
    setExpandedFolders((previous) => {
      const next = new Set(previous);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  }, []);

  // Selecting a folder reveals it in the tree (expand its ancestors) so the
  // filter is never hiding the row the user just clicked.
  const selectFolder = useCallback(
    (path: string) => {
      setSelectedFolder(path);
      if (!path) return;
      setExpandedFolders((previous) => {
        const next = new Set(previous);
        const segments = path.split('/');
        next.add('');
        for (let i = 1; i < segments.length; i += 1) next.add(segments.slice(0, i).join('/'));
        next.add(path);
        return next;
      });
    },
    [],
  );

  return (
    <div className="min-h-screen">
      <header className="bg-background/80 sticky top-0 z-30 border-b backdrop-blur">
        <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-4 px-4">
          <div className="flex items-center gap-3">
            <div className="bg-primary text-primary-foreground flex size-8 items-center justify-center rounded-lg">
              <Cloud className="size-4" />
            </div>
            <div>
              <div className="text-sm font-semibold leading-none">pCloud Backup</div>
              <div className="text-muted-foreground text-xs">Dashboard</div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant={statusVariant(health?.status)} className="hidden sm:inline-flex">
              <Activity className="size-3" />
              {statusLabel(health?.status)}
            </Badge>
            <Button variant="ghost" size="icon" onClick={toggleTheme} title="Toggle theme">
              {dark ? <Sun /> : <Moon />}
            </Button>
            <Button variant="ghost" size="icon" onClick={() => load(true)} title="Refresh" disabled={refreshing}>
              <RefreshCw className={cn(refreshing && 'animate-spin')} />
            </Button>
            <Separator orientation="vertical" className="mx-1 h-6" />
            <div className="hidden items-center gap-2 text-sm sm:flex">
              <span className="bg-secondary flex size-7 items-center justify-center rounded-full text-xs font-medium">
                {user.slice(0, 1).toUpperCase()}
              </span>
              <span className="max-w-[120px] truncate">{user}</span>
            </div>
            <Button variant="outline" size="sm" onClick={onLogout}>
              <LogOut /> Sign out
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto grid max-w-7xl gap-6 px-4 py-6">
        {error && (
          <div className="border-destructive/40 bg-destructive/10 text-destructive flex items-center gap-2 rounded-lg border p-3 text-sm">
            <AlertTriangle className="size-4" />
            {error}
          </div>
        )}

        {!data?.health.ok && data?.health.error && (
          <div className="rounded-lg border border-[color-mix(in_oklab,var(--warning)_40%,transparent)] bg-[color-mix(in_oklab,var(--warning)_12%,transparent)] p-3 text-sm">
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-[var(--warning)]" />
              <div>
                <div className="font-medium">The bridge is not reporting health.</div>
                <div className="text-muted-foreground">{data.health.error.message}</div>
              </div>
            </div>
          </div>
        )}

        {loading ? (
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            {Array.from({ length: 4 }).map((_, index) => (
              <Skeleton key={index} className="h-28" />
            ))}
            <Skeleton className="h-80 md:col-span-2 lg:col-span-4" />
          </div>
        ) : (
          <>
            <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <StatCard
                icon={<Activity className="size-5" />}
                label="Bridge status"
                value={statusLabel(health?.status)}
                hint={
                  health?.status === 'ok'
                    ? `Up ${formatDuration(health.uptimeSeconds)} · ${health.upstream?.totalCalls ?? 0} upstream calls`
                    : health?.reasons?.[0] ?? 'Waiting for bridge data'
                }
                tone={
                  health?.status === 'ok'
                    ? 'success'
                    : health?.status === 'degraded'
                      ? 'warning'
                      : health?.status === 'error'
                        ? 'destructive'
                        : 'default'
                }
              />
              <StatCard
                icon={<Archive className="size-5" />}
                label="Backups"
                value={String(backups.length)}
                hint={`${formatBytes(totalSize)} across ${folders.size - 1} folder${folders.size - 1 === 1 ? '' : 's'}`}
              />
              <StatCard
                icon={<HardDrive className="size-5" />}
                label="pCloud storage"
                value={quotaTotal > 0 ? formatBytes(quotaUsed) : '—'}
                hint={quotaTotal > 0 ? `${quotaPercent.toFixed(1)}% of ${formatBytes(quotaTotal)}` : 'Quota unavailable'}
                tone={quotaPercent > 90 ? 'destructive' : quotaPercent > 75 ? 'warning' : 'default'}
              />
              <StatCard
                icon={bridge?.encryption ? <ShieldCheck className="size-5" /> : <AlertTriangle className="size-5" />}
                label="Encryption"
                value={bridge?.encryption ? 'Enabled' : 'Disabled'}
                hint={`${bridge?.encryptionMode ?? 'unknown'} · ${bridge?.backupFolder ?? '—'}`}
                tone={bridge?.encryption ? 'success' : 'warning'}
              />
            </section>

            <section className="grid gap-6 lg:grid-cols-[280px_minmax(0,1fr)]">
              <Card className="h-fit min-w-0 overflow-hidden">
                <CardHeader className="gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <CardTitle className="flex items-center gap-2 text-base">
                      <FolderOpen className="size-4" /> Folders
                    </CardTitle>
                    <div className="flex shrink-0 gap-1">
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 px-2 text-xs"
                        onClick={() => setExpandedFolders(new Set())}
                      >
                        Collapse
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 px-2 text-xs"
                        onClick={() => setExpandedFolders(new Set(folders.keys()))}
                      >
                        Expand
                      </Button>
                    </div>
                  </div>
                  <CardDescription>Backup names grouped by directory.</CardDescription>
                </CardHeader>
                <CardContent className="min-w-0 overflow-hidden">
                  {folders.size <= 1 ? (
                    <div className="text-muted-foreground py-2 text-sm">No folders yet.</div>
                  ) : (
                    <FolderTree
                      nodes={folders}
                      parent=""
                      selected={selectedFolder}
                        expanded={expandedFolders}
                      onSelect={selectFolder}
                      onToggle={toggleFolder}
                    />
                  )}
                </CardContent>
              </Card>

              <div className="grid gap-4">
                <Card>
                  <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                      <CardTitle className="text-base">
                        {selectedFolder ? selectedFolder : 'All backups'}
                      </CardTitle>
                      <CardDescription>
                        {visible.length} object{visible.length === 1 ? '' : 's'}
                        {selectedFolder && (
                          <button
                            type="button"
                            className="text-primary ml-2 underline-offset-2 hover:underline"
                            onClick={() => selectFolder('')}
                          >
                            Show all
                          </button>
                        )}
                      </CardDescription>
                    </div>
                    <div className="relative w-full sm:w-64">
                      <Search className="text-muted-foreground absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
                      <Input
                        placeholder="Search name, source, note…"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        className="pl-8"
                      />
                    </div>
                  </CardHeader>
                  <CardContent className="px-0">
                    {visible.length === 0 ? (
                      <div className="text-muted-foreground grid place-items-center gap-2 px-6 py-12 text-center text-sm">
                        <Archive className="size-8 opacity-40" />
                        {backups.length === 0 ? 'No backups are stored yet.' : 'No backups match this filter.'}
                      </div>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="pl-6">Name</TableHead>
                            <TableHead>Size</TableHead>
                            <TableHead>Created</TableHead>
                            <TableHead>Source</TableHead>
                            <TableHead>State</TableHead>
                            <TableHead className="pr-6 text-right">Actions</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {visible.slice(0, visibleLimit).map((backup) => (
                            <BackupRow key={backup.id} backup={backup} onAction={triggerAction} />
                          ))}
                        </TableBody>
                      </Table>
                    )}
                    {visible.length > visibleLimit && (
                      <div className="flex justify-center px-6 pt-4">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => setVisibleLimit((limit) => limit + 200)}
                        >
                          Show more ({visible.length - visibleLimit} remaining)
                        </Button>
                      </div>
                    )}
                  </CardContent>
                </Card>
              </div>
            </section>

            <section className="grid gap-6 lg:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Activity className="size-4" /> Server health
                  </CardTitle>
                  <CardDescription>Live view from the bridge /health endpoint.</CardDescription>
                </CardHeader>
                <CardContent className="grid gap-3 text-sm">
                  {health ? (
                    <>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Status</span>
                        <Badge variant={statusVariant(health.status)}>{statusLabel(health.status)}</Badge>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Uptime</span>
                        <span>{formatDuration(health.uptimeSeconds)}</span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Last upstream success</span>
                        <span>
                          {health.upstream?.lastSuccessAt
                            ? `${formatDate(health.upstream.lastSuccessAt)} (${relativeTime(health.upstream.lastSuccessAt)})`
                            : '—'}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Upstream calls / failures</span>
                        <span className="tabular-nums">
                          {health.upstream?.totalCalls ?? 0} / {health.upstream?.totalFailures ?? 0}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Active transfers</span>
                        <span className="tabular-nums">
                          {health.transfers?.uploadsActive ?? 0} up · {health.transfers?.downloadsActive ?? 0} down
                        </span>
                      </div>
                      {health.reasons && health.reasons.length > 0 && (
                        <div className="rounded-md border border-[color-mix(in_oklab,var(--warning)_40%,transparent)] bg-[color-mix(in_oklab,var(--warning)_12%,transparent)] p-3 text-xs">
                          {health.reasons.map((reason) => (
                            <div key={reason}>{reason}</div>
                          ))}
                        </div>
                      )}
                      {health.upstream?.lastError && (
                        <div className="text-muted-foreground rounded-md border p-3 text-xs">
                          Last error: <code>{health.upstream.lastError.code}</code> at{' '}
                          {formatDate(health.upstream.lastError.at)}
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="text-muted-foreground">Health data is not available.</div>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Smartphone className="size-4" /> Account &amp; bridge
                  </CardTitle>
                  <CardDescription>pCloud account and effective bridge configuration.</CardDescription>
                </CardHeader>
                <CardContent className="grid gap-3 text-sm">
                  {info ? (
                    <>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Account</span>
                        <span className="truncate">{account?.email ?? '—'}</span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Location / API host</span>
                        <span className="truncate">
                          {account?.location ?? '—'} · {account?.apiHost ?? '—'}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Quota used</span>
                        <span className="tabular-nums">
                          {formatBytes(quotaUsed)} / {formatBytes(quotaTotal)}
                        </span>
                      </div>
                      <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                        <div
                          className={cn(
                            'h-full rounded-full transition-all',
                            quotaPercent > 90
                              ? 'bg-destructive'
                              : quotaPercent > 75
                                ? 'bg-[var(--warning)]'
                                : 'bg-primary',
                          )}
                          style={{ width: `${quotaPercent}%` }}
                        />
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Backup folder</span>
                        <code className="truncate text-xs">{bridge?.backupFolder ?? '—'}</code>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Encryption mode</span>
                        <span>{bridge?.encryptionMode ?? '—'}</span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Retention defaults</span>
                        <span className="text-right text-xs">
                          {bridge?.retention
                            ? Object.entries(bridge.retention)
                                .filter(([, value]) => value > 0)
                                .map(([key, value]) => `${key}: ${value}`)
                                .join(', ') || 'none configured'
                            : '—'}
                        </span>
                      </div>
                    </>
                  ) : (
                    <div className="text-muted-foreground">Account information is not available.</div>
                  )}
                </CardContent>
              </Card>
            </section>
          </>
        )}
      </main>

      {action && (
        <ActionDialog
          action={action.kind}
          backup={action.backup}
          defaultUsername={user}
          onClose={() => setAction(null)}
          onDone={() => load()}
        />
      )}

      <AlertDialog open={Boolean(deleteConfirm)} onOpenChange={(open) => !open && setDeleteConfirm(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete this backup?</AlertDialogTitle>
            <AlertDialogDescription>
              <span className="font-medium text-foreground">{deleteConfirm?.name}</span> will be removed from
              pCloud. You will need to re-enter your credentials before the deletion is performed.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive hover:bg-destructive/90"
              onClick={() => {
                if (deleteConfirm) setAction({ kind: 'delete', backup: deleteConfirm });
                setDeleteConfirm(null);
              }}
            >
              Continue
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default function App() {
  const { dark, toggle } = useTheme();
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [checking, setChecking] = useState(true);

  const refreshAuth = useCallback(async () => {
    try {
      const status = await api.authStatus();
      setAuth(status);
    } catch {
      setAuth({ authenticated: false, user: null, usersConfigured: true });
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    refreshAuth();
  }, [refreshAuth]);

  const logout = useCallback(async () => {
    await api.logout().catch(() => {});
    setAuth({ authenticated: false, user: null, usersConfigured: true });
  }, []);

  if (checking) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Loader2 className="text-muted-foreground size-6 animate-spin" />
      </div>
    );
  }

  if (!auth?.authenticated || !auth.user) {
    return <LoginView usersConfigured={auth?.usersConfigured ?? true} onSuccess={refreshAuth} />;
  }

  return <Dashboard user={auth.user.username} onLogout={logout} dark={dark} toggleTheme={toggle} />;
}
