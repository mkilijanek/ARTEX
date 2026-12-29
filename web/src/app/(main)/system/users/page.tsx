"use client";

import * as React from "react";

import { AlertTriangle, KeyRound, Plus, ShieldCheck, Trash2, UserCheck, UserX } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { UserAccount, UsersResponse } from "@/lib/types";

const USERNAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

function fmtTime(v: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString();
}

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// A temporary password the server generated. It is shown once, held only in this component's state and dropped when
// the dialog closes; it is never stored or logged.
function TemporaryPasswordDialog({
  title,
  password,
  onClose,
}: {
  readonly title: string;
  readonly password: string | null;
  readonly onClose: () => void;
}) {
  return (
    <Dialog open={password !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            Hand this temporary password to the user over a trusted channel. It is shown only now and cannot be read
            again; the user must change it at the first sign-in.
          </DialogDescription>
        </DialogHeader>
        <div className="flex items-center gap-2">
          <code className="flex-1 select-all rounded-md border bg-muted px-3 py-2 font-mono text-sm">{password}</code>
          <CopyButton text={password} successMessage="Password copied" />
        </div>
        <DialogFooter>
          <Button onClick={onClose}>Done</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function CreateUserDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  readonly open: boolean;
  readonly onOpenChange: (o: boolean) => void;
  readonly onCreated: (temporaryPassword: string | undefined) => void;
}) {
  const [username, setUsername] = React.useState("");
  const [displayName, setDisplayName] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open) {
      setUsername("");
      setDisplayName("");
      setPassword("");
    }
  }, [open]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!USERNAME_RE.test(username)) {
      toast.error("User name: 1 to 64 characters, letters, digits, dot, underscore or hyphen");
      return;
    }
    if (password && password.length < 8) {
      toast.error("The password must have at least 8 characters, or leave it empty to generate one");
      return;
    }
    setSaving(true);
    try {
      const r = await api.createUser({
        username,
        ...(displayName.trim() ? { display_name: displayName.trim() } : {}),
        ...(password ? { password } : {}),
      });
      toast.success(`Analyst ${r.user.username} created`);
      onOpenChange(false);
      onCreated(r.temporary_password);
    } catch (err) {
      toast.error(errMessage(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>Create analyst</DialogTitle>
            <DialogDescription>
              Analysts use the Functions pages and cannot open System. The user name cannot be changed later and is
              never reused, even after the account is deleted.
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3 py-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="nu-username">User name</Label>
              <Input
                id="nu-username"
                value={username}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                disabled={saving}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="nu-display">Display name (optional)</Label>
              <Input
                id="nu-display"
                value={displayName}
                maxLength={200}
                disabled={saving}
                onChange={(e) => setDisplayName(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="nu-password">Temporary password (optional)</Label>
              <Input
                id="nu-password"
                type="password"
                autoComplete="new-password"
                placeholder="Leave empty to generate one"
                value={password}
                disabled={saving}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={saving} onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving || !username}>
              {saving ? "Creating…" : "Create"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

type Pending =
  | { kind: "reset"; user: UserAccount }
  | { kind: "disable"; user: UserAccount }
  | { kind: "delete"; user: UserAccount }
  | null;

export default function UsersPage() {
  const [data, setData] = React.useState<UsersResponse | null>(null);
  const [error, setError] = React.useState("");
  const [createOpen, setCreateOpen] = React.useState(false);
  const [pending, setPending] = React.useState<Pending>(null);
  const [busy, setBusy] = React.useState(false);
  const [tempPassword, setTempPassword] = React.useState<{ title: string; password: string } | null>(null);

  const load = React.useCallback(async () => {
    try {
      setData(await api.users());
      setError("");
    } catch (e) {
      setError(errMessage(e));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  // unassignedNote tells how many findings lost their assignee when the account went out of service.
  function unassignedNote(n: number | undefined): string {
    return n ? `; ${n} finding${n === 1 ? " was" : "s were"} unassigned` : "";
  }

  async function enable(u: UserAccount) {
    try {
      await api.updateUser(u.id, { disabled: false });
      toast.success(`${u.username} enabled`);
      await load();
    } catch (e) {
      toast.error(errMessage(e));
    }
  }

  async function confirm() {
    if (!pending) return;
    setBusy(true);
    try {
      if (pending.kind === "reset") {
        const r = await api.resetUserPassword(pending.user.id);
        toast.success(`Password of ${pending.user.username} reset; ${r.sessions_ended} open stream(s) closed`);
        if (r.temporary_password) {
          setTempPassword({ title: `Temporary password for ${pending.user.username}`, password: r.temporary_password });
        }
      } else if (pending.kind === "disable") {
        const r = await api.updateUser(pending.user.id, { disabled: true });
        toast.success(`${pending.user.username} disabled; ${r.sessions_ended} open stream(s) closed${unassignedNote(r.findings_unassigned)}`);
      } else {
        const r = await api.deleteUser(pending.user.id);
        toast.success(`${pending.user.username} deleted${unassignedNote(r.findings_unassigned)}`);
      }
      setPending(null);
      await load();
    } catch (e) {
      toast.error(errMessage(e));
    } finally {
      setBusy(false);
    }
  }

  const iso = data?.isolation;
  const creationBlocked = iso ? !iso.analyst_creation_allowed : false;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="font-semibold text-xl">Users</h1>
          <p className="text-muted-foreground text-sm">
            One administrator (the ARTEX account) and the analysts it creates. Analysts use Functions only.
          </p>
        </div>
        <Button onClick={() => setCreateOpen(true)} disabled={creationBlocked}>
          <Plus /> Create analyst
        </Button>
      </div>

      {iso && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              {creationBlocked ? (
                <AlertTriangle className="size-4 text-amber-500" />
              ) : (
                <ShieldCheck className="size-4" />
              )}
              Tool isolation: <Badge variant={iso.status === "enforced" ? "default" : "secondary"}>{iso.status}</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-sm">
            {creationBlocked
              ? "Analysts cannot be created while tool isolation is not enforced: an analyst's agent shell could read the signing key and the database credentials, so the separation from the administrator would not hold. Fix the isolation status, or the operator can set ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION=1 on the server to create the account anyway; it stays read-only until tool isolation is enforced."
              : iso.override && iso.status !== "enforced"
                ? "Tool isolation is not enforced; analyst creation is allowed only by the operator's explicit override. The separation between analysts and the administrator does not hold in this state, so analyst accounts are read-only until tool isolation is enforced. This is not a secure multi-user deployment."
                : "Analysts keep an unprivileged agent shell. MCP and custom-tool environment values stay readable to an agent shell while the server process uses them; the API never returns them to an analyst."}
          </CardContent>
        </Card>
      )}

      {error && <p className="text-destructive text-sm">{error}</p>}

      <div className="rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>User name</TableHead>
              <TableHead>Display name</TableHead>
              <TableHead>Role</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Last sign-in</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {(data?.users ?? []).map((u) => (
              <TableRow key={u.id}>
                <TableCell className="font-mono">{u.username}</TableCell>
                <TableCell>{u.display_name}</TableCell>
                <TableCell>
                  <Badge variant={u.role === "admin" ? "default" : "secondary"} className="capitalize">
                    {u.role}
                  </Badge>
                </TableCell>
                <TableCell>
                  {u.status === "disabled" ? (
                    <Badge variant="destructive">Disabled</Badge>
                  ) : u.must_change_password ? (
                    <Badge variant="outline">Must change password</Badge>
                  ) : (
                    <Badge variant="outline">Active</Badge>
                  )}
                </TableCell>
                <TableCell className="text-muted-foreground text-xs">{fmtTime(u.last_login_at)}</TableCell>
                <TableCell className="text-right">
                  {u.role === "admin" ? (
                    <span className="text-muted-foreground text-xs">Protected</span>
                  ) : (
                    <div className="flex justify-end gap-1">
                      <Button size="sm" variant="outline" onClick={() => setPending({ kind: "reset", user: u })}>
                        <KeyRound /> Reset password
                      </Button>
                      {u.status === "disabled" ? (
                        <Button size="sm" variant="outline" onClick={() => enable(u)}>
                          <UserCheck /> Enable
                        </Button>
                      ) : (
                        <Button size="sm" variant="outline" onClick={() => setPending({ kind: "disable", user: u })}>
                          <UserX /> Disable
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="destructive"
                        onClick={() => setPending({ kind: "delete", user: u })}
                        aria-label={`Delete ${u.username}`}
                      >
                        <Trash2 /> Delete
                      </Button>
                    </div>
                  )}
                </TableCell>
              </TableRow>
            ))}
            {data && data.users.length === 0 && (
              <TableRow>
                <TableCell colSpan={6} className="text-center text-muted-foreground">
                  No accounts
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>

      <CreateUserDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={(pw) => {
          void load();
          if (pw) setTempPassword({ title: "Temporary password", password: pw });
        }}
      />
      <TemporaryPasswordDialog
        title={tempPassword?.title ?? ""}
        password={tempPassword?.password ?? null}
        onClose={() => setTempPassword(null)}
      />

      <AlertDialog open={pending !== null} onOpenChange={(o) => !o && !busy && setPending(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pending?.kind === "reset" && `Reset the password of ${pending.user.username}?`}
              {pending?.kind === "disable" && `Disable ${pending.user.username}?`}
              {pending?.kind === "delete" && `Delete ${pending.user.username}?`}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {pending?.kind === "reset" &&
                "A new temporary password is generated and shown once. The account's sessions end and the user must change the password at the next sign-in."}
              {pending?.kind === "disable" &&
                "The account's sessions end at once and it cannot sign in until it is enabled again. Running tasks and agent runs the account started continue. Findings assigned to the account become unassigned, and enabling it again does not restore them."}
              {pending?.kind === "delete" &&
                "The account's sessions end and it can never sign in again. Running tasks and agent runs it started continue. Findings assigned to the account become unassigned. The user name stays reserved and cannot be reused, so comments keep their author."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy}
              onClick={(e) => {
                e.preventDefault();
                void confirm();
              }}
            >
              {busy ? "Working…" : "Confirm"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
