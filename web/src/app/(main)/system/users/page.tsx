"use client";

import * as React from "react";

import { CheckIcon, KeyRoundIcon, ShieldCheckIcon, UserXIcon } from "lucide-react";
import { toast } from "sonner";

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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import type { LocalUser, UserRole } from "@/lib/types";

const MIN_PASSWORD = 12;

const STATUS_TONE: Record<LocalUser["status"], string> = {
  pending: "border-amber-500/50 text-amber-600 dark:text-amber-400",
  active: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
  disabled: "border-destructive/50 text-destructive",
};

function fmtDate(value?: string) {
  if (!value) return "—";
  const d = new Date(value);
  if (isNaN(d.getTime())) return "—";
  return d.toLocaleString();
}

export default function UsersPage() {
  const [allowed, setAllowed] = React.useState<boolean | null>(null);
  const [users, setUsers] = React.useState<LocalUser[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<number | null>(null);
  const [resetTarget, setResetTarget] = React.useState<LocalUser | null>(null);
  const [newPassword, setNewPassword] = React.useState("");
  const [resetting, setResetting] = React.useState(false);
  const [disableTarget, setDisableTarget] = React.useState<LocalUser | null>(null);

  React.useEffect(() => {
    setAllowed(auth.isAdmin());
  }, []);

  const load = React.useCallback(async () => {
    try {
      setUsers(await api.users());
    } catch (e) {
      toast.error(t("Failed to load accounts: {error}", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (allowed) void load();
  }, [allowed, load]);

  async function run(id: number, action: () => Promise<unknown>, success: string) {
    setBusy(id);
    try {
      await action();
      toast.success(success);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function changeRole(u: LocalUser, role: UserRole) {
    if (role === u.role) return;
    await run(u.id, () => api.setUserRole(u.id, role), t("Role updated for {username}", { username: u.username }));
  }

  async function submitReset() {
    if (!resetTarget || newPassword.length < MIN_PASSWORD) return;
    setResetting(true);
    try {
      await api.resetUserPassword(resetTarget.id, newPassword);
      toast.success(t("Password reset for {username}", { username: resetTarget.username }));
      setResetTarget(null);
      setNewPassword("");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setResetting(false);
    }
  }

  if (allowed === false) {
    return (
      <div className="flex flex-1 items-center justify-center p-8 text-center text-muted-foreground">
        {t("Only administrators can manage accounts.")}
      </div>
    );
  }

  const pending = users.filter((u) => u.status === "pending").length;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <ShieldCheckIcon className="size-5" /> {t("User management")}
          </h1>
          <p className="text-sm text-muted-foreground">
            {t("Approve registrations and control account access. Members keep the full pentest toolset but use their own LLM profiles.")}
          </p>
        </div>
        {pending > 0 && (
          <Badge variant="outline" className={STATUS_TONE.pending}>
            {t("{count} awaiting approval", { count: pending })}
          </Badge>
        )}
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Accounts")}</CardTitle>
          <CardDescription>
            {t("The built-in administrator account is managed by the global password and cannot be changed here.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          <div className="divide-y">
            <div className="hidden grid-cols-[1.2fr_1fr_0.8fr_0.8fr_1.4fr_auto] items-center gap-3 px-4 py-2 text-xs font-medium uppercase tracking-wide text-muted-foreground md:grid">
              <span>{t("Account")}</span>
              <span>{t("Role")}</span>
              <span>{t("Status")}</span>
              <span>{t("Signed up")}</span>
              <span>{t("Last sign-in")}</span>
              <span className="text-right">{t("Actions")}</span>
            </div>
            {loading ? (
              <div className="px-4 py-8 text-center text-sm text-muted-foreground">{t("Loading…")}</div>
            ) : users.length === 0 ? (
              <div className="px-4 py-8 text-center text-sm text-muted-foreground">{t("No local accounts yet.")}</div>
            ) : (
              users.map((u) => {
                const legacy = u.id === 1;
                const rowBusy = busy === u.id;
                return (
                  <div
                    key={u.id}
                    className="grid grid-cols-1 items-center gap-3 px-4 py-3 md:grid-cols-[1.2fr_1fr_0.8fr_0.8fr_1.4fr_auto]"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="truncate font-medium">{u.username}</span>
                        {legacy && <Badge variant="outline">{t("built-in")}</Badge>}
                      </div>
                      {u.display_name && <div className="truncate text-xs text-muted-foreground">{u.display_name}</div>}
                      {u.email && <div className="truncate text-xs text-muted-foreground">{u.email}</div>}
                    </div>
                    <div>
                      <Select
                        value={u.role}
                        onValueChange={(v) => void changeRole(u, v as UserRole)}
                        disabled={legacy || rowBusy}
                      >
                        <SelectTrigger className="h-8 w-28" size="sm">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="admin">{t("Admin")}</SelectItem>
                          <SelectItem value="member">{t("Member")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div>
                      <Badge variant="outline" className={STATUS_TONE[u.status] ?? ""}>
                        {u.status}
                      </Badge>
                    </div>
                    <div className="text-xs text-muted-foreground">{fmtDate(u.created_at)}</div>
                    <div className="text-xs text-muted-foreground">{fmtDate(u.last_login_at)}</div>
                    <div className="flex items-center justify-end gap-1.5">
                      {u.status !== "active" && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={legacy || rowBusy}
                          onClick={() =>
                            void run(u.id, () => api.approveUser(u.id), t("{username} approved", { username: u.username }))
                          }
                        >
                          <CheckIcon className="size-3.5" /> {t("Approve")}
                        </Button>
                      )}
                      {u.status === "active" && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={legacy || rowBusy}
                          onClick={() => setDisableTarget(u)}
                        >
                          <UserXIcon className="size-3.5" /> {t("Disable")}
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={legacy || rowBusy}
                        onClick={() => {
                          setResetTarget(u);
                          setNewPassword("");
                        }}
                      >
                        <KeyRoundIcon className="size-3.5" /> {t("Reset password")}
                      </Button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </CardContent>
      </Card>

      {/* Disable confirmation */}
      <AlertDialog open={disableTarget !== null} onOpenChange={(o) => !o && setDisableTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Disable {username}?", { username: disableTarget?.username ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("The account is signed out everywhere and cannot sign in until it is approved again.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (!disableTarget) return;
                const target = disableTarget;
                setDisableTarget(null);
                void run(target.id, () => api.disableUser(target.id), t("{username} disabled", { username: target.username }));
              }}
            >
              {t("Disable")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Reset password */}
      <Dialog
        open={resetTarget !== null}
        onOpenChange={(o) => {
          if (!o) {
            setResetTarget(null);
            setNewPassword("");
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("Reset password for {username}", { username: resetTarget?.username ?? "" })}</DialogTitle>
            <DialogDescription>
              {t("All existing sessions for this account are signed out immediately.")}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="new-password">{t("New password")}</Label>
            <Input
              id="new-password"
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder={t("At least {n} characters", { n: MIN_PASSWORD })}
              autoComplete="new-password"
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setResetTarget(null)}>
              {t("Cancel")}
            </Button>
            <Button onClick={() => void submitReset()} disabled={resetting || newPassword.length < MIN_PASSWORD}>
              {resetting ? t("Saving...") : t("Reset password")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
