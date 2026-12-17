"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { CheckCircle2, KeyRound, ShieldAlert } from "lucide-react";

import { BrandMark } from "@/components/brand-mark";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api, ApiError } from "@/lib/api";

const MIN_PASSWORD = 12;

export default function ResetPage() {
  const [token, setToken] = useState("");
  const [checking, setChecking] = useState(true);
  const [valid, setValid] = useState(false);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    const tok = new URLSearchParams(window.location.search).get("token") ?? "";
    setToken(tok);
    if (!tok) {
      setValid(false);
      setChecking(false);
      return;
    }
    api
      .validateResetToken(tok)
      .then((r) => setValid(r.valid))
      .catch(() => setValid(false))
      .finally(() => setChecking(false));
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError(t("The two passwords do not match"));
      return;
    }
    setLoading(true);
    setError("");
    try {
      await api.resetPassword(token, password);
      setDone(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("Unable to connect to the backend service"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-dvh flex-col items-center justify-center bg-background p-8">
      <div className="w-full max-w-md space-y-8">
        {checking ? (
          <div role="status" className="text-center text-muted-foreground" suppressHydrationWarning>
            {t("Checking your reset link…")}
          </div>
        ) : done ? (
          <div className="space-y-6 text-center">
            <div className="mx-auto flex size-14 items-center justify-center rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 className="size-7" />
            </div>
            <div className="space-y-2">
              <div className="flex justify-center"><BrandMark className="size-12" /></div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("Password updated")}</h1>
              <p className="text-muted-foreground">
                {t("Your password has been changed and every previous session was signed out. You can now sign in.")}
              </p>
            </div>
            <Button asChild className="w-full">
              <Link href="/login">{t("Sign in")}</Link>
            </Button>
          </div>
        ) : !valid ? (
          <div className="space-y-6 text-center">
            <div className="mx-auto flex size-14 items-center justify-center rounded-full bg-destructive/10 text-destructive">
              <ShieldAlert className="size-7" />
            </div>
            <div className="space-y-2">
              <h1 className="text-2xl font-medium tracking-tight">{t("This link is invalid or expired")}</h1>
              <p className="text-muted-foreground">
                {t("Reset links expire after 30 minutes and can be used once. Request a new one to continue.")}
              </p>
            </div>
            <Button asChild className="w-full">
              <Link href="/forgot">{t("Request a new link")}</Link>
            </Button>
            <Link href="/login" className="mx-auto block text-sm text-muted-foreground underline-offset-4 hover:underline">
              {t("Back to sign in")}
            </Link>
          </div>
        ) : (
          <>
            <div className="space-y-3 text-center">
              <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-primary/10 text-primary">
                <KeyRound className="size-6" />
              </div>
              <h1 className="text-2xl font-medium tracking-tight">{t("Choose a new password")}</h1>
              <p className="text-muted-foreground">{t("Pick a strong password you have not used before.")}</p>
            </div>
            <form onSubmit={handleSubmit} className="flex flex-col gap-4">
              <div className="space-y-1.5">
                <Label htmlFor="password">{t("New password")}</Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={t("At least {n} characters", { n: MIN_PASSWORD })}
                  autoFocus
                  autoComplete="new-password"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="confirm">{t("Confirm password")}</Label>
                <Input
                  id="confirm"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder={t("Repeat your password")}
                  autoComplete="new-password"
                />
              </div>
              {error && <p className="text-sm text-destructive">{error}</p>}
              <Button
                type="submit"
                className="w-full"
                disabled={loading || password.length < MIN_PASSWORD || !confirm}
              >
                {loading ? t("Saving…") : t("Update password")}
              </Button>
            </form>
          </>
        )}
      </div>
    </div>
  );
}
