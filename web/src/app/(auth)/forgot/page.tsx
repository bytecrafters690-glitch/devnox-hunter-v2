"use client";

import { useState } from "react";

import Link from "next/link";

import { ArrowLeft, MailCheck, ShieldQuestion } from "lucide-react";

import { BrandMark } from "@/components/brand-mark";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api, ApiError } from "@/lib/api";

export default function ForgotPage() {
  const [identifier, setIdentifier] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState<string>("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const r = await api.forgotPassword(identifier.trim());
      setDone(r.message || t("If an account matches, a reset link has been sent to its email address."));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("Unable to connect to the backend service"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-dvh flex-col items-center justify-center bg-background p-8">
      <div className="w-full max-w-md space-y-8">
        <div className="space-y-3 text-center">
          <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-primary/10 text-primary">
            <ShieldQuestion className="size-6" />
          </div>
          <div className="flex justify-center"><BrandMark className="size-12" /></div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("Forgot your password?")}</h1>
          <p className="text-muted-foreground">
            {t("Enter the email or username on your account and we will email a one-time link to reset your password.")}
          </p>
        </div>

        {done ? (
          <div className="space-y-6 text-center">
            <div className="mx-auto flex size-14 items-center justify-center rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
              <MailCheck className="size-7" />
            </div>
            <p className="text-sm text-muted-foreground">{done}</p>
            <p className="text-xs text-muted-foreground">
              {t("The link expires in 30 minutes and can be used once. Check your spam folder if it does not arrive.")}
            </p>
            <Button asChild className="w-full">
              <Link href="/login">{t("Back to sign in")}</Link>
            </Button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="identifier">{t("Email or username")}</Label>
              <Input
                id="identifier"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder={t("you@example.com or your username")}
                autoFocus
                autoComplete="username"
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <Button type="submit" className="w-full" disabled={loading || !identifier.trim()}>
              {loading ? t("Sending…") : t("Send reset link")}
            </Button>
            <Link
              href="/login"
              className="mx-auto inline-flex items-center gap-1 text-sm text-muted-foreground underline-offset-4 hover:underline"
            >
              <ArrowLeft className="size-4" /> {t("Back to sign in")}
            </Link>
          </form>
        )}
      </div>
    </div>
  );
}
