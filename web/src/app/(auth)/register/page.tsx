"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { Check, Clock3, ShieldCheck } from "lucide-react";

import { AuthBrandPanel, AuthBrandRow } from "@/app/(auth)/_components/auth-brand-panel";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api, ApiError } from "@/lib/api";
import { auth } from "@/lib/auth";

const MIN_PASSWORD = 12;

export default function RegisterPage() {
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [agreed, setAgreed] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    // Already signed in — no need to register another account.
    if (auth.getToken()) window.location.replace("/function/tasks");
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!agreed) {
      setError(t("Please read and agree to the Terms of Use first"));
      return;
    }
    if (password !== confirm) {
      setError(t("The two passwords do not match"));
      return;
    }
    setLoading(true);
    setError("");
    try {
      await api.register(username.trim(), password, email.trim(), displayName.trim());
      setDone(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("Unable to connect to the backend service"));
    } finally {
      setLoading(false);
    }
  }

  const [agreeBefore, agreeAfter = ""] = t("I have read and agree to {terms}").split("{terms}");

  return (
    <div className="flex min-h-dvh">
      <AuthBrandPanel />

      {/* Right panel */}
      <div className="flex w-full items-center justify-center bg-background p-8 lg:w-[58%]">
        <div className="w-full max-w-md space-y-8 py-16">
          {done ? (
            <div className="space-y-6 text-center">
              <div className="mx-auto flex size-14 items-center justify-center rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                <Check className="size-7" />
              </div>
              <div className="space-y-2">
                <h2 className="text-2xl font-medium tracking-tight">{t("Registration received")}</h2>
                <p className="text-muted-foreground">
                  {t(
                    "Your account is pending administrator approval. Once approved you can sign in and use the full console — remember to add your own LLM API key before starting AI features.",
                  )}
                </p>
              </div>
              <div className="rounded-lg border bg-muted/40 p-3 text-sm text-muted-foreground">
                <Clock3 className="me-1.5 inline size-4 align-text-bottom" />
                {t("Signed up as {username}", { username })}
              </div>
              <Button asChild className="w-full">
                <Link href="/login">{t("Back to sign in")}</Link>
              </Button>
            </div>
          ) : (
            <>
              <div className="space-y-3 text-center">
                <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-primary/10 text-primary">
                  <ShieldCheck className="size-6" />
                </div>
                <h2 className="text-2xl font-medium tracking-tight">{t("Create your account")}</h2>
                <p className="mx-auto max-w-xl text-muted-foreground">
                  {t("Get full access to the console with your own LLM API key. An administrator reviews every new account.")}
                </p>
              </div>
              <form onSubmit={handleSubmit} className="flex flex-col gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="username">{t("Username")}</Label>
                  <Input
                    id="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={t("Choose a username")}
                    autoFocus
                    autoComplete="username"
                    minLength={3}
                    maxLength={32}
                  />
                  <p className="text-xs text-muted-foreground">
                    {t("3-32 characters: letters, digits, dot, underscore or hyphen.")}
                  </p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="display-name">
                    {t("Display name")} <span className="font-normal text-muted-foreground">({t("optional")})</span>
                  </Label>
                  <Input
                    id="display-name"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder={t("How your name appears in the console")}
                    autoComplete="name"
                    maxLength={64}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="email">{t("Email")}</Label>
                  <Input
                    id="email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder={t("you@example.com")}
                    autoComplete="email"
                    maxLength={254}
                  />
                  <p className="text-xs text-muted-foreground">
                    {t("Used for password recovery. We only email you when you request a reset.")}
                  </p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="password">{t("Password")}</Label>
                  <Input
                    id="password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={t("At least {n} characters", { n: MIN_PASSWORD })}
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
                <div className="flex items-start gap-2">
                  <Checkbox
                    id="agree-terms"
                    checked={agreed}
                    onCheckedChange={(v) => setAgreed(v === true)}
                    className="mt-0.5"
                  />
                  <Label htmlFor="agree-terms" className="text-sm font-normal leading-relaxed text-muted-foreground">
                    {agreeBefore}
                    <Link
                      href="/login?terms=1"
                      target="_blank"
                      rel="noreferrer"
                      className="mx-0.5 font-medium text-primary underline-offset-4 hover:underline"
                    >
                      {t("Terms of Use")}
                    </Link>
                    {agreeAfter}
                  </Label>
                </div>
                {error && <p className="text-sm text-destructive">{error}</p>}
                <Button
                  type="submit"
                  className="w-full"
                  disabled={loading || !username.trim() || !email.trim() || password.length < MIN_PASSWORD || !confirm || !agreed}
                >
                  {loading ? t("Creating account...") : t("Create account")}
                </Button>
              </form>
              <p className="text-center text-sm text-muted-foreground">
                {t("Already have an account?")}{" "}
                <Link href="/login" className="font-medium text-primary underline-offset-4 hover:underline">
                  {t("Sign in")}
                </Link>
              </p>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
