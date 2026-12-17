"use client";

import { useEffect } from "react";

import Link from "next/link";

import {
  ArrowRight,
  BookOpen,
  Crosshair,
  FileCheck,
  KeyRound,
  ListChecks,
  Lock,
  Network,
  Radar,
  ScrollText,
  Server,
  ShieldCheck,
} from "lucide-react";

import { BrandMark } from "@/components/brand-mark";
import { LANDING_DASHBOARD_DARK, LANDING_DASHBOARD_LIGHT } from "./landing-images";
import { auth } from "@/lib/auth";

/**
 * Public landing page shown before sign-in.
 *
 * Authenticated operators never see it: a presence cookie or a legacy
 * stored token sends them straight to the dashboard, exactly where the
 * old root redirect took them. Everyone else gets the product overview
 * with a sign-in path. No route, link, or login behaviour changes.
 */

const FEATURES = [
  {
    icon: Crosshair,
    title: "Autonomous campaigns",
    body: "Goal-driven agents plan, execute and chain security tests across your authorised scope — recon to exploitation, hands-free.",
  },
  {
    icon: Radar,
    title: "Reconnaissance & discovery",
    body: "Map hosts, services, endpoints and technology fingerprints, and turn raw output into a structured asset inventory.",
  },
  {
    icon: Network,
    title: "Live traffic capture",
    body: "A built-in recording proxy captures every request and response so you can inspect, rewrite and replay what the agents did.",
  },
  {
    icon: ListChecks,
    title: "Verified findings",
    body: "Every vulnerability ships with evidence, reproduction traffic and a clear triage workflow — no unproven guesses.",
  },
  {
    icon: FileCheck,
    title: "CVE intelligence",
    body: "NVD, CISA KEV and EPSS are matched against live findings automatically, with Exploit-DB context for prioritisation.",
  },
  {
    icon: BookOpen,
    title: "Skills, tools & MCP",
    body: "Extend the platform with reusable skills, custom tools and MCP integrations that fit your methodology.",
  },
];

const CONTROLS = [
  {
    title: "Scope & rules of engagement",
    body: "Define the authorised scope and goal up front. Intercept rules and target gates keep testing inside the rules of engagement.",
  },
  {
    title: "Human-in-the-loop approvals",
    body: "Sensitive actions can pause for operator approval, with a full record of who approved what.",
  },
  {
    title: "Task control & budgets",
    body: "Set goals, deadlines and token budgets, pause or resume runs, and checkpoint long engagements into archives.",
  },
  {
    title: "Explainable AI",
    body: "Strategy, tool calls and token usage are recorded for every decision, so each step can be reviewed and justified.",
  },
];

const STEPS = [
  {
    title: "Create your account",
    body: "Sign up with your email, get access to the full console and sign in securely.",
  },
  {
    title: "Connect your model",
    body: "Add your own LLM provider and API key so the AI operator runs on your account.",
  },
  {
    title: "Define scope & goal",
    body: "Describe what to test and the objective. Rules of engagement keep every action in bounds.",
  },
  {
    title: "Run, verify, report",
    body: "Let the agents work, then review verified findings, evidence and a ready-to-share report.",
  },
];

export default function LandingPage() {
  useEffect(() => {
    if (auth.getToken()) window.location.replace("/function/tasks");
  }, []);

  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="border-b border-border">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
          <Link href="/" className="flex items-center gap-3" aria-label="DEVNOX HUNTER home">
            <BrandMark />
            <span className="text-base font-semibold tracking-tight">
              DEVNOX <span className="text-primary">HUNTER</span>
            </span>
          </Link>
          <nav className="hidden items-center gap-8 text-sm text-muted-foreground md:flex" aria-label="Landing">
            <a href="#features" className="hover:text-foreground">
              Features
            </a>
            <a href="#control" className="hover:text-foreground">
              Control
            </a>
            <a href="#deployment" className="hover:text-foreground">
              Deployment
            </a>
            <a href="#how-it-works" className="hover:text-foreground">
              How it works
            </a>
          </nav>
          <div className="flex items-center gap-2">
            <Link
              href="/register"
              className="hidden h-11 items-center rounded-md border border-border px-4 text-sm font-medium hover:bg-accent hover:text-accent-foreground sm:inline-flex"
            >
              Create account
            </Link>
            <Link
              href="/login"
              className="inline-flex h-11 items-center gap-2 rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground hover:opacity-90"
            >
              Sign in
              <ArrowRight className="size-4" aria-hidden />
            </Link>
          </div>
        </div>
      </header>

      <main>
        <section className="mx-auto max-w-6xl px-4 pt-14 pb-10 sm:px-6 sm:pt-20">
          <p className="text-sm font-medium text-primary">Self-hosted autonomous security assessment</p>
          <h1 className="mt-4 max-w-3xl text-4xl font-semibold tracking-tight text-balance sm:text-5xl">
            Autonomous pentesting your team actually controls.
          </h1>
          <p className="mt-5 max-w-2xl text-lg text-muted-foreground">
            DEVNOX HUNTER runs authorised assessments inside a scope you define, verifies every finding with
            evidence, and keeps the full traffic record in your own infrastructure.
          </p>
          <div className="mt-8 flex flex-wrap items-center gap-3">
            <Link
              href="/register"
              className="inline-flex h-11 items-center gap-2 rounded-md bg-primary px-5 text-sm font-medium text-primary-foreground hover:opacity-90"
            >
              Get started
              <ArrowRight className="size-4" aria-hidden />
            </Link>
            <a
              href="#features"
              className="inline-flex h-11 items-center rounded-md border border-border px-5 text-sm font-medium hover:bg-accent hover:text-accent-foreground"
            >
              See what it does
            </a>
          </div>

          <figure className="mt-12 overflow-hidden rounded-lg border border-border bg-card">
            {/* Static product screenshot, swapped by theme. Plain img keeps the
                landing bundle light; the files are ~100 KB each. */}
            {/* biome-ignore lint/performance/noImgElement: static screenshot, no optimizer in static export */}
            <img
              src={LANDING_DASHBOARD_LIGHT}
              alt="DEVNOX HUNTER dashboard"
              width={1000}
              height={625}
              className="block w-full dark:hidden"
            />
            {/* biome-ignore lint/performance/noImgElement: static screenshot, no optimizer in static export */}
            <img
              src={LANDING_DASHBOARD_DARK}
              alt="DEVNOX HUNTER dashboard"
              width={1000}
              height={625}
              className="hidden w-full dark:block"
            />
            <figcaption className="border-t border-border px-4 py-3 text-sm text-muted-foreground">
              The operator dashboard: assessments, verified findings, and evidence in one console.
            </figcaption>
          </figure>
        </section>

        <section id="features" className="border-t border-border">
          <div className="mx-auto max-w-6xl px-4 py-14 sm:px-6 sm:py-20">
            <h2 className="text-3xl font-semibold tracking-tight">Built for assessment work, not demos</h2>
            <p className="mt-3 max-w-2xl text-muted-foreground">
              Each capability below ships in the platform today and is controlled from settings by the operator.
            </p>
            <div className="mt-10 grid gap-px overflow-hidden rounded-lg border border-border bg-border sm:grid-cols-2 lg:grid-cols-3">
              {FEATURES.map((feature) => (
                <article key={feature.title} className="bg-card p-6">
                  <feature.icon className="size-6 text-primary" aria-hidden />
                  <h3 className="mt-4 font-semibold">{feature.title}</h3>
                  <p className="mt-2 text-sm leading-6 text-muted-foreground">{feature.body}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section id="control" className="border-t border-border bg-card">
          <div className="mx-auto grid max-w-6xl gap-10 px-4 py-14 sm:px-6 sm:py-20 lg:grid-cols-[1fr_1.4fr]">
            <div>
              <ShieldCheck className="size-8 text-primary" aria-hidden />
              <h2 className="mt-4 text-3xl font-semibold tracking-tight">Autonomous does not mean unrestricted</h2>
              <p className="mt-3 text-muted-foreground">
                The agent works inside guardrails the operator sets. These are the defaults, and every one of them is
                visible and changeable in settings.
              </p>
            </div>
            <dl className="divide-y divide-border">
              {CONTROLS.map((control) => (
                <div key={control.title} className="py-5 first:pt-0 last:pb-0">
                  <dt className="font-semibold">{control.title}</dt>
                  <dd className="mt-1 text-sm leading-6 text-muted-foreground">{control.body}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>

        <section id="deployment" className="border-t border-border">
          <div className="mx-auto grid max-w-6xl gap-10 px-4 py-14 sm:px-6 sm:py-20 lg:grid-cols-2">
            <div>
              <Server className="size-8 text-primary" aria-hidden />
              <h2 className="mt-4 text-3xl font-semibold tracking-tight">Your data stays in your infrastructure</h2>
              <p className="mt-3 text-muted-foreground">
                DEVNOX HUNTER is fully self-hosted: the application, database, evidence, and traffic capture run on
                your servers, including air-gapped environments. Nothing about your estate has to leave your boundary
                for an assessment to run.
              </p>
            </div>
            <ul className="space-y-5">
              <li className="flex gap-4">
                <Lock className="mt-0.5 size-5 shrink-0 text-primary" aria-hidden />
                <div>
                  <h3 className="font-semibold">Data sovereignty</h3>
                  <p className="mt-1 text-sm leading-6 text-muted-foreground">
                    Built for organisations in Saudi Arabia, the UAE, and other regulated markets where assessment
                    data cannot sit in a vendor cloud.
                  </p>
                </div>
              </li>
              <li className="flex gap-4">
                <KeyRound className="mt-0.5 size-5 shrink-0 text-primary" aria-hidden />
                <div>
                  <h3 className="font-semibold">Accounts & access</h3>
                  <p className="mt-1 text-sm leading-6 text-muted-foreground">
                    Role-based access with admin and member accounts, per-account isolation, and your own LLM
                    provider keys per account.
                  </p>
                </div>
              </li>
              <li className="flex gap-4">
                <ScrollText className="mt-0.5 size-5 shrink-0 text-primary" aria-hidden />
                <div>
                  <h3 className="font-semibold">Reporting & export</h3>
                  <p className="mt-1 text-sm leading-6 text-muted-foreground">
                    Turn findings into clean reports with remediation guidance and attached evidence, ready for the
                    client.
                  </p>
                </div>
              </li>
            </ul>
          </div>
        </section>

        <section id="how-it-works" className="border-t border-border bg-card">
          <div className="mx-auto max-w-6xl px-4 py-14 sm:px-6 sm:py-20">
            <h2 className="text-3xl font-semibold tracking-tight">How it works</h2>
            <ol className="mt-10 grid gap-8 sm:grid-cols-2 lg:grid-cols-4">
              {STEPS.map((step, index) => (
                <li key={step.title}>
                  <span className="text-sm font-semibold text-primary">{String(index + 1).padStart(2, "0")}</span>
                  <h3 className="mt-2 font-semibold">{step.title}</h3>
                  <p className="mt-2 text-sm leading-6 text-muted-foreground">{step.body}</p>
                </li>
              ))}
            </ol>
            <div className="mt-14 flex flex-wrap items-center justify-between gap-4 rounded-lg border border-border bg-background p-6">
              <div>
                <h3 className="text-lg font-semibold">Already have an operator account?</h3>
                <p className="mt-1 text-sm text-muted-foreground">Sign in to open your console.</p>
              </div>
              <Link
                href="/login"
                className="inline-flex h-11 items-center gap-2 rounded-md bg-primary px-5 text-sm font-medium text-primary-foreground hover:opacity-90"
              >
                Sign in
                <ArrowRight className="size-4" aria-hidden />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-border">
        <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-10 sm:px-6 md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-3">
            <BrandMark className="size-7" />
            <div>
              <p className="text-sm font-semibold">DEVNOX HUNTER</p>
              <p className="text-sm text-muted-foreground">By DevNox Solutions</p>
            </div>
          </div>
          <nav className="flex flex-wrap gap-x-6 gap-y-2 text-sm text-muted-foreground" aria-label="Footer">
            <a href="#features" className="hover:text-foreground">
              Features
            </a>
            <a href="#control" className="hover:text-foreground">
              Control
            </a>
            <a href="#deployment" className="hover:text-foreground">
              Deployment
            </a>
            <Link href="/login" className="hover:text-foreground">
              Sign in
            </Link>
            <a href="https://devnoxsolutions.com" className="hover:text-foreground">
              DevNox Solutions
            </a>
          </nav>
        </div>
      </footer>
    </div>
  );
}
