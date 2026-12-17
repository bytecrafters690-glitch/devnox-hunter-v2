import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

// Public routes reachable without a session: the marketing landing page, sign-in,
// first-run setup and self-service registration.
const PUBLIC_PAGES = ["/", "/login", "/setup", "/register"];
// Routes that bounce an already-signed-in visitor straight to the console.
const SIGNED_IN_REDIRECT_PAGES = ["/", "/login", "/setup", "/register"];

export function proxy(request: NextRequest) {
  // Mock demo: no real login; allow every page (the client-side auth guard also allows through).
  if (process.env.NEXT_PUBLIC_MOCK === "1") return NextResponse.next();

  const { pathname } = request.nextUrl;
  const token = request.cookies.get("artex_token")?.value;
  const isPublic = PUBLIC_PAGES.some((p) => pathname === p || (p !== "/" && pathname.startsWith(`${p}/`)));
  const isSignedInRedirect = SIGNED_IN_REDIRECT_PAGES.some((p) => pathname === p);

  // Not logged in → redirect to the login page
  if (!token && !isPublic) {
    return NextResponse.redirect(new URL("/login", request.url));
  }

  // Logged in while visiting the landing/login/setup/register pages → redirect to the main UI
  if (token && isSignedInRedirect) {
    return NextResponse.redirect(new URL("/function/tasks", request.url));
  }

  return NextResponse.next();
}

export const config = {
  // Skip Next.js internal routes, API routes, favicon, and static files under public/ (images, fonts, etc.)
  matcher: ["/((?!_next/static|_next/image|favicon\\.ico|api/|.*\\.(?:png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|otf)$).*)"],
};
