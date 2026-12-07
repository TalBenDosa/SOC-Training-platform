import type { MetadataRoute } from "next";

/**
 * Public crawler rules. Without this file /robots.txt fell through to the sign-in redirect, so a
 * crawler (Google's brand verification for "Sign in with Google" among them) got a login page
 * instead of rules. Public pages may be read; the signed-in app is not for crawlers anyway.
 */
export default function robots(): MetadataRoute.Robots {
  return {
    rules: [{ userAgent: "*", allow: ["/", "/login", "/privacy", "/accessibility", "/demo"], disallow: ["/api/", "/auth/"] }],
  };
}
