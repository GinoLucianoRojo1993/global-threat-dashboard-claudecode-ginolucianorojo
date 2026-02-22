import type { NextConfig } from "next";

/**
 * Security Headers
 * ───────────────
 * Applied to every response via next.config.ts headers().
 * Addresses OWASP A05:2021 – Security Misconfiguration.
 *
 * References:
 *  - https://owasp.org/www-project-secure-headers/
 *  - https://nextjs.org/docs/app/api-reference/next-config-js/headers
 */
const securityHeaders = [
  /**
   * A05 – Content Security Policy
   * Restricts which resources the browser may load.
   * - default-src 'self'       → only same-origin by default
   * - script-src 'self' + nonce is handled by Next.js runtime; 'unsafe-inline'
   *   kept for Tailwind/CSS-in-JS that requires it in the current stack.
   * - connect-src allows fetches to external threat-intel APIs.
   * - frame-ancestors 'none'   → prevents clickjacking (replaces X-Frame-Options).
   * - upgrade-insecure-requests → forces HTTPS for sub-resources.
   */
  {
    key: "Content-Security-Policy",
    value: [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' 'unsafe-eval'", // 'unsafe-eval' required by Next.js dev; restrict in prod
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: https:",
      "font-src 'self' https://fonts.gstatic.com",
      "connect-src 'self' https://mb-api.abuse.ch https://threatfox-api.abuse.ch https://en.wikipedia.org https://api.duckduckgo.com https://clerk.*.lcl.dev https://*.clerk.accounts.dev",
      "frame-src 'none'",
      "frame-ancestors 'none'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "upgrade-insecure-requests",
    ].join("; "),
  },

  /**
   * A05 – X-Frame-Options
   * Belt-and-suspenders with CSP frame-ancestors for older browsers.
   * Prevents the application from being embedded in an iframe (clickjacking).
   */
  {
    key: "X-Frame-Options",
    value: "DENY",
  },

  /**
   * A05 – X-Content-Type-Options
   * Prevents MIME-type sniffing. Browsers must respect the declared Content-Type.
   */
  {
    key: "X-Content-Type-Options",
    value: "nosniff",
  },

  /**
   * A05 – Strict-Transport-Security (HSTS)
   * Forces HTTPS for 2 years; includes subdomains; allows preload list submission.
   * Only effective when served over HTTPS (ignored on HTTP).
   */
  {
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
  },

  /**
   * A05 – Referrer-Policy
   * Limits referrer information sent to third parties.
   * 'strict-origin-when-cross-origin' sends origin-only for cross-origin requests.
   */
  {
    key: "Referrer-Policy",
    value: "strict-origin-when-cross-origin",
  },

  /**
   * A05 – Permissions-Policy
   * Disables browser features that are not needed by this application.
   * Prevents camera/mic/geolocation access even if XSS occurs.
   */
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  },

  /**
   * A05 – X-DNS-Prefetch-Control
   * Prevents DNS prefetching which can leak information about browsed URLs.
   */
  {
    key: "X-DNS-Prefetch-Control",
    value: "off",
  },

  /**
   * A05 – X-XSS-Protection
   * Legacy XSS filter for older browsers (IE/Chrome < 78).
   * Modern browsers use CSP instead; kept for defence-in-depth.
   */
  {
    key: "X-XSS-Protection",
    value: "1; mode=block",
  },
];

const nextConfig: NextConfig = {
  /**
   * Apply security headers to all routes.
   * The matcher '/:path*' covers every page and API route.
   */
  async headers() {
    return [
      {
        source: "/:path*",
        headers: securityHeaders,
      },
    ];
  },

  /**
   * Production-only: strip source-maps so internal code is not exposed.
   * Addresses A05 – information disclosure via source maps.
   */
  productionBrowserSourceMaps: false,
};

export default nextConfig;
