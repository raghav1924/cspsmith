/**
 * Content Security Policy Parser & Built-In Security Header Presets
 * Author: Jatin Sharma (https://jatinsh.netlify.app/)
 */

import { SecurityHeadersBundle } from '../types.js';

export class CspParser {
  static parseDirectives(cspHeader: string): Record<string, string[]> {
    const directives: Record<string, string[]> = {};
    const parts = cspHeader
      .split(';')
      .map((s) => s.trim())
      .filter(Boolean);

    for (const part of parts) {
      const tokens = part.split(/\s+/).filter(Boolean);
      if (tokens.length === 0) continue;
      const name = tokens[0].toLowerCase();
      directives[name] = tokens.slice(1);
    }
    return directives;
  }

  static getBuiltInBundles(): SecurityHeadersBundle[] {
    return [
      {
        name: 'legacy-xss-exposed',
        csp: "default-src * 'unsafe-inline' 'unsafe-eval' data:; img-src * data:; style-src * 'unsafe-inline'",
        hsts: 'max-age=3600',
        xFrameOptions: '',
        xContentTypeOptions: '',
        permissionsPolicy: '',
        referrerPolicy: 'unsafe-url'
      },
      {
        name: 'spa-partial-csp',
        csp: "default-src 'self'; script-src 'self' https://cdn.example.com 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:",
        hsts: 'max-age=31536000; includeSubDomains',
        xFrameOptions: 'SAMEORIGIN',
        xContentTypeOptions: 'nosniff',
        permissionsPolicy: '',
        referrerPolicy: 'strict-origin-when-cross-origin'
      },
      {
        name: 'strict-nonce-hardened',
        csp: "default-src 'none'; script-src 'nonce-rAnd0mN0nc3' 'strict-dynamic'; style-src 'self' 'nonce-rAnd0mN0nc3'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests; report-uri /api/csp-report",
        hsts: 'max-age=63072000; includeSubDomains; preload',
        xFrameOptions: 'DENY',
        xContentTypeOptions: 'nosniff',
        permissionsPolicy: 'camera=(), microphone=(), geolocation=()',
        referrerPolicy: 'strict-origin-when-cross-origin'
      }
    ];
  }
}
