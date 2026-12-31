// @vitest-environment node
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const webDir = resolve(__dirname, '..');
const repoRoot = resolve(webDir, '../..');
const distDir = join(webDir, 'dist');

const FORBIDDEN_EXTERNAL_PATTERNS: ReadonlyArray<{ name: string; regex: RegExp }> = [
  { name: 'Google Fonts CSS', regex: /fonts\.googleapis\.com/i },
  { name: 'Google Fonts static', regex: /fonts\.gstatic\.com/i },
  { name: 'jsDelivr CDN', regex: /cdn\.jsdelivr\.net/i },
  { name: 'unpkg CDN', regex: /unpkg\.com/i },
  { name: 'cdnjs CDN', regex: /cdnjs\.cloudflare\.com/i },
  { name: 'esm.sh CDN', regex: /esm\.sh/i },
  { name: 'Google Analytics / Tag Manager', regex: /google-analytics\.com|googletagmanager\.com/i },
  { name: 'FontAwesome CDN', regex: /kit\.fontawesome\.com/i },
  { name: 'External HTML script tag', regex: /<script[^>]+src\s*=\s*["']https?:\/\//i },
  { name: 'External HTML stylesheet link', regex: /<link[^>]+href\s*=\s*["']https?:\/\//i },
  { name: 'External CSS @import', regex: /@import\s+(?:url\()?["']?https?:\/\//i },
];

const FORBIDDEN_REMNANTS: ReadonlyArray<{ name: string; regex: RegExp }> = [
  { name: 'Legacy GitHub handle', regex: /boowenchen/i },
  { name: 'Legacy Twofold UI brand', regex: /twofold/i },
  { name: 'Legacy Privacy Pools UI/selectors', regex: /PrivacyPoolsPanel|0xbow|PoolVault|Keystore|nullif|\/labels\//i },
  { name: 'Local filesystem path', regex: /file:\/\/\/|(?:^|[^a-zA-Z0-9+.-])[CD]:[\\/]|C:[\\/]Users|D:[\\/]AI|CryptoH/i },
  { name: 'AI co-author attribution', regex: /Co-Authored-By:/i },
  { name: 'Fake Restore Route verification strings', regex: /ISOLATION RE-VERIFIED|RECOVERED \(Fresh Exit\)|CONNECTED \(Isolated \/tunnel-frame\)/ },
];

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

describe('Deadrop CSP, Zero-External-Asset, Remnant, Bundle-Size, Evidence & Routing Report Audit', () => {
  it('enforces strict wss://*:9001 CSP and dark color-scheme meta in apps/web/index.html', () => {
    const html = readFileSync(join(webDir, 'index.html'), 'utf8');
    expect(html).toContain('http-equiv="Content-Security-Policy"');
    expect(html).toContain("default-src 'self'");
    expect(html).toContain("style-src 'self'");
    expect(html).not.toContain("'unsafe-inline'");
    expect(html).toContain("font-src 'self'");
    expect(html).toContain("object-src 'none'");
    expect(html).toContain("base-uri 'none'");
    expect(html).toContain("connect-src 'self' https://validator.nymtech.net wss://*:9001;");
    expect(html).toContain('<meta name="color-scheme" content="dark" />');
    expect(html).toContain('<meta name="referrer" content="no-referrer" />');
  });

  it('ships Cloudflare Pages companion security headers with wss://*:9001 and X-DNS-Prefetch-Control: off', () => {
    const headers = readFileSync(join(webDir, 'public/_headers'), 'utf8');
    expect(headers).toContain("connect-src 'self' https://validator.nymtech.net wss://*:9001;");
    expect(headers).toContain("frame-ancestors 'none'");
    expect(headers).toContain('X-DNS-Prefetch-Control: off');
    expect(headers).toContain('X-Content-Type-Options: nosniff');
    expect(headers).toContain('X-Frame-Options: DENY');
    expect(headers).toContain('Referrer-Policy: no-referrer');
  });

  it('has zero external CDNs, zero forbidden remnants, and all dist chunks under Cloudflare Pages 25 MiB limit', () => {
    expect(existsSync(distDir), 'Run npm run build before running static dist audit').toBe(true);
    const files = walkFiles(distDir);
    const codeFiles = files.filter((f) => /\.(html|css|js|mjs|json)$/i.test(f));
    expect(codeFiles.length).toBeGreaterThanOrEqual(3);

    // Every single asset in dist/ must be strictly under Cloudflare Pages 25 MiB single-file limit
    const MAX_CF_PAGES_BYTES = 25 * 1024 * 1024;
    for (const file of files) {
      const sz = statSync(file).size;
      expect(sz, `File ${file} exceeds Cloudflare Pages 25 MiB limit (${sz} bytes)`).toBeLessThan(MAX_CF_PAGES_BYTES);
    }

    for (const file of codeFiles) {
      const content = readFileSync(file, 'utf8');
      for (const rule of FORBIDDEN_EXTERNAL_PATTERNS) {
        expect(rule.regex.test(content), `${rule.name} found in ${file}`).toBe(false);
      }
      // Skip WASM/nym-sdk vendor chunk for generic strings, scan app chunks strictly for remnants
      if (!file.includes('vendor-nym')) {
        for (const rem of FORBIDDEN_REMNANTS) {
          expect(rem.regex.test(content), `${rem.name} found in ${file}`).toBe(false);
        }
      }
    }

    const builtHtml = readFileSync(join(distDir, 'index.html'), 'utf8');
    expect(builtHtml).toContain('http-equiv="Content-Security-Policy"');
    expect(builtHtml).not.toMatch(/style\s*=\s*["']/i);
  });

  it('validates root evidence.json schema and verifies every file-path ref exists', () => {
    const raw = readFileSync(join(repoRoot, 'evidence.json'), 'utf8');
    expect(raw).not.toMatch(/file:\/\/\/|C:[\\/]Users|D:[\\/]AI|CryptoH|boowenchen/i);
    const items = JSON.parse(raw) as Array<{
      kind: string;
      chain?: string;
      ref: string;
      what: string;
      at: string;
    }>;
    expect(Array.isArray(items)).toBe(true);
    expect(items.length).toBeGreaterThanOrEqual(10);

    const validKinds = new Set(['tx', 'test', 'audit', 'benchmark', 'proof', 'route']);
    let liveTxCount = 0;

    for (const item of items) {
      expect(validKinds.has(item.kind), `invalid kind ${item.kind}`).toBe(true);
      expect(typeof item.ref).toBe('string');
      expect(item.ref.length).toBeGreaterThan(0);
      expect(typeof item.what).toBe('string');
      expect(item.at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);

      if (item.kind === 'tx') {
        expect(item.ref).toMatch(/^0x[0-9a-fA-F]{64}$/);
        liveTxCount += 1;
      } else if (!/^https?:\/\//i.test(item.ref)) {
        const resolved = join(repoRoot, item.ref);
        expect(existsSync(resolved), `Missing evidence ref file: ${item.ref}`).toBe(true);
      }
    }

    expect(liveTxCount).toBeGreaterThanOrEqual(6);
  });

  it('validates docs/ROUTING-REPORT.md covers all 4 Nym sections, RFC 5737 redaction, and official limits', () => {
    const report = readFileSync(join(repoRoot, 'docs/ROUTING-REPORT.md'), 'utf8');
    expect(report).toContain('## Part 1 — Outbound Flows');
    expect(report).toContain('## Part 2 — Source IP Verification');
    expect(report).toContain('## Part 3 — Bypass Checks & Leak Prevention');
    expect(report).toContain('## Part 4 — Latency & Dual-DoH Measurements');
    expect(report).toContain('203.0.113.7');
    expect(report).toContain('9.9.9.10');
    expect(report).toContain('94.140.14.140');
    expect(report).toContain('CAUGHT_FAIL');
    expect(report).toContain('Considered & Intentionally Not Done');
    expect(report).not.toMatch(/Co-Authored-By:|boowenchen|D:\\AI|C:\\Users/i);
  });
});
