import { config } from '../config.js';
import { extract, type OutputFormat } from './extract.js';
import type { CookieBannerCleanup, CookieBannerMode } from './cookies.js';
import { screenText, type TextScreening } from '../filter/defender.js';
import { analyzePatterns, boundaryWrap } from '../filter/patterns.js';
import { randomToken } from '../util.js';

/** A rendered page, ready to be turned into tool output. */
export interface PageJob {
  tool: 'fetch_url' | 'screenshot';
  html: string;
  url: string;
  format: OutputFormat;
  cssSelector?: string;
  cookieBanner: CookieBannerMode;
  /** Page-content limit of the returned body. The whole document is screened. */
  maxChars: number;
}

export interface ProcessedPage {
  /** What the regex layers found. Nothing may leave the server before judge(). */
  screening: Omit<TextScreening, 'neutralized'>;
  /** Neutralized, boundary-tagged untrusted text. */
  body: string;
  truncated: boolean;
  cookieBanner?: CookieBannerCleanup;
}

function inertMetadata(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/!\[/g, '！[');
}

function envelope(url: string, title: string | null, content: string): string {
  return `source_url:\n${url}\ntitle:\n${title ?? '(untitled)'}\npage_content:\n${content}`;
}

/** Extract and screen a page. Synchronous and possibly slow: see screening.ts. */
export function processPage(job: PageJob): ProcessedPage {
  const extracted = extract({
    html: job.html,
    url: job.url,
    format: job.format,
    cssSelector: job.cssSelector,
    // The bounded document is screened BEFORE the caller's output limit.
    maxChars: Number.MAX_SAFE_INTEGER,
    cookieBanner: job.cookieBanner,
  });
  const { neutralized: _, ...screening } = screenText(envelope(job.url, extracted.title, extracted.content));

  const pageContent = extracted.content.slice(0, job.maxChars);
  // Re-wrap the limited output only after screening the complete envelope.
  // Neutralize marker forgery again; never truncate an already-closed boundary.
  const neutralized = analyzePatterns(envelope(inertMetadata(job.url),
    extracted.title ? inertMetadata(extracted.title.slice(0, 1000)) : null, pageContent)).neutralized
    .replace(/!\[/g, '！['); // hidden-character removal must not reconstruct an image beacon
  return {
    // Only the ML tier needs the normalized copy of the whole document.
    screening: config.FILTER_TIER2 ? screening : { ...screening, normalized: '' },
    body: boundaryWrap(neutralized, randomToken(12)),
    truncated: extracted.content.length > job.maxChars,
    cookieBanner: extracted.cookieBanner,
  };
}
