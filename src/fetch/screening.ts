import { fork, type ChildProcess } from 'node:child_process';
import pLimit from 'p-limit';
import { config } from '../config.js';
import { logger } from '../logger.js';
import { randomToken } from '../util.js';
import { judge, type Verdict } from '../filter/defender.js';
import type { PageJob, ProcessedPage } from './page.js';

// Extraction and regex screening run synchronously on hostile input. Crafted
// markup or text can keep the HTML parser or a regex busy for minutes, which no
// timer in the same thread can interrupt, or exhaust the heap. So each page gets
// its own process, which the server can kill: one page cannot stop OAuth,
// sessions or other fetches. If the process fails, its page is withheld. Worker
// threads are not enough: an exhausted heap can still abort the whole server.

type Reply = { page: ProcessedPage } | { error: true };
type Failure = 'screening_timeout' | 'screening_crashed';
interface Slot { child: ChildProcess; settle: ((outcome: Reply | Failure) => void) | null }

export interface ScreenedPage extends Verdict, Omit<ProcessedPage, 'screening'> {}

export interface ScreeningOptions {
  /** Child module. Tests substitute one that hangs or crashes. */
  entry: URL;
  execArgv?: string[];
  size: number;
  maxQueue: number;
  heapMb: number;
  timeoutMs: number;
}

export class ScreeningPool {
  private readonly limit;
  private readonly children = new Set<ChildProcess>();
  /** A loaded process, waiting for the next page. */
  private spare: Slot | null = null;

  constructor(private readonly options: ScreeningOptions) {
    this.limit = pLimit(options.size);
  }

  /** Load a process ahead of the next page. */
  warmup(): void {
    try {
      this.spare ??= this.spawn();
    } catch (error) {
      logger.warn({ code: (error as NodeJS.ErrnoException).code }, 'screening process failed');
    }
  }

  /** Kill what still runs; a busy process would outlive the server. */
  close(): void {
    this.spare = null;
    for (const child of this.children) child.kill('SIGKILL');
  }

  /** Rejects if the page cannot be extracted or the queue is full. */
  async screen(job: PageJob): Promise<ScreenedPage> {
    const admitted = this.limit.activeCount + this.limit.pendingCount;
    if (admitted >= this.options.size + this.options.maxQueue) throw new Error('Screening queue is full; retry later');
    const outcome = await this.limit(() => this.process(job));
    if (typeof outcome !== 'string' && 'error' in outcome) throw new Error('Page extraction failed');
    const { screening, ...page }: ProcessedPage = typeof outcome === 'string'
      ? { screening: { risk: 'critical', detections: [outcome], failed: true, normalized: '' }, body: '', truncated: false }
      : outcome.page;
    const verdict = await judge(screening, job.tool, job.url);
    return { ...page, ...verdict, body: verdict.allowed ? page.body : '' };
  }

  private spawn(): Slot {
    const child = fork(this.options.entry, {
      // A full heap makes V8 abort, so a core dump would hold the page, and the
      // host would spend CPU on it: start Node through a shell without cores.
      execPath: '/bin/sh',
      execArgv: ['-c', 'ulimit -c 0 && exec "$0" "$@"', process.execPath,
        `--max-old-space-size=${this.options.heapMb}`, ...(this.options.execArgv ?? [])],
      env: {
        ...process.env,
        // Inherited flags could lift the heap limit or stall every page.
        NODE_OPTIONS: undefined,
        // Screening needs no secrets, but the config schema wants them set.
        AUTH_PASSWORD: randomToken(32), JWT_SECRET: randomToken(32), STATIC_BEARER_TOKEN: '',
      },
      // A crash report could quote page text.
      stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    });
    const slot: Slot = { child, settle: null };
    const lost = (reason: object) => {
      this.children.delete(child);
      if (this.spare === slot) this.spare = null;
      if (child.killed) return;
      logger.warn(reason, 'screening process failed');
      slot.settle?.('screening_crashed');
    };
    child.on('message', (reply) => slot.settle?.(reply as Reply));
    child.on('error', (error: NodeJS.ErrnoException) => lost({ code: error.code }));
    child.on('exit', (code, signal) => lost({ code, signal }));
    this.children.add(child);
    // A spare process must not keep the server alive.
    child.unref();
    child.channel?.unref();
    return slot;
  }

  private async process(job: PageJob): Promise<Reply | Failure> {
    const slot = this.spare ?? this.spawn();
    this.spare = null;
    const { child } = slot;
    const outcome = await new Promise<Reply | Failure>((resolve) => {
      const timer = setTimeout(() => resolve('screening_timeout'), this.options.timeoutMs);
      slot.settle = (value) => { clearTimeout(timer); resolve(value); };
      child.ref();
      child.channel?.ref();
      child.send(job);
    });
    slot.settle = null;
    child.kill('SIGKILL');
    this.warmup();
    return outcome;
  }
}

// Under tsx and Vitest this file is TypeScript, and so is the child.
const source = import.meta.url.endsWith('.ts');

export const screening = new ScreeningPool({
  entry: new URL(source ? './screening-process.ts' : './screening-process.js', import.meta.url),
  execArgv: source ? ['--import', 'tsx'] : undefined,
  // Two fit the documented 2 CPUs and 2 GB next to Chromium. With four, large
  // pages missed the time limit.
  size: Math.min(2, config.BROWSER_CONCURRENCY),
  // As many pages as the browser admits at once.
  maxQueue: config.BROWSER_CONCURRENCY + config.BROWSER_MAX_QUEUE,
  heapMb: 256 * Math.max(1, Math.ceil(config.FETCH_MAX_HTML_BYTES / 2_000_000)),
  timeoutMs: config.SCREENING_TIMEOUT_MS,
});
