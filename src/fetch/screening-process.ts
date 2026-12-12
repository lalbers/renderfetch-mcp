import { writeFileSync } from 'node:fs';
import { processPage, type PageJob } from './page.js';

// Child side of screening.ts. If memory runs out, the kernel should end this
// process rather than the server, as with Chromium's renderers.
try { writeFileSync('/proc/self/oom_score_adj', '300'); } catch { /* Linux only */ }

// An error carries no detail, because it could quote page text.
process.on('message', (job: PageJob) => {
  try {
    process.send!({ page: processPage(job) });
  } catch {
    process.send!({ error: true });
  }
});
