import { readFileSync } from 'node:fs';

// Stands in for src/fetch/screening-process.ts; the page text says what to do.
const reply = (body) => process.send({
  page: { body, truncated: false, screening: { risk: 'low', detections: [], failed: false, normalized: '' } },
});

process.on('message', ({ html }) => {
  if (html.includes('do:hang')) for (;;);
  if (html.includes('do:exit')) process.exit(0);
  if (html.includes('do:throw')) throw new Error('page text');
  if (html.includes('do:nothing')) return;
  if (html.includes('do:error')) { process.send({ error: true }); return; }
  if (html.includes('do:fill')) { const all = []; for (;;) all.push({ n: [all.length] }); }
  if (html.includes('do:wait')) { setTimeout(() => reply('done'), 200); return; }
  if (html.includes('do:env')) { reply(JSON.stringify(process.env)); return; }
  if (html.includes('do:limits')) { reply(readFileSync('/proc/self/limits', 'utf8')); return; }
  reply(`pid ${process.pid}`);
});
