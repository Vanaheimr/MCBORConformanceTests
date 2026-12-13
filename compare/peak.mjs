import { writeFileSync } from 'node:fs';
import { isMainThread } from 'node:worker_threads';

// Node reports maxRSS in KiB. tsx can load hooks in a worker too.
if (isMainThread && process.env.MCBOR_PEAK_FILE)
    process.once('exit', () => writeFileSync(process.env.MCBOR_PEAK_FILE,
        String(process.resourceUsage().maxRSS * 1024)));
