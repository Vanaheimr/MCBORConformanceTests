import { readFileSync, writeFileSync } from 'node:fs';

const generated = new URL('../results/cose-features.md', import.meta.url);
const document = new URL('../docs/cose-features.md', import.meta.url);
const content = readFileSync(generated, 'utf8');
if (process.argv[2] === '--write') {
    writeFileSync(document, content);
} else if (process.argv[2] === '--check') {
    if (content !== readFileSync(document, 'utf8').replaceAll('\r\n', '\n'))
        throw new Error('COSE feature matrix is stale. Run npm run docs:features after npm test.');
} else {
    throw new Error('Expected --write or --check');
}
