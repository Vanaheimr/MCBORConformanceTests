// Run each test file directly in a fresh Node process. Only failed
// assertions count as kills. A broken import or test crash invalidates a run.
export default async function* reporter(events) {
    for await (const { type, data } of events) {
        if (type !== 'test:pass' && type !== 'test:fail') continue;
        const error = data.details?.error;
        const result = type === 'test:pass' ? 'pass'
            : error?.cause?.code === 'ERR_ASSERTION' ? 'assertion' : 'error';
        yield JSON.stringify({ name: data.name, result, detail: error?.message }) + '\n';
    }
}
