// The scoped npm packages and Go modules are controlled by the project.
// Unclaimed names must be reviewed before installing their first release.
export const registries = {
    npm: { title: 'npm', impl: 'typescript', packages: ['@vanaheimr/metrological-cbor', '@vanaheimr/cose'], trusted: true },
    nuget: { title: 'NuGet', impl: 'csharp', packages: ['org.GraphDefined.Vanaheimr.MetrologicalCBOR', 'org.GraphDefined.Vanaheimr.COSE'] },
    pypi: { title: 'PyPI', impl: 'python', packages: ['metrological-cbor', 'vanaheimr-cose'] },
    crates: { title: 'crates.io', impl: 'rust', packages: ['metrological-cbor', 'vanaheimr-cose'] },
    go: { title: 'Go Modules', impl: 'go', packages: ['github.com/Vanaheimr/MetrologicalCBOR.GO', 'github.com/Vanaheimr/COSE.GO'], trusted: true },
};

export function latest(versions) {
    return versions.filter(v => /^v?\d+\.\d+\.\d+$/.test(v))
        .sort((a, b) => b.localeCompare(a, 'en', { numeric: true }))[0] ?? null;
}

export async function version(id, name, request = fetch) {
    const url = {
        npm: 'https://registry.npmjs.org/' + name.replace('/', '%2f') + '/latest',
        nuget: 'https://api.nuget.org/v3-flatcontainer/' + name.toLowerCase() + '/index.json',
        pypi: 'https://pypi.org/pypi/' + name + '/json',
        crates: 'https://crates.io/api/v1/crates/' + name,
        go: 'https://proxy.golang.org/' + name.replace(/[A-Z]/g, c => '!' + c.toLowerCase()) + '/@v/list',
    }[id];
    const response = await request(url, {
        headers: { 'User-Agent': 'MCBORConformanceTests (github.com/Vanaheimr/MCBORConformanceTests)' },
        signal: AbortSignal.timeout(20000),
    });
    if (response.status === 404) return null;
    if (!response.ok) throw new Error(name + ' lookup failed (HTTP ' + response.status + ')');
    if (id === 'go') return latest((await response.text()).trim().split(/\s+/));
    const data = await response.json();
    if (id === 'nuget') return latest(data.versions);
    const value = id === 'npm' ? data.version : id === 'pypi' ? data.info.version : data.crate.max_stable_version;
    if (value === null) return null;
    if (typeof value !== 'string' || !/^\d+\.\d+\.\d+$/.test(value)) throw new Error('Unsupported release version for ' + name);
    return value;
}

export function availability(registry, versions) {
    if (versions.every(v => !v)) return 'unpublished';
    if (versions.some(v => !v)) return 'incomplete';
    return registry.trusted ? 'ready' : 'review';
}

export function releaseBadge(id, row, sha) {
    const status = row?.status ?? 'not tested';
    const pair = row?.versions?.some(Boolean) ? row.versions.map(v => v ?? '—').join(' / ') : null;
    const message = [pair,
        status === 'pass' ? row.pass + '/' + row.total : status, sha?.slice(0, 7)].filter(Boolean).join(' · ');
    const color = { pass: 'brightgreen', fail: 'red', error: 'red', incomplete: 'orange', review: 'orange' }[status];
    return { schemaVersion: 1, label: registries[id].title, color: color ?? 'lightgrey', message };
}
