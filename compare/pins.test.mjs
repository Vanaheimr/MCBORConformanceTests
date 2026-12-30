import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkPins } from './pins.mjs';

const parent = 'libs/COSE.NET';
const direct = 'libs/MetrologicalCBOR.NET';
const nested = parent + '/' + direct;
const checkout = path => path === parent ? 'cose' : 'codec';
function pin(directory, revision, path) {
    if (directory === '.') {
        assert.equal(revision, 'HEAD');
        return checkout(path);
    }
    assert.deepEqual([directory, revision, path], [parent, 'cose', direct]);
    return 'codec';
}

test('matching pins and checkouts pass', () => {
    assert.equal(checkPins(pin, checkout), 'codec');
});

test('matching working trees cannot conceal a stale nested gitlink', () => {
    assert.throws(() => checkPins((dir, rev, path) => dir === parent ? 'old' : pin(dir, rev, path), checkout),
        /pins codec.*pins old/);
});

for (const drift of [parent, direct, nested]) {
    test('reject checkout drift at ' + drift, () => {
        assert.throws(() => checkPins(pin, path => path === drift ? 'stale' : checkout(path)), /is at stale/);
    });
}
