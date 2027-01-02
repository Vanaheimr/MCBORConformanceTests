import { decodeFirst, diagnostic } from '@vanaheimr/metrological-cbor';

// Build display metadata from the original wire slices. Re-encoding a decoded
// value would lose the width, key order and offsets we want to compare.
const envelopes = new Map([
    [16, ['COSE_Encrypt0', 'Protected', 'Unprotected', 'Ciphertext']],
    [17, ['COSE_Mac0', 'Protected', 'Unprotected', 'Payload', 'MAC']],
    [18, ['COSE_Sign1', 'Protected', 'Unprotected', 'Payload', 'Signature']],
    [96, ['COSE_Encrypt', 'Protected', 'Unprotected', 'Ciphertext', 'Recipients']],
    [97, ['COSE_Mac', 'Protected', 'Unprotected', 'Payload', 'MAC', 'Recipients']],
    [98, ['COSE_Sign', 'Protected', 'Unprotected', 'Payload', 'Signatures']],
]);
const fields = new Map([
    ['Signatures', ['Signer', 'Protected', 'Unprotected', 'Signature']],
    ['Countersignature', ['Countersigner', 'Protected', 'Unprotected', 'Signature']],
    ['Recipients', ['Recipient', 'Protected', 'Unprotected', 'Ciphertext', 'Recipients']],
]);
const headers = new Map([
    [1, 'Algorithm'], [2, 'Critical'], [3, 'Content type'], [4, 'Key ID'],
    [5, 'IV'], [6, 'Partial IV'], [11, 'Countersignature'], [12, 'Countersignature0'],
    [33, 'Certificate chain'], [34, 'Certificate thumbprint'],
]);
const limits = { maxDepth: 32, maxItems: 2048 };
const short = value => value.length > 72 ? value.slice(0, 69) + '…' : value;

export function structure(bytes, parser) {
    if (bytes.length > 131072) return { error: 'Structure exceeds the display limit' };
    let remaining = limits.maxItems;
    function read(start, end, depth, role, layout) {
        if (depth > limits.maxDepth || --remaining < 0) throw new RangeError('Display limit');
        const { value, bytesRead } = decodeFirst(bytes.subarray(start, end), { strict: false, limits });
        const stop = start + bytesRead;
        const major = bytes[start] >> 5;
        const info = bytes[start] & 31;
        const indefinite = info === 31;
        const header = info < 24 || indefinite ? 1 : 1 + 2 ** (info - 24);
        const body = start + header;
        const children = [];
        const node = { start, length: bytesRead, role, children };
        let cursor = body;
        function child(label, schema) {
            const item = read(cursor, stop, depth + 1, label, schema);
            children.push(item);
            cursor += item.length;
            return item;
        }
        if (major === 6) {
            // The decoder folds bignum tags into an integer. Retain the byte
            // string underneath the tag and show its original position.
            const tag = value.type === 'tag' ? value.tag : value.value < 0n ? 3n : 2n;
            const envelope = envelopes.get(Number(tag));
            const name = envelope?.[0] ?? ({ 24: 'Encoded CBOR', 44252: 'Metrological value' })[tag];
            node.text = 'Tag ' + tag + (name ? ' · ' + name : '');
            child(tag === 24n ? 'Embedded' : 'Value', envelope);
        } else if (value.type === 'array') {
            if (role === 'Countersignature' && value.items[0]?.type === 'bytes') layout = fields.get(role);
            node.text = (layout ? layout[0] + ' · ' : '') + 'Array (' + value.items.length + ')';
            for (let i = 0; i < value.items.length; i++)
                child(layout?.[i + 1] ?? '[' + i + ']', layout ? undefined : fields.get(role));
        } else if (value.type === 'map') {
            node.text = 'Map (' + value.entries.length + ')';
            for (const [i, [key]] of value.entries.entries()) {
                const headerName = ['Unprotected', 'Protected map'].includes(role) && key.type === 'int'
                    ? headers.get(Number(key.value)) : undefined;
                child('Key ' + i);
                child(headerName ?? 'Value ' + i);
            }
        } else if (indefinite) {
            node.text = value.type === 'bytes' ? 'Byte string' : 'Text';
            while (cursor < stop - 1) child('Chunk ' + children.length);
        } else if (value.type === 'bytes') {
            node.text = 'Byte string (' + value.value.length + ')';
            if (role === 'Protected' && !value.value.length) node.text += ' · Empty headers';
            if (value.value.length && ['Protected', 'Payload', 'Embedded'].includes(role)) {
                // A payload may be arbitrary binary. Only expand one complete
                // CBOR item. Never interpret ciphertext, MACs or signatures.
                const label = role === 'Protected' ? 'Protected map' : 'Embedded CBOR';
                try {
                    const inner = read(body, stop, depth + 1, label);
                    if (inner.length === value.value.length && (role !== 'Protected' || bytes[body] >> 5 === 5))
                        children.push(inner);
                } catch { /* Leave opaque bytes visible. */ }
                if (!children.length && role !== 'Payload') node.text += ' · Cannot expand';
            }
        } else {
            node.text = value.type + ' · ' + short(diagnostic(value));
        }
        if (indefinite) node.text += ' · Indefinite';
        return node;
    }
    try {
        const tag = { encrypt0: 16, mac0: 17, sign1: 18, encrypt: 96, mac: 97, sign: 98 }[parser];
        const root = read(0, bytes.length, 0, 'Root', envelopes.get(tag));
        return root.length === bytes.length ? { root } : { root, error: 'Trailing data at byte ' + root.length };
    } catch (error) {
        return { error: 'Structure unavailable · ' + (error.code ?? 'Display limit') +
            (Number.isInteger(error.offset) ? ' at byte ' + error.offset : '') };
    }
}
