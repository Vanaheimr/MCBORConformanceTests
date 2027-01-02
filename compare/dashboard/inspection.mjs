// Pair fields by wire order. A shorter encoding may move an unchanged field.
export function difference(left, right) {
    const common = Math.min(left.length, right.length);
    let first = 0, tail = 0;
    while (first < common && left.slice(first, first + 2) === right.slice(first, first + 2)) first += 2;
    if (first === left.length && first === right.length) return null;
    while (tail < common - first && left.slice(left.length - tail - 2, left.length - tail) ===
        right.slice(right.length - tail - 2, right.length - tail)) tail += 2;
    return { offset: first / 2, left: (left.length - first - tail) / 2, right: (right.length - first - tail) / 2 };
}

export function sources(examples) {
    const items = examples.flatMap(example => (example.labels ?? [example.label]).map(label => ({ label, example })));
    // Keep references together even when they share bytes with a reader.
    return items.sort((a, b) => Number(!/^(Input|Expected)/.test(a.label)) - Number(!/^(Input|Expected)/.test(b.label)));
}

const wire = (example, item) => example.hex.slice(2 * item.start, 2 * (item.start + item.length));
const size = n => n + (n === 1 ? ' byte' : ' bytes');

export function inspection(left, right, esc) {
    const a = left.example, b = right?.example;
    const diff = b && difference(a.hex, b.hex);
    const header = diff ? 'First difference at byte ' + diff.offset + ' · ' + size(a.hex.length / 2) +
        ' vs ' + size(b.hex.length / 2) : (b ? 'Identical bytes · ' : '') + size(a.hex.length / 2);
    function hexLine(source, length) {
        const { hex, error } = source.example;
        const code = (start, stop) => esc(hex.slice(start * 2, stop * 2).match(/../g)?.join(' ') ?? '');
        const bytes = diff ? code(0, diff.offset) + ' <mark>' +
            (length ? code(diff.offset, diff.offset + length) : '∅') + '</mark> ' +
            code(diff.offset + length, hex.length / 2) : code(0, hex.length / 2);
        return '<div><strong>' + esc(source.label) + '</strong> · Hex<code tabindex="0">' + bytes + '</code>' +
            (error ? '<p class="warning">' + esc(error) + '</p>' : '') + '</div>';
    }
    function cell(example, item, changed) {
        if (!item) return '<span class="wire-cell">—</span>';
        const bytes = wire(example, item);
        return '<span class="wire-cell"><span>' + (changed ? '<b title="Different bytes">≠ </b>' : '') +
            '<b>' + esc(item.role) + '</b> ' + esc(item.text) +
            '</span><small>@' + item.start + ' · ' + item.length + ' B</small><code>' +
            esc(bytes.slice(0, 24).match(/../g).join(' ')) + (bytes.length > 24 ? '…' : '') + '</code></span>';
    }
    function pair(x, y, depth = 0) {
        const changed = b && (!x || !y || wire(a, x) !== wire(b, y));
        const count = Math.max(x?.children.length ?? 0, y?.children.length ?? 0);
        const row = '<span class="wire-pair' + (changed ? ' different' : '') + '">' +
            cell(a, x, changed) + (b ? cell(b, y) : '') + '</span>';
        if (!count) return '<div class="wire-leaf">' + row + '</div>';
        const open = depth < 2 || (changed && depth < 5);
        let body = '';
        for (let i = 0; i < count; i++) body += pair(x?.children[i], y?.children[i], depth + 1);
        return '<details' + (open ? ' open' : '') + '><summary>' + row + '</summary>' + body + '</details>';
    }
    return '<div class="bar"><h3>CBOR structure</h3><span role="status">' + header + '</span></div>' +
        '<div class="wire-hex">' + hexLine(left, diff?.left) + (b ? hexLine(right, diff?.right) : '') + '</div>' +
        (diff ? '<p>Highlights span the first through last differing bytes. ∅ marks an empty span.</p>' : '') +
        (a.root || b?.root ? '<div class="bar"><p>@ = offset from zero · B = encoded length in bytes' +
            (b ? ' · Paired in wire order' : '') + '</p><button id="tree-toggle">Expand all</button></div>' +
            '<div class="wire-tree" tabindex="0">' + pair(a.root, b?.root) + '</div>' : '');
}
