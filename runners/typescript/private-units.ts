import assert from 'node:assert/strict';
import { UnitRegistry } from '../../libs/MetrologicalCBOR.TS/src/index.js';
import { jsonToMcbor, mcborToJson } from '../../libs/MetrologicalCBOR.TS/src/json/index.js';

for (const [id, symbol] of [[32768, 'pulse'], [65535, 'tick']] as const) {
    const unit = { id, symbol, name: symbol };
    const registry = UnitRegistry.standard.withPrivateUnits(unit);
    assert.throws(() => registry.withPrivateUnits(unit));
    const bytes = jsonToMcbor('5 ' + symbol, { registry, readings: 'auto' });
    assert.throws(() => mcborToJson(bytes));
    assert.equal(mcborToJson(bytes, { registry }), '5 ' + symbol);
    console.log(Buffer.from(bytes).toString('hex').toUpperCase());
}
