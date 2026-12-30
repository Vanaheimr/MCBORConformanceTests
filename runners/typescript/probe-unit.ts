import {
    decodeMetrologicalValue, formatMetrologicalValue, McborError, UnitError, UnitRegistry,
} from '../../libs/MetrologicalCBOR.TS/src/index.js';

const id = Number(process.argv[2]);
const bytes = Buffer.from(process.argv[3], 'hex');
let registry = UnitRegistry.standard;

function readUnit() {
    let value;
    try {
        value = decodeMetrologicalValue(bytes, { registry });
    } catch (error) {
        if (error instanceof McborError) return null;
        throw error;
    }
    return formatMetrologicalValue(value, { registry });
}

const before = readUnit();
let registered = false;
try {
    registry = registry.withPrivateUnits({ id, name: 'pulse', symbol: 'pulse' });
    registered = true;
} catch (error) {
    if (!(error instanceof UnitError)) throw error;
}
console.log(JSON.stringify({ before, registered, after: readUnit() }));
