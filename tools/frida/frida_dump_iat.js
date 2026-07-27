/*
 * Runtime import-table dumper for ios_runtime.
 *
 * Usage:
 *   frida -U -f <bundle-id> -l frida_dump_iat.js --no-pause
 *
 * The script waits for ios_runtime, resolves every pointer in __got and also
 * decodes each 12-byte ARM64 import stub to associate stub -> GOT -> symbol.
 * Copy the JSON object printed after "IAT_DUMP=" to a file and load it with
 * ida_import_iat_dump.py.
 */

'use strict';

const MODULE_NAME = 'ios_runtime';
const GOT_OFFSET = 0x134000;
const GOT_SIZE = 0x5e0;
const STUBS_OFFSET = 0x124998;
const STUBS_SIZE = 0x78c;
const STUB_SIZE = 12;

function signedBits(value, width) {
    const sign = 1 << (width - 1);
    return (value & sign) ? value - (1 << width) : value;
}

function decodeStubGot(stub) {
    const adrp = stub.readU32();
    const ldr = stub.add(4).readU32();

    // ADRP X16, page
    if ((adrp & 0x9f00001f) !== 0x90000010)
        return null;
    // LDR X16, [X16, #imm12 * 8]
    if ((ldr & 0xffc003ff) !== 0xf9400210)
        return null;

    const immlo = (adrp >>> 29) & 0x3;
    const immhi = (adrp >>> 5) & 0x7ffff;
    const pageDelta = signedBits((immhi << 2) | immlo, 21) * 0x1000;
    const page = stub.and(ptr('0xfffffffffffff000')).add(pageDelta);
    const ldrOffset = ((ldr >>> 10) & 0xfff) * 8;
    return page.add(ldrOffset);
}

function symbolFor(address) {
    if (address.isNull())
        return { name: null, module: null, address: address.toString() };

    const debug = DebugSymbol.fromAddress(address);
    let name = debug && debug.name ? debug.name : null;
    let moduleName = debug && debug.moduleName ? debug.moduleName : null;

    if (!moduleName) {
        const owner = Process.findModuleByAddress(address);
        moduleName = owner ? owner.name : null;
    }

    return {
        name: name,
        module: moduleName,
        address: address.toString()
    };
}

function dump(module) {
    const base = module.base;
    const gotBase = base.add(GOT_OFFSET);
    const stubBase = base.add(STUBS_OFFSET);
    const gotRows = [];
    const gotByAddress = {};

    for (let offset = 0; offset < GOT_SIZE; offset += Process.pointerSize) {
        const slot = gotBase.add(offset);
        const target = slot.readPointer();
        const symbol = symbolFor(target);
        const row = {
            gotOffset: GOT_OFFSET + offset,
            slot: slot.toString(),
            target: symbol.address,
            name: symbol.name,
            module: symbol.module
        };
        gotRows.push(row);
        gotByAddress[slot.toString()] = row;
    }

    const stubs = [];
    for (let offset = 0; offset < STUBS_SIZE; offset += STUB_SIZE) {
        const stub = stubBase.add(offset);
        const got = decodeStubGot(stub);
        const row = {
            stubOffset: STUBS_OFFSET + offset,
            stub: stub.toString(),
            gotOffset: null,
            target: null,
            name: null,
            module: null
        };
        if (got !== null) {
            row.gotOffset = got.sub(base).toUInt32();
            const known = gotByAddress[got.toString()];
            if (known) {
                row.target = known.target;
                row.name = known.name;
                row.module = known.module;
            } else {
                const target = got.readPointer();
                const symbol = symbolFor(target);
                row.target = symbol.address;
                row.name = symbol.name;
                row.module = symbol.module;
            }
        }
        stubs.push(row);
    }

    const report = {
        schema: 'ios_runtime_iat_v1',
        module: module.name,
        path: module.path,
        base: base.toString(),
        gotOffset: GOT_OFFSET,
        gotSize: GOT_SIZE,
        stubsOffset: STUBS_OFFSET,
        stubsSize: STUBS_SIZE,
        stubs: stubs,
        got: gotRows
    };

    console.log('IAT_DUMP=' + JSON.stringify(report));
}

function resolvedGotCount(module) {
    const gotBase = module.base.add(GOT_OFFSET);
    let count = 0;
    for (let offset = 0; offset < GOT_SIZE; offset += Process.pointerSize) {
        try {
            if (!gotBase.add(offset).readPointer().isNull())
                count++;
        } catch (_) {
            // The section may not be readable during the earliest loader stage.
        }
    }
    return count;
}

function waitForRuntimeInitialization(module, attempts) {
    const resolved = resolvedGotCount(module);
    if (resolved >= 20 || attempts >= 200) {
        console.log('[+] dumping GOT after ' + resolved + ' non-null entries');
        dump(module);
        return;
    }
    setTimeout(() => waitForRuntimeInitialization(module, attempts + 1), 50);
}

function waitForModule() {
    const module = Process.findModuleByName(MODULE_NAME);
    if (module) {
        waitForRuntimeInitialization(module, 0);
        return;
    }
    setTimeout(waitForModule, 100);
}

setImmediate(waitForModule);
