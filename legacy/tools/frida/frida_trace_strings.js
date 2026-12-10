/*
 * Trace the real runtime input/output of ios_runtime::decode_string_stage1
 * (IDA address 0x1104CC). This avoids guessing the pre-transform applied to
 * writable __DATA0,__content0.
 *
 * Usage:
 *   frida -U -f <bundle-id> -l frida_trace_strings.js --no-pause
 *
 * Every completed decode is printed as one line prefixed with STRING_DUMP=.
 */

'use strict';

const MODULE_NAME = 'ios_runtime';
const DECODER_OFFSET = 0x1104cc;
const MAX_CAPTURE = 4096;

function bytesToHex(buffer) {
    if (buffer === null)
        return null;
    return Array.prototype.map.call(
        new Uint8Array(buffer),
        value => ('0' + value.toString(16)).slice(-2)
    ).join('');
}

function printableText(pointer, length) {
    try {
        const data = pointer.readByteArray(length);
        const bytes = new Uint8Array(data);
        let printable = 0;
        for (let i = 0; i < bytes.length; i++) {
            const value = bytes[i];
            if ((value >= 0x20 && value <= 0x7e) || value === 9 || value === 10 || value === 13)
                printable++;
        }
        if (bytes.length === 0 || printable / bytes.length < 0.85)
            return null;
        return pointer.readUtf8String(length);
    } catch (_) {
        return null;
    }
}

function install(module) {
    const decoder = module.base.add(DECODER_OFFSET);
    Interceptor.attach(decoder, {
        onEnter(args) {
            this.input = args[0];
            this.output = args[1];
            this.length = args[2].toUInt32();
            this.captureLength = Math.min(this.length, MAX_CAPTURE);
            try {
                this.inputBefore = this.input.readByteArray(this.captureLength + 8);
            } catch (_) {
                this.inputBefore = null;
            }
        },
        onLeave(retval) {
            let outputBytes = null;
            try {
                outputBytes = this.output.readByteArray(this.captureLength);
            } catch (_) {
                // Keep the event; the pointer itself is still useful.
            }
            const row = {
                moduleBase: module.base.toString(),
                caller: this.returnAddress.sub(module.base).toString(),
                input: this.input.toString(),
                inputOffset: this.input.sub(module.base).toString(),
                output: this.output.toString(),
                returned: retval.toString(),
                length: this.length,
                truncated: this.length > this.captureLength,
                inputHex: bytesToHex(this.inputBefore),
                outputHex: bytesToHex(outputBytes),
                text: printableText(this.output, this.captureLength)
            };
            console.log('STRING_DUMP=' + JSON.stringify(row));
        }
    });
    console.log('[+] decode_string_stage1 hook installed at ' + decoder);
}

function waitForModule() {
    const module = Process.findModuleByName(MODULE_NAME);
    if (module) {
        install(module);
        return;
    }
    setTimeout(waitForModule, 100);
}

setImmediate(waitForModule);
