// mock_rpc.js — test double for `riscv-decomp` used by selftest.js.
//
//   node mock_rpc.js --rpc      emulate the (future) --rpc stdio daemon:
//                               newline-delimited JSON {id,method,params}
//                               -> {id,result} / {id,error:{message}}
//   node mock_rpc.js --help     print help text containing --rpc
//   node mock_rpc.js <cli args> emulate the per-invocation CLI flags the
//                               extension uses (--json/--func/--dump-disasm/
//                               --xrefs/--list-callers/--list-callees/
//                               --emulate/--rename/--type/--with-callees)

'use strict';
const readline = require('readline');

const FUNCTIONS = [
    { name: 'add', addr: '0x1000', size: 64 },
    { name: 'main', addr: '0x1040', size: 128 },
    { name: 'helper', addr: '0x10c0', size: 32 },
];

function findFunc(name) {
    return FUNCTIONS.find((f) => f.name === name) ||
        FUNCTIONS.find((f) => f.name.includes(name)) || FUNCTIONS[0];
}

function pseudoC(name) {
    return `/* ${name} @ mock */\n// mock pseudo-C for ${name}\nuint32_t ${name}(uint32_t a0, uint32_t a1) {\n    // call helper\n    return helper(a0) + a1;\n}\n`;
}

function disasm(name) {
    const f = findFunc(name);
    return `DISASM ${f.name} @ ${f.addr} (64 bytes, 2 blocks)\n` +
        `  block 0 [${f.addr}..0x1010]\n` +
        `    1000: addi sp,sp,-16\n` +
        `    1004: jal ra, helper\n` +
        `  block 1 [0x1010..0x1040]\n` +
        `    1010: ret\n` +
        `\n` + pseudoC(f.name);
}

function handleRpc(method, params) {
    const func = (params && params.func) || 'add';
    const elf = (params && params.elf) || 'mock.elf';
    switch (method) {
        case 'ping': return { pong: true };
        case 'slow': return new Promise((res) => setTimeout(() => res('late'), 1500));
        case 'inventory':
            return { entry: '0x1000', elf, functions: FUNCTIONS.map((f) => ({ ...f })) };
        case 'decompile':
            return pseudoC(func) + `// elf=${elf}\n`;
        case 'disasm':
            return disasm(func);
        case 'xrefs':
            return `${func} @ mock.elf: (no data refs)\n`;
        case 'callers':
            return `main @ 0x1040\nhelper @ 0x10c0\n`;
        case 'callees':
            return `helper @ 0x10c0\n`;
        case 'emulate':
            return '42';
        case 'rename':
        case 'setType':
            return { ok: true, method, params };
        case 'boom':
            return Promise.reject(new Error('mock rpc error: boom'));
        default:
            return Promise.reject(new Error(`mock: unknown method ${method}`));
    }
}

function runDaemon() {
    const rl = readline.createInterface({ input: process.stdin });
    rl.on('line', (line) => {
        line = line.trim();
        if (!line) return;
        let msg;
        try { msg = JSON.parse(line); } catch (_) {
            process.stdout.write(JSON.stringify({ id: null, error: { message: 'parse error' } }) + '\n');
            return;
        }
        const reply = (result) => process.stdout.write(JSON.stringify({ id: msg.id, result }) + '\n');
        const fail = (e) => process.stdout.write(JSON.stringify({ id: msg.id, error: { message: String(e && e.message || e) } }) + '\n');
        Promise.resolve()
            .then(() => handleRpc(msg.method, msg.params))
            .then(reply, fail);
    });
}

function cliMain(argv) {
    const has = (f) => argv.includes(f);
    const val = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
    const func = val('--func') || 'add';
    if (has('--json')) {
        process.stdout.write(JSON.stringify({ entry: '0x1000', functions: FUNCTIONS }) + '\n');
        return 0;
    }
    if (has('--list-callers')) { process.stdout.write(`main @ 0x1040\n`); return 0; }
    if (has('--list-callees')) { process.stdout.write(`helper @ 0x10c0\n`); return 0; }
    if (has('--xrefs')) { process.stdout.write(`${func} @ mock.elf: (no data refs)\n`); return 0; }
    if (has('--emulate')) { process.stdout.write('42\n'); return 0; }
    if (has('--dump-disasm')) { process.stdout.write(disasm(func)); return 0; }
    if (has('--func')) { process.stdout.write(pseudoC(func)); return 0; }
    process.stdout.write('// mock riscv-decomp: no action\n');
    return 0;
}

function main() {
    const argv = process.argv.slice(2);
    if (argv.includes('--rpc')) return runDaemon();
    if (argv.includes('--help') || argv.includes('-h')) {
        process.stdout.write(
            'riscv-decomp mock\n' +
            '  --rpc             run as rpc daemon (mock)\n' +
            '  --json ELF       function inventory\n' +
            '  --func NAME ELF  decompile\n' +
            '  --dump-disasm    with --func: disassembly + pseudo-C\n');
        return;
    }
    process.exitCode = cliMain(argv);
}

main();
