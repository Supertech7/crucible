// selftest.js — exercise DaemonClient + Backend against mock_rpc.js.
// Run:  node selftest.js        (from the vscode/ directory)
// No vscode API or npm deps required.

'use strict';
const path = require('path');
const cp = require('child_process');
const { DaemonClient, Backend, cliArgs, extractDisasm, parseCollabInfo,
        parseReops, describeOp, sidecarPathFor, findFunction, formatEmulateRun,
        parseAddrNum, findFuncByRef, lookupFromInventory } = require('./extension.js');

const MOCK = path.join(__dirname, 'mock_rpc.js');
let failures = 0;

function check(name, cond, extra) {
    if (cond) { console.log(`  ok   ${name}`); }
    else { failures++; console.log(`  FAIL ${name}${extra ? ' — ' + extra : ''}`); }
}

function runProcess(cmd, args, timeoutMs) {
    return new Promise((resolve, reject) => {
        cp.execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024, windowsHide: true },
            (err, stdout, stderr) => {
                if (err) { err.stdout = stdout; err.stderr = stderr; reject(err); }
                else resolve(stdout);
            });
    });
}

// cliRunner that invokes the mock in CLI mode: node mock_rpc.js <args>
const cliRunner = (args, t) => runProcess(process.execPath, [MOCK, ...args], t);

function makeBackend(extra) {
    return new Backend(Object.assign({
        resolveExe: async () => 'mock-riscv-decomp',
        cliRunner,
        getOverrides: () => ({ renames: { old: 'new' }, types: { add: 'int(void)' } }),
        rpcTimeoutMs: () => 2000,
        cliTimeoutMs: () => 5000,
        log: () => {},
        onError: () => {}
    }, extra || {}));
}

async function expectThrow(name, fn, code) {
    try {
        await fn();
        check(name, false, 'expected throw');
    } catch (e) {
        check(name, e.code === code, `got code=${e.code} msg=${e.message}`);
    }
}

async function main() {
    console.log('== DaemonClient: spawn + request/response ==');
    {
        const d = new DaemonClient({
            resolveExe: async () => 'x',
            spawnSpec: { command: process.execPath, args: [MOCK, '--rpc'] },
            timeoutMs: 2000,
            log: () => {}
        });
        check('ensure() starts daemon', await d.ensure() === true);
        const r = await d.request('ping', {});
        check('ping -> pong', r && r.pong === true);
        const inv = await d.request('inventory', { elf: 'a.elf' });
        check('inventory returns functions', Array.isArray(inv.functions) && inv.functions.length === 3);
        const dec = await d.request('decompile', { elf: 'a.elf', func: 'main' });
        check('decompile returns text', typeof dec === 'string' && dec.includes('main'));
        await expectThrow('slow method times out', () => d.request('slow', {}, 200), 'TIMEOUT');
        await expectThrow('unknown method -> RPC_ERROR', () => d.request('bogus', {}), 'RPC_ERROR');
        d.kill();
        await expectThrow('request after kill -> UNAVAILABLE', () => d.request('ping', {}), 'UNAVAILABLE');
    }

    console.log('== Backend: daemon path ==');
    {
        const b = makeBackend({ spawnSpec: { command: process.execPath, args: [MOCK, '--rpc'] } });
        const inv = await b.call('inventory', { elf: 'x.elf' });
        check('inventory via daemon', inv && inv.functions && inv.functions[0].name === 'add');
        const dec = await b.call('decompile', { elf: 'x.elf', func: 'helper' });
        check('decompile via daemon', typeof dec === 'string' && dec.includes('helper'));
        const dsm = await b.call('disasm', { elf: 'x.elf', func: 'add' });
        check('disasm via daemon extracts DISASM block', dsm.includes('DISASM add') && !dsm.includes('uint32_t add('));
        const callers = await b.call('callers', { elf: 'x.elf', func: 'add' });
        check('callers via daemon', callers.includes('main'));
        const emu = await b.call('emulate', { elf: 'x.elf', func: 'add', args: ['1'] });
        check('emulate via daemon', String(emu).includes('42'));
        const rn = await b.call('rename', { elf: 'x.elf', old: 'a', new: 'b' });
        check('rename via daemon ok', rn && rn.ok === true);
        check('transport reported as daemon', b.lastTransport === 'daemon');
        b.daemon.kill();
    }

    console.log('== Backend: CLI fallback path ==');
    {
        const b = makeBackend(); // no spawnSpec; resolveExe returns non-null,
        // ensure() will try --help via runProcess(exe=['mock-riscv-decomp'])
        // which fails -> still attempts spawn of 'mock-riscv-decomp' -> fails.
        // To exercise pure CLI deterministically, force cli state:
        b.daemon.state = 'cli';
        const inv = await b.call('inventory', { elf: 'x.elf' });
        check('inventory via CLI', inv && inv.functions && inv.functions.length === 3);
        const dec = await b.call('decompile', { elf: 'x.elf', func: 'main', withCallees: true });
        check('decompile via CLI', typeof dec === 'string' && dec.includes('main'));
        const dsm = await b.call('disasm', { elf: 'x.elf', func: 'add' });
        check('disasm via CLI strips pseudo-C', dsm.includes('DISASM add') && !dsm.includes('uint32_t add('));
        const callers = await b.call('callers', { elf: 'x.elf', func: 'add' });
        check('callers via CLI', callers.includes('main'));
        const emu = await b.call('emulate', { elf: 'x.elf', func: 'add', args: [] });
        check('emulate via CLI', String(emu).includes('42'));
        // lookup/locate resolve client-side from --json inventory (CLI
        // path has no file/line — those are daemon-only DWARF fields).
        const lk = await b.call('lookup', { elf: 'x.elf', name: 'add' });
        check('lookup via CLI', lk && lk.name === 'add' && lk.addr === '0x1000' &&
            lk.size === 64, JSON.stringify(lk));
        const lks = await b.call('lookup', { elf: 'x.elf', name: 'hel' });
        check('lookup unique substring via CLI', lks && lks.name === 'helper',
            JSON.stringify(lks));
        const lc = await b.call('locate', { elf: 'x.elf', addr: '0x1050' });
        check('locate interior via CLI', lc && lc.name === 'main' &&
            lc.offset === 0x1050 - 0x1040, JSON.stringify(lc));
        await expectThrow('lookup bogus via CLI', () =>
            b.call('lookup', { elf: 'x.elf', name: 'nosuchfunc' }), undefined);
        check('transport reported as cli', b.lastTransport === 'cli');
    }

    console.log('== Backend: daemon death -> CLI fallback ==');
    {
        const b = makeBackend({ spawnSpec: { command: process.execPath, args: [MOCK, '--rpc'] } });
        await b.call('inventory', { elf: 'x.elf' });
        b.daemon.kill(); // pending none; state stays 'daemon' w/ failures=0
        // next call: ensure() sees child==null, failures<3 -> respawns mock
        const inv2 = await b.call('inventory', { elf: 'x.elf' });
        check('respawn after kill works', inv2 && inv2.functions && inv2.functions.length === 3);
        b.daemon.state = 'cli';
        const inv3 = await b.call('inventory', { elf: 'x.elf' });
        check('cli fallback after state=cli', inv3 && inv3.functions && inv3.functions.length === 3);
        b.daemon.kill();
    }

    console.log('== helpers ==');
    {
        const args = cliArgs('decompile', { elf: 'e.elf', func: 'f', withCallees: true },
            { renames: { a: 'b' }, types: { f: 'void()' } });
        check('cliArgs decompose+overrides',
            args.includes('--rename') && args.includes('a=b') && args.includes('--type') &&
            args.includes('f=void()') && args.includes('--with-callees') && args.includes('--func') &&
            args[args.length - 1] === 'e.elf');
        const dsm = extractDisasm(disasmLike());
        check('extractDisasm cuts pseudo-C', dsm.includes('DISASM') && !dsm.includes('uint32_t'));
        const ci = parseCollabInfo(
            're-collab: /w/x.reproj\n' +
            '  sidecar:    /w/x.reops\n' +
            '  ops:        7\n' +
            '  live:       6\n' +
            '  conflicted: 1\n' +
            '  maxSeq:     9\n');
        check('parseCollabInfo counts', ci.ops === 7 && ci.live === 6 &&
            ci.conflicted === 1 && ci.maxSeq === 9 && ci.sidecar === '/w/x.reops');
        const ciEmpty = parseCollabInfo('garbage\n');
        check('parseCollabInfo tolerates junk', ciEmpty.ops === null && ciEmpty.conflicted === null);
        // .reops sidecar parsing (src/collab.cpp operationToJson shape)
        check('sidecarPathFor .reproj',
            sidecarPathFor('/w/x.reproj') === '/w/x.reops');
        check('sidecarPathFor non-.reproj',
            sidecarPathFor('/w/x.db') === '/w/x.db.reops');
        const reops = parseReops(
            '{"v":1,"opId":"a","author":"me","seq":1,"kind":"renameFunction",' +
            '"addr":"0x1000","str":"new_name","ts":5}\n' +
            '{"v":1,"opId":"b","author":"you","seq":2,"kind":"setType",' +
            '"addr":"0x2000","target":"0x2000","str":"int(void)","conflicted":true}\n' +
            '\nnot json\n' +
            '[1,2,3]\n');
        check('parseReops op count', reops.ops.length === 2);
        check('parseReops bad lines', reops.badLines === 2);
        check('parseReops fields',
            reops.ops[0].kind === 'renameFunction' && reops.ops[0].seq === 1 &&
            reops.ops[0].str === 'new_name' && !reops.ops[0].conflicted);
        check('parseReops conflicted',
            reops.ops[1].conflicted === true && reops.ops[1].author === 'you');
        const desc = describeOp(reops.ops[1]);
        check('describeOp summary',
            desc.includes('#2') && desc.includes('setType') &&
            desc.includes('0x2000') && desc.includes('conflicted') &&
            desc.includes('by you'));
        const reopsEmpty = parseReops('');
        check('parseReops empty', reopsEmpty.ops.length === 0 && reopsEmpty.badLines === 0);
        // findFunction: exact > unique-substring > ambiguous > no match
        const elfList = ['a.elf', 'b.elf'];
        const binMap = new Map([
            ['a.elf', { functions: [
                { name: 'add', addr: '0x1000', size: 4 },
                { name: 'main', addr: '0x1040', size: 8 },
                { name: 'addr_helper', addr: '0x10c0', size: 4 }] }],
            ['b.elf', { functions: [
                { name: 'sub', addr: '0x2000', size: 4 },
                { name: 'domain', addr: '0x2040', size: 8 }] }]
        ]);
        const fx = findFunction('add', elfList, binMap);
        check('findFunction exact', fx.sel && fx.sel.elf === 'a.elf' && fx.sel.name === 'add');
        const fs = findFunction('addr', elfList, binMap);
        check('findFunction unique substring', fs.sel && fs.sel.name === 'addr_helper');
        const fd = findFunction('in', elfList, binMap);
        check('findFunction ambiguous', fd.ambiguous === 2, JSON.stringify(fd));
        const fn = findFunction('nosuch', elfList, binMap);
        check('findFunction no match', fn === null);
        // findFunction tolerates plain-object maps too
        const fo = findFunction('sub', elfList, Object.fromEntries(binMap));
        check('findFunction plain-object map', fo.sel && fo.sel.elf === 'b.elf');
        // lookup/locate pure helpers (CLI-transport fallback resolvers)
        check('parseAddrNum hex', parseAddrNum('0x1040') === 0x1040);
        check('parseAddrNum dec', parseAddrNum('4096') === 4096);
        check('parseAddrNum junk', isNaN(parseAddrNum('main')));
        const invObj = { entry: '0x1000', functions: [
            { name: 'add', addr: '0x1000', size: 64 },
            { name: 'main', addr: '0x1040', size: 128 }] };
        const lu = lookupFromInventory(invObj, 'lookup', { name: 'add' });
        check('lookupFromInventory lookup', lu && lu.name === 'add' &&
            lu.addr === '0x1000' && lu.size === 64);
        const luA = lookupFromInventory(invObj, 'lookup', { name: '0x1050' });
        check('lookupFromInventory addr->container', luA && luA.name === 'main');
        const lo = lookupFromInventory(invObj, 'locate', { addr: '0x1050' });
        check('lookupFromInventory locate', lo && lo.name === 'main' &&
            lo.offset === 16 && lo.addr === '0x1040');
        check('lookupFromInventory miss',
            lookupFromInventory(invObj, 'lookup', { name: 'zzz' }) === null &&
            lookupFromInventory(invObj, 'locate', { addr: '0x1' }) === null);
        check('findFuncByRef ambiguous', findFuncByRef(invObj.functions, 'a') === null);
        check('formatEmulateRun with args',
            formatEmulateRun('add', ['1', '2'], '3\n') === 'add(1, 2) => 3');
        check('formatEmulateRun no args',
            formatEmulateRun('main', [], 'done') === 'main((no args)) => done');
    }

    console.log(failures === 0 ? '\nALL TESTS PASSED' : `\n${failures} TEST(S) FAILED`);
    process.exit(failures === 0 ? 0 : 1);
}

function disasmLike() {
    return 'DISASM add @ 0x1000 (64 bytes, 2 blocks)\n' +
        '  block 0 [0x1000..0x1010]\n    1000: addi sp,sp,-16\n\n' +
        '/* add @ 0x1000 */\nuint32_t add(uint32_t a) { return a; }\n';
}

main().catch((e) => { console.error('selftest crashed:', e); process.exit(2); });
