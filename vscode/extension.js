// riscv-decomp VS Code extension.
//
// Phase 4.3: pluggable transport. All decompiler operations go through a
// Backend that prefers a persistent `riscv-decomp --rpc` stdio daemon
// (newline-delimited JSON: {id, method, params} -> {id, result|error}) and
// transparently falls back to per-invocation CLI calls when the daemon is
// unavailable (flag absent from --help, spawn failure, or repeated exits).
//
// Rename/type overrides are kept per-workspace in workspaceState and passed
// as --rename/--type on every CLI invocation; when riscvDecomp.dbFile points
// at a .reproj database the same edits are also pushed via --db-rename /
// --db-type.

let vscode = null;
try { vscode = require('vscode'); } catch (_) { /* plain-node selftest */ }
const cp = require('child_process');
const path = require('path');

const VIEW_ID = 'riscvDecomp.functions';
const TIMEOUT_FALLBACK = 120000;
const RPC_TIMEOUT_DEFAULT = 5000;
const MAX_DAEMON_FAILURES = 3;

let output = null;
let provider = null;
let exePath = null;
let elfFiles = [];
// elf fsPath -> { functions: [{name, addr, size}], overrides: {renames: {}, types: {}} }
const bins = new Map();
let lastCText = null;
// kind ('decompile'|'disasm'|'xrefs') -> { panel, elf, func }
const panels = {};
let lastSel = null; // { elf, name, func } most recent selection, for view sync
let backend = null;
let providerContext = null;

function log(msg) {
    const line = `[${new Date().toLocaleTimeString()}] ${msg}`;
    if (output) output.appendLine(line); else console.log(line);
}

// ---------- executable resolution ----------

async function resolveExe() {
    if (!vscode) return null;
    const cfg = vscode.workspace.getConfiguration('riscvDecomp').get('executable');
    if (cfg && cfg.trim()) return cfg.trim();
    if (exePath) return exePath;

    const roots = vscode.workspace.workspaceFolders || [];
    const candidates = [];
    for (const r of roots) {
        const base = r.uri.fsPath;
        candidates.push(
            path.join(base, 'build-msvc', 'riscv-decomp.exe'),
            path.join(base, 'build-msvc', 'riscv-decomp'),
            path.join(base, 'build', 'riscv-decomp.exe'),
            path.join(base, 'build', 'riscv-decomp'),
            path.join(base, 'riscv-decomp.exe'),
            path.join(base, 'riscv-decomp')
        );
    }
    const fs = require('fs');
    for (const c of candidates) {
        try { fs.accessSync(c, fs.constants.X_OK); exePath = c; return c; } catch (_) { /* keep looking */ }
    }
    // PATH fallback
    const isWin = process.platform === 'win32';
    try {
        const out = await runProcess(isWin ? 'where' : 'which', ['riscv-decomp'], 5000);
        const first = out.split(/\r?\n/).find((l) => l.trim());
        if (first) { exePath = first.trim(); return exePath; }
    } catch (_) { /* not on PATH */ }
    return null;
}

function runProcess(cmd, args, timeoutMs) {
    return new Promise((resolve, reject) => {
        cp.execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024, windowsHide: true },
            (err, stdout, stderr) => {
                if (err) {
                    err.stdout = stdout;
                    err.stderr = stderr;
                    reject(err);
                } else resolve(stdout);
            });
    });
}

function timeoutMs() {
    if (!vscode) return TIMEOUT_FALLBACK;
    return vscode.workspace.getConfiguration('riscvDecomp').get('timeoutMs') || TIMEOUT_FALLBACK;
}

function rpcTimeoutMs() {
    if (!vscode) return RPC_TIMEOUT_DEFAULT;
    return vscode.workspace.getConfiguration('riscvDecomp').get('rpcTimeoutMs') || RPC_TIMEOUT_DEFAULT;
}

function dbFilePath() {
    if (!vscode) return '';
    return (vscode.workspace.getConfiguration('riscvDecomp').get('dbFile') || '').trim();
}

// ---------- collaboration op-log (re-collab) ----------

// Parse `re-collab info DB` stdout:
//   re-collab: <db>
//     sidecar:    <path>
//     ops:        N
//     live:       N
//     conflicted: N
//     maxSeq:     N
// Pure function — exercised by selftest.js.
function parseCollabInfo(text) {
    const num = (k) => {
        const m = String(text).match(new RegExp(`${k}:\\s*(\\d+)`));
        return m ? parseInt(m[1], 10) : null;
    };
    const side = String(text).match(/sidecar:\s*(\S+)/);
    return {
        ops: num('ops'),
        live: num('live'),
        conflicted: num('conflicted'),
        maxSeq: num('maxSeq'),
        sidecar: side ? side[1] : ''
    };
}

let collabExePath = null;
let collabRefreshing = false;
let lastCollabInfo = null;

// Locate the re-collab binary: explicit riscvDecomp.collabExecutable first,
// then next to the resolved riscv-decomp executable (same build dir).
async function resolveCollabExe() {
    if (!vscode) return null;
    if (collabExePath) return collabExePath;
    const cfg = vscode.workspace.getConfiguration('riscvDecomp').get('collabExecutable');
    if (cfg && cfg.trim()) { collabExePath = cfg.trim(); return collabExePath; }
    const exe = await resolveExe();
    if (!exe) return null;
    const dir = path.dirname(exe);
    const fs = require('fs');
    const names = process.platform === 'win32'
        ? ['re-collab.exe', 're-collab']
        : ['re-collab', 're-collab.exe'];
    for (const n of names) {
        const c = path.join(dir, n);
        try { fs.accessSync(c, fs.constants.X_OK); collabExePath = c; return c; } catch (_) { /* next */ }
    }
    return null;
}

// ---------- daemon client (pluggable transport) ----------

function rpcError(code, message) {
    const e = new Error(message);
    e.code = code;
    return e;
}

// Newline-delimited JSON-RPC-ish protocol over `riscv-decomp --rpc` stdio:
//   -> {"id":N,"method":"decompile","params":{...}}
//   <- {"id":N,"result": ...}  or  {"id":N,"error":{"message":"..."}}
// result may be a string (text methods) or an object (e.g. inventory).
class DaemonClient {
    constructor(opts) {
        this.resolveExe = opts.resolveExe;
        this.spawnSpec = opts.spawnSpec || null; // {command, args} test hook
        this.timeoutMs = opts.timeoutMs || RPC_TIMEOUT_DEFAULT;
        this.onError = opts.onError || (() => {});
        this.log = opts.log || (() => {});
        this.child = null;
        this.nextId = 1;
        this.pending = new Map(); // id -> {resolve, reject, timer}
        this.buf = '';
        this.state = 'unknown';  // 'unknown' | 'daemon' | 'cli'
        this.failures = 0;
        this.helpChecked = false;
    }

    get available() { return this.state === 'daemon'; }

    // Decide whether the daemon can be used; spawn it if so. Returns bool.
    async ensure() {
        if (this.state === 'cli') return false;
        if (this.child) return true;
        if (this.failures >= MAX_DAEMON_FAILURES) {
            this.state = 'cli';
            this.log('rpc daemon failed repeatedly; falling back to per-invocation CLI');
            return false;
        }
        if (this.spawnSpec) return this._start();
        if (!this.helpChecked) {
            this.helpChecked = true;
            try {
                const exe = await this.resolveExe();
                if (!exe) { this.state = 'cli'; return false; }
                const out = await runProcess(exe, ['--help'], 8000);
                if (!/(^|\s)--rpc(\s|$)/m.test(out)) {
                    this.state = 'cli';
                    this.log('riscv-decomp --help has no --rpc flag; using CLI fallback');
                    return false;
                }
            } catch (e) {
                this.log(`--help probe failed (${e.message}); will attempt --rpc spawn anyway`);
            }
        }
        return this._start();
    }

    _start() {
        const spec = this.spawnSpec;
        let command, args;
        if (spec) {
            command = spec.command; args = spec.args;
        } else {
            // resolveExe is async; callers reach here only via ensure() which
            // already probed it, but re-resolve defensively.
            return this._startAsync();
        }
        return this._spawn(command, args);
    }

    async _startAsync() {
        const exe = await this.resolveExe();
        if (!exe) { this.state = 'cli'; return false; }
        return this._spawn(exe, ['--rpc']);
    }

    _spawn(command, args) {
        try {
            const child = cp.spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
            this.child = child;
            this.state = 'daemon';
            this.buf = '';
            child.stdout.setEncoding('utf8');
            child.stdout.on('data', (d) => this._onData(d));
            child.stderr.setEncoding('utf8');
            child.stderr.on('data', (d) => this.log(`daemon stderr: ${String(d).trim()}`));
            child.on('error', (e) => {
                this.log(`daemon spawn error: ${e.message}`);
                this._onExit();
            });
            child.on('exit', () => this._onExit());
            this.log(`rpc daemon started: ${command} ${args.join(' ')}`);
            return true;
        } catch (e) {
            this.failures++;
            this.log(`daemon spawn failed: ${e.message}`);
            return false;
        }
    }

    _onData(chunk) {
        this.buf += chunk;
        let idx;
        while ((idx = this.buf.indexOf('\n')) >= 0) {
            const line = this.buf.slice(0, idx).trim();
            this.buf = this.buf.slice(idx + 1);
            if (line) this._handleLine(line);
        }
    }

    _handleLine(line) {
        let msg;
        try { msg = JSON.parse(line); } catch (_) { this.log(`daemon: non-JSON line ignored: ${line.slice(0, 120)}`); return; }
        if (msg.id === undefined || msg.id === null) { this.log(`daemon: response without id ignored`); return; }
        const p = this.pending.get(msg.id);
        if (!p) return; // timed-out or stale
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error !== undefined && msg.error !== null) {
            const emsg = typeof msg.error === 'string' ? msg.error : (msg.error.message || JSON.stringify(msg.error));
            p.reject(rpcError('RPC_ERROR', emsg));
        } else {
            p.resolve(msg.result);
        }
    }

    _onExit() {
        const wasDaemon = this.state === 'daemon';
        this.child = null;
        this.buf = '';
        for (const [, p] of this.pending) {
            clearTimeout(p.timer);
            p.reject(rpcError('UNAVAILABLE', 'rpc daemon exited'));
        }
        this.pending.clear();
        if (wasDaemon) {
            this.failures++;
            this.log(`rpc daemon exited (failure ${this.failures}/${MAX_DAEMON_FAILURES})`);
            if (this.failures >= MAX_DAEMON_FAILURES) this.state = 'cli';
        }
    }

    // Send one request. Rejects with code UNAVAILABLE when no live daemon,
    // TIMEOUT on timeout, RPC_ERROR on daemon-side error.
    request(method, params, timeoutMs) {
        timeoutMs = timeoutMs || this.timeoutMs;
        return new Promise((resolve, reject) => {
            const child = this.child;
            if (!child || this.state !== 'daemon') {
                reject(rpcError('UNAVAILABLE', 'rpc daemon not running'));
                return;
            }
            const id = this.nextId++;
            const timer = setTimeout(() => {
                this.pending.delete(id);
                reject(rpcError('TIMEOUT', `rpc ${method} timed out after ${timeoutMs}ms`));
            }, timeoutMs);
            this.pending.set(id, { resolve, reject, timer });
            try {
                child.stdin.write(JSON.stringify({ id, method, params: params || {} }) + '\n');
            } catch (e) {
                this.pending.delete(id);
                clearTimeout(timer);
                reject(rpcError('UNAVAILABLE', `rpc daemon write failed: ${e.message}`));
            }
        });
    }

    kill() {
        if (this.child) {
            try { this.child.kill(); } catch (_) { /* already gone */ }
            this.child = null;
        }
        for (const [, p] of this.pending) {
            clearTimeout(p.timer);
            p.reject(rpcError('UNAVAILABLE', 'daemon shut down'));
        }
        this.pending.clear();
    }
}

// ---------- backend: daemon-first, CLI fallback ----------

// Maps an RPC method + params to CLI argv (without the exe).
function cliArgs(method, p, overrides) {
    const oargs = [];
    for (const [oldName, newName] of Object.entries(overrides.renames || {}))
        oargs.push('--rename', `${oldName}=${newName}`);
    for (const [fn, sig] of Object.entries(overrides.types || {}))
        oargs.push('--type', `${fn}=${sig}`);
    switch (method) {
        case 'inventory':
            return ['--json', p.elf];
        case 'decompile': {
            const a = [...oargs];
            if (p.withCallees) a.push('--with-callees');
            a.push('--func', p.func, p.elf);
            return a;
        }
        case 'disasm':
            return [...oargs, '--dump-disasm', '--func', p.func, p.elf];
        case 'xrefs': {
            const a = [...oargs, '--xrefs'];
            if (p.func) a.push('--func', p.func);
            a.push(p.elf);
            return a;
        }
        case 'callers': {
            const a = [...oargs, '--list-callers', '--func', p.func];
            if (p.transitive) a.push('--transitive');
            if (p.depth !== undefined && p.depth !== null) a.push('--depth', String(p.depth));
            a.push(p.elf);
            return a;
        }
        case 'callees': {
            const a = [...oargs, '--list-callees'];
            if (p.func) a.push('--func', p.func);
            if (p.transitive) a.push('--transitive');
            if (p.depth !== undefined && p.depth !== null) a.push('--depth', String(p.depth));
            a.push(p.elf);
            return a;
        }
        case 'emulate':
            return [...oargs, '--emulate', p.func, ...(p.args || []), p.elf];
        case 'emuOpen':
        case 'emuStep':
        case 'emuRun':
        case 'emuRegs':
        case 'emuMemRead':
        case 'emuMemWrite':
        case 'emuReset':
        case 'emuClose':
            return null; // live-emulation session methods — daemon only
        case 'rename':
        case 'setType':
            return null; // session edits — handled by applyOverride, not argv
        case 'lookup':
        case 'locate':
            // No dedicated CLI flag: resolved client-side from --json
            // inventory output in Backend._cli (lookupFromInventory).
            return ['--json', p.elf];
        default:
            throw new Error(`unknown backend method: ${method}`);
    }
}

// --dump-disasm prints the DISASM block, then the pseudo-C emission whose
// per-function header starts with `/* name @ 0xADDR */`. Extract just the
// disassembly section for the Disassembly view.
function extractDisasm(text) {
    const start = text.indexOf('DISASM ');
    if (start < 0) return text;
    const lines = text.slice(start).split('\n');
    const out = [];
    for (const l of lines) {
        if (out.length && /^\s*\/\*/.test(l)) break; // start of pseudo-C
        out.push(l);
    }
    const joined = out.join('\n').trimEnd();
    return joined.split('\n').length >= 3 ? joined : text;
}

// ---------- lookup/locate: CLI-transport fallback resolvers ----------
// The daemon's `lookup`/`locate` methods return structured
// {name,addr,size[,offset,file,line]}; the CLI has no equivalent flag, so
// the CLI path resolves the same request against `--json` inventory
// output (no file/line — those need DWARF, daemon-only). Pure functions,
// exercised by selftest.js.

// "0x..." hex or decimal -> number; anything else -> NaN.
function parseAddrNum(s) {
    if (typeof s === 'number') return s;
    const t = String(s == null ? '' : s).trim();
    if (!/^(0x[0-9a-fA-F]+|\d+)$/.test(t)) return NaN;
    return parseInt(t, t.toLowerCase().startsWith('0x') ? 16 : 10);
}

// functions:[{name,addr,size}] + a name-or-address ref -> the function
// record, or null. Address refs match the entry first, then the
// containing [addr, addr+size) range; name refs match exactly, then a
// unique substring (same rule as the daemon's resolveFuncTarget).
function findFuncByRef(functions, ref) {
    const fns = functions || [];
    const num = parseAddrNum(ref);
    if (isFinite(num)) {
        for (const f of fns) {
            if (parseAddrNum(f.addr) === num) return f;
        }
        for (const f of fns) {
            const a = parseAddrNum(f.addr);
            const sz = f.size || 0;
            if (a <= num && num < a + sz) return f;
        }
        return null;
    }
    const exact = fns.find((f) => f.name === ref);
    if (exact) return exact;
    const subs = fns.filter((f) => f.name.includes(ref));
    return subs.length === 1 ? subs[0] : null;
}

// Resolve a `lookup` ({name|func|addr}) or `locate` ({addr}) request
// against an inventory object ({entry, functions:[...]}). Returns the
// daemon-shaped result minus DWARF file/line, or null on no match.
function lookupFromInventory(inv, method, p) {
    const fns = (inv && inv.functions) || [];
    if (method === 'locate') {
        const num = parseAddrNum(p && p.addr);
        if (!isFinite(num)) return null;
        for (const f of fns) {
            const a = parseAddrNum(f.addr);
            const sz = f.size || 0;
            if (a === num || (sz > 0 && num > a && num < a + sz)) {
                return { name: f.name, addr: f.addr, size: f.size,
                         offset: num - a };
            }
        }
        return null;
    }
    const ref = p && (p.name || p.func || p.addr);
    if (ref === undefined || ref === null || ref === '') return null;
    const f = findFuncByRef(fns, ref);
    if (!f) return null;
    return { name: f.name, addr: f.addr, size: f.size };
}

class Backend {
    // opts: { resolveExe, spawnSpec?, cliRunner?, getOverrides(elf),
    //         rpcTimeoutMs(), cliTimeoutMs(), log(), onError(msg) }
    constructor(opts) {
        this.opts = opts;
        this.daemon = new DaemonClient({
            resolveExe: opts.resolveExe,
            spawnSpec: opts.spawnSpec || null,
            timeoutMs: opts.rpcTimeoutMs ? opts.rpcTimeoutMs() : RPC_TIMEOUT_DEFAULT,
            log: opts.log,
            onError: opts.onError
        });
    }

    async call(method, params) {
        const exe = await this.opts.resolveExe();
        if (!exe) throw new Error('riscv-decomp executable not found');
        if (await this.daemon.ensure()) {
            try {
                const res = await this.daemon.request(method, params, this.opts.rpcTimeoutMs ? this.opts.rpcTimeoutMs() : undefined);
                this.lastTransport = 'daemon';
                if (this.opts.onTransport) this.opts.onTransport('daemon');
                return this._normalize(method, res);
            } catch (e) {
                if (e.code === 'UNAVAILABLE') {
                    this.opts.log(`rpc ${method} unavailable (${e.message}); using CLI`);
                } else {
                    throw e; // TIMEOUT / RPC_ERROR surface to the caller
                }
            }
        }
        this.lastTransport = 'cli';
        if (this.opts.onTransport) this.opts.onTransport('cli');
        return this._cli(method, params, exe);
    }

    async _cli(method, params, exe) {
        const overrides = (this.opts.getOverrides && this.opts.getOverrides(params.elf)) || { renames: {}, types: {} };
        const args = cliArgs(method, params, overrides);
        if (args === null) return undefined; // session-only methods
        const runner = this.opts.cliRunner || ((a, t) => runProcess(exe, a, t));
        const out = await runner(args, this.opts.cliTimeoutMs ? this.opts.cliTimeoutMs() : timeoutMs());
        if (method === 'lookup' || method === 'locate') {
            let inv = null;
            try { inv = JSON.parse(out); } catch (_) { /* fall through */ }
            const r = lookupFromInventory(inv, method, params);
            if (!r) {
                throw new Error(`${method}: no function matches ` +
                    JSON.stringify(method === 'locate' ? params.addr : (params.name || params.func)));
            }
            return r;
        }
        if (method === 'disasm') return extractDisasm(out);
        if (method === 'inventory') {
            try { return JSON.parse(out); } catch (_) { return out; }
        }
        return out;
    }

    _normalize(method, res) {
        if (method === 'inventory' && typeof res === 'string') {
            try { return JSON.parse(res); } catch (_) { return res; }
        }
        if (method === 'disasm') {
            const t = typeof res === 'string' ? res : (res && typeof res.text === 'string' ? res.text : null);
            if (t !== null) return extractDisasm(t);
            return res;
        }
        // Text methods may return {text}; structured methods (inventory,
        // rename, setType, ...) return their object verbatim.
        if (res && typeof res === 'object' && typeof res.text === 'string') {
            return res.text;
        }
        return res;
    }
}

// ---------- ELF / function inventory ----------

async function discoverElfs() {
    const uris = await vscode.workspace.findFiles('**/*.elf', '**/{node_modules,.git}/**');
    elfFiles = uris.map((u) => u.fsPath);
    log(`found ${elfFiles.length} ELF file(s)`);
}

async function refreshInventory() {
    const exe = await resolveExe();
    if (!exe) {
        vscode.window.showWarningMessage('riscv-decomp executable not found. Set riscvDecomp.executable.');
        return;
    }
    provider?.refresh();
    for (const elf of elfFiles) {
        const bin = bins.get(elf) || { functions: [], overrides: { renames: {}, types: {} } };
        bins.set(elf, bin);
        try {
            const inv = await backend.call('inventory', { elf });
            const obj = typeof inv === 'string' ? JSON.parse(inv) : inv;
            bin.functions = obj.functions || [];
            bin.entry = obj.entry;
            delete bin.error;
            log(`${path.basename(elf)}: ${bin.functions.length} functions`);
        } catch (e) {
            bin.functions = [];
            bin.error = e.message;
            log(`${path.basename(elf)}: inventory failed — ${e.message}`);
        }
    }
    provider?.refresh();
    hoverCache.clear();
    updateFunctionStatus();
}

// ---------- tree provider ----------

// Defined conditionally so the module loads under plain node (selftest.js).
const FunctionItem = vscode ? class FunctionItem extends vscode.TreeItem {
    constructor(label, elf, func, collapsible) {
        super(label, collapsible);
        this.elf = elf;
        this.func = func;
        this.contextValue = func ? 'function' : 'elf';
        if (func) {
            this.description = `${func.addr} (${func.size} B)`;
            this.tooltip = `${func.name} @ ${func.addr}`;
            this.iconPath = new vscode.ThemeIcon('symbol-function');
        } else {
            this.iconPath = new vscode.ThemeIcon('file-binary');
        }
    }
} : class FunctionItem {};

const FunctionsProvider = vscode ? class FunctionsProvider {
    constructor() { this._onDidChange = new vscode.EventEmitter(); this.onDidChangeTreeData = this._onDidChange.event; }
    refresh() { this._onDidChange.fire(); }
    getTreeItem(el) { return el; }
    getChildren(el) {
        if (!el) {
            // ELF roots
            return elfFiles.map((elf) => new FunctionItem(path.basename(elf), elf, null,
                vscode.TreeItemCollapsibleState.Collapsed));
        }
        const bin = bins.get(el.elf);
        if (!bin) return [];
        if (bin.error) {
            const it = new FunctionItem(`(inventory failed: ${bin.error})`, el.elf, null,
                vscode.TreeItemCollapsibleState.None);
            return [it];
        }
        return bin.functions.map((f) => new FunctionItem(f.name, el.elf, f,
            vscode.TreeItemCollapsibleState.None));
    }
} : class FunctionsProvider {};

// ---------- webview panels (decompile / disasm / xrefs, synchronized) ----------

function escapeHtml(s) {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function escapeRe(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function highlightC(src) {
    const kw = /\b(void|int8_t|int16_t|int32_t|int64_t|uint8_t|uint16_t|uint32_t|uint64_t|char|short|long|float|double|struct|union|enum|const|volatile|static|extern|if|else|while|do|for|switch|case|default|break|continue|return|goto|sizeof|signed|unsigned)\b/g;
    let s = escapeHtml(src);
    // comments first (line + block), then strings, then keywords — on escaped text
    s = s.replace(/(\/\/[^\n]*)/g, '<span class="com">$1</span>');
    s = s.replace(/(\/\*[\s\S]*?\*\/)/g, '<span class="com">$1</span>');
    s = s.replace(/(&quot;|")((?:[^"\\\n]|\\.)*)"/g, '<span class="str">"$2"</span>');
    s = s.replace(kw, '<span class="kw">$1</span>');
    return s;
}

function highlightAsm(src) {
    let s = escapeHtml(src);
    s = s.replace(/\b(0x[0-9a-fA-F]+)\b/g, '<span class="addr">$1</span>');
    s = s.replace(/\b(x\d+|zero|ra|sp|gp|tp|t[0-6]|s[0-9]|a[0-7]|ft[0-9]|fs[0-9]|fa[0-7])\b/g,
        '<span class="reg">$1</span>');
    // mnemonic: first lowercase token on each line
    s = s.replace(/^(\s*)([a-z][a-z0-9._]*)/gm, '$1<span class="mn">$2</span>');
    return s;
}

// Wrap occurrences of known function names (text nodes only, never inside
// tags) as clickable spans. Clicking posts {cmd:'open', name} to the panel.
function linkifyFunctions(html, names) {
    if (!names || !names.length) return html;
    const uniq = [...new Set(names)].filter((n) => n && n.length >= 2).slice(0, 400);
    if (!uniq.length) return html;
    uniq.sort((a, b) => b.length - a.length);
    const re = new RegExp(`\\b(${uniq.map(escapeRe).join('|')})\\b`, 'g');
    return html.split(/(<[^>]+>)/).map((seg) =>
        seg.startsWith('<') ? seg : seg.replace(re, '<span class="xfn" data-name="$1">$1</span>')
    ).join('');
}

function knownFunctionNames(elf) {
    const bin = bins.get(elf);
    return bin && bin.functions ? bin.functions.map((f) => f.name) : [];
}

function panelHtml(kind, title, bodyHtml) {
    const isAsm = kind === 'disasm';
    return `<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
body { font-family: 'Cascadia Code', Consolas, monospace; font-size: 13px; margin: 0; padding: 12px; }
h2 { font-size: 13px; margin: 0 0 8px; color: var(--vscode-foreground); font-weight: 600; }
h3 { font-size: 12px; margin: 14px 0 4px; color: var(--vscode-descriptionForeground); text-transform: uppercase; letter-spacing: .05em; }
pre { margin: 0; white-space: pre-wrap; word-break: break-word; }
.kw { color: #569cd6; font-weight: 600; }
.str { color: #ce9178; }
.com { color: #6a9955; font-style: italic; }
.mn { color: #dcdcaa; font-weight: 600; }
.reg { color: #9cdcfe; }
.addr { color: #b5cea8; }
.xfn { color: #4fc1ff; cursor: pointer; text-decoration: underline dotted; }
.xfn:hover { background: var(--vscode-list-hoverBackground); }
.tip { position: fixed; z-index: 9999; display: none; max-width: 560px; max-height: 320px;
       overflow: auto; padding: 8px 10px; border-radius: 4px; white-space: pre-wrap;
       word-break: break-word; font-size: 12px; line-height: 1.4;
       background: var(--vscode-editorHoverWidget-background, #252526);
       color: var(--vscode-editorHoverWidget-foreground, #cccccc);
       border: 1px solid var(--vscode-editorHoverWidget-border, #454545); }
.tip .kw { color: #569cd6; font-weight: 600; }
.tip .str { color: #ce9178; }
.tip .com { color: #6a9955; font-style: italic; }
.tip .addr { color: #b5cea8; }
</style></head><body>
<h2>${escapeHtml(title)}</h2>
${bodyHtml}
<script>
const vscode = acquireVsCodeApi();
let tipEl = null, tipName = null, tipTimer = null, mx = 0, my = 0;
function hideTip() { if (tipEl) tipEl.style.display = 'none'; tipName = null; }
function placeTip() {
  if (!tipEl) return;
  tipEl.style.left = Math.min(mx + 14, Math.max(4, window.innerWidth - tipEl.offsetWidth - 8)) + 'px';
  tipEl.style.top = Math.min(my + 14, Math.max(4, window.innerHeight - tipEl.offsetHeight - 8)) + 'px';
}
function showTip(html) {
  if (!tipEl) { tipEl = document.createElement('div'); tipEl.className = 'tip'; document.body.appendChild(tipEl); }
  tipEl.innerHTML = html;
  tipEl.style.display = 'block';
  placeTip();
}
document.addEventListener('mousemove', (e) => { mx = e.clientX; my = e.clientY; placeTip(); });
document.addEventListener('mouseover', (e) => {
  const el = e.target.closest('.xfn');
  if (el) {
    const n = el.dataset.name;
    if (n !== tipName) {
      tipName = n;
      clearTimeout(tipTimer);
      tipTimer = setTimeout(() => vscode.postMessage({ cmd: 'hover', name: n }), 300);
    }
  } else if (tipEl && tipEl.style.display !== 'none' && !(e.target.closest && e.target.closest('.tip'))) {
    hideTip();
  }
});
document.addEventListener('mouseout', (e) => {
  const el = e.target.closest('.xfn');
  if (el && !(e.relatedTarget && el.contains(e.relatedTarget))) {
    tipName = null; hideTip(); clearTimeout(tipTimer);
  }
});
window.addEventListener('message', (ev) => {
  const m = ev.data;
  if (m && m.type === 'tip' && m.name === tipName) showTip(m.html);
});
document.addEventListener('click', (e) => {
  const el = e.target.closest('.xfn');
  if (!el) return;
  // Ctrl/Cmd+click = goto-definition (resolve addr/source loc via the
  // daemon's lookup method); plain click = open the decompile panel.
  vscode.postMessage({ cmd: (e.ctrlKey || e.metaKey) ? 'goto' : 'open',
                       name: el.dataset.name });
});
</script>
</body></html>`;
}

function codeBody(kind, src, elf) {
    const highlighted = kind === 'disasm' ? highlightAsm(src) : highlightC(src);
    return `<pre>${linkifyFunctions(highlighted, knownFunctionNames(elf))}</pre>`;
}

function textBody(src, elf) {
    return `<pre>${linkifyFunctions(escapeHtml(src), knownFunctionNames(elf))}</pre>`;
}

// Decompile-preview hover for webview panels: hovering a linked function
// name (.xfn) posts {cmd:'hover'}; we decompile it (cached per elf+name)
// and post back highlighted HTML shown as a tooltip inside the panel.
const hoverCache = new Map(); // `${elf}${name}` -> html
const HOVER_MAX_CHARS = 6000;

function hoverPreviewEnabled() {
    return !!vscode.workspace.getConfiguration('riscvDecomp').get('hoverPreview');
}

async function hoverPreview(panel, elf, name) {
    if (!hoverPreviewEnabled()) return;
    const key = `${elf}${name}`;
    let html = hoverCache.get(key);
    if (html === undefined) {
        try {
            const src = String(await backend.call('decompile', { elf, func: name }));
            const truncated = src.length > HOVER_MAX_CHARS;
            const body = truncated ? src.slice(0, HOVER_MAX_CHARS) : src;
            html = `<pre style="margin:0">${highlightC(body)}` +
                (truncated ? '\n<span class="com">… (truncated — click to open full view)</span>' : '') +
                '</pre>';
        } catch (e) {
            html = `<i>decompile failed: ${escapeHtml(e.message)}</i>`;
        }
        if (hoverCache.size > 200) hoverCache.clear();
        hoverCache.set(key, html);
    }
    try { panel.webview.postMessage({ type: 'tip', name, html }); } catch (_) { /* panel gone */ }
}

// Show (or reuse) the singleton webview panel for `kind`. Panels of the
// same kind update in place so Decompile/Disassembly/Xrefs stay in sync.
function showPanel(kind, title, bodyHtml, elf, func) {
    const st = panels[kind] || (panels[kind] = {});
    st.elf = elf; st.func = func;
    const html = panelHtml(kind, title, bodyHtml);
    if (st.panel) {
        st.panel.title = title;
        st.panel.webview.html = html;
        st.panel.reveal(vscode.ViewColumn.Beside);
        return st.panel;
    }
    const panel = vscode.window.createWebviewPanel(`riscvDecomp.${kind}`, title,
        vscode.ViewColumn.Beside, { enableScripts: true });
    panel.webview.html = html;
    panel.onDidDispose(() => { panels[kind].panel = null; });
    panel.webview.onDidReceiveMessage(async (msg) => {
        if (msg && msg.cmd === 'open' && msg.name && st.elf) {
            try { await showDecompile({ elf: st.elf, name: msg.name, func: st.func }, false); } catch (e) {
                vscode.window.showErrorMessage(`Open ${msg.name} failed: ${e.message}`);
            }
        } else if (msg && msg.cmd === 'goto' && msg.name && st.elf) {
            gotoDefinition(st.elf, msg.name).catch((e) =>
                vscode.window.showErrorMessage(`Go to ${msg.name} failed: ${e.message}`));
        } else if (msg && msg.cmd === 'hover' && msg.name && st.elf) {
            hoverPreview(st.panel, st.elf, msg.name);
        }
    });
    st.panel = panel;
    return panel;
}

async function showDecompile(sel, withCallees) {
    const src = await backend.call('decompile', { elf: sel.elf, func: sel.name, withCallees: !!withCallees });
    lastCText = src;
    const title = `${sel.name}${withCallees ? ' + callees' : ''} — ${path.basename(sel.elf)}`;
    showPanel('decompile', title, codeBody('decompile', src, sel.elf), sel.elf, sel.name);
    lastSel = { elf: sel.elf, name: sel.name, func: sel.func };
}

// ---------- commands ----------

async function pickFunction(item) {
    if (item && item.func) return { elf: item.elf, name: item.func.name, func: item.func };
    const entries = [];
    for (const elf of elfFiles) {
        const bin = bins.get(elf);
        if (!bin || !bin.functions) continue;
        for (const f of bin.functions) entries.push({ elf, name: f.name, func: f, label: `${f.name}  (${path.basename(elf)})` });
    }
    if (!entries.length) {
        vscode.window.showInformationMessage('No functions discovered. Open a workspace with .elf files and refresh.');
        return null;
    }
    const pick = await vscode.window.showQuickPick(entries, { placeHolder: 'Select a function' });
    return pick ? { elf: pick.elf, name: pick.name, func: pick.func } : null;
}

async function decompile(item, withCallees) {
    const sel = await pickFunction(item);
    if (!sel) return;
    try {
        await showDecompile(sel, withCallees);
    } catch (e) {
        vscode.window.showErrorMessage(`Decompile failed: ${e.message}`);
        log(`decompile ${sel.name} failed: ${e.message}`);
    }
}

async function disassemble(item) {
    const sel = await pickFunction(item);
    if (!sel) return;
    try {
        const src = await backend.call('disasm', { elf: sel.elf, func: sel.name });
        showPanel('disasm', `Disassembly: ${sel.name} — ${path.basename(sel.elf)}`,
            codeBody('disasm', src, sel.elf), sel.elf, sel.name);
        lastSel = { elf: sel.elf, name: sel.name, func: sel.func };
    } catch (e) {
        vscode.window.showErrorMessage(`Disassemble failed: ${e.message}`);
        log(`disasm ${sel.name} failed: ${e.message}`);
    }
}

async function xrefs(item) {
    const sel = await pickFunction(item);
    if (!sel) return;
    try {
        const [callers, callees, dataRefs] = await Promise.all([
            backend.call('callers', { elf: sel.elf, func: sel.name }).catch((e) => `error: ${e.message}`),
            backend.call('callees', { elf: sel.elf, func: sel.name }).catch((e) => `error: ${e.message}`),
            backend.call('xrefs', { elf: sel.elf, func: sel.name }).catch((e) => `error: ${e.message}`),
        ]);
        const body =
            `<h3>Callers</h3>${textBody(String(callers), sel.elf)}` +
            `<h3>Callees</h3>${textBody(String(callees), sel.elf)}` +
            `<h3>Data references</h3>${textBody(String(dataRefs), sel.elf)}`;
        showPanel('xrefs', `Xrefs: ${sel.name} — ${path.basename(sel.elf)}`, body, sel.elf, sel.name);
        lastSel = { elf: sel.elf, name: sel.name, func: sel.func };
    } catch (e) {
        vscode.window.showErrorMessage(`Xrefs failed: ${e.message}`);
        log(`xrefs ${sel.name} failed: ${e.message}`);
    }
}

// Word/selection under the editor cursor. Returns '' when there is an
// editor but no symbol, null when there is no active editor.
function wordAtCursor() {
    const ed = vscode.window.activeTextEditor;
    if (!ed) return null;
    const sel = ed.selection;
    if (!sel.isEmpty) return ed.document.getText(sel).trim();
    const range = ed.document.getWordRangeAtPosition(sel.active);
    return range ? ed.document.getText(range) : '';
}

// Resolve a symbol name to a function across all discovered binaries.
// Exact match wins; otherwise a unique substring match. Returns
// { sel } | { ambiguous: n } | null, where sel is {elf,name,func} —
// the same shape pickFunction returns. Pure w.r.t. its arguments so
// selftest.js can exercise it without the vscode API.
function findFunction(word, elfList, binMap) {
    let found = null;
    const candidates = [];
    for (const elf of elfList) {
        const bin = binMap.get ? binMap.get(elf) : binMap[elf];
        if (!bin || !bin.functions) continue;
        for (const f of bin.functions) {
            if (f.name === word) { found = { elf, name: f.name, func: f }; break; }
            if (f.name.includes(word)) candidates.push({ elf, name: f.name, func: f });
        }
        if (found) break;
    }
    if (found) return { sel: found };
    if (candidates.length === 1) return { sel: candidates[0] };
    if (candidates.length > 1) return { ambiguous: candidates.length };
    return null;
}

// Report a failed findFunction-style resolution to the user.
function reportNoSymbol(word, r) {
    if (r && r.ambiguous) vscode.window.showWarningMessage(`"${word}" is ambiguous (${r.ambiguous} matches).`);
    else vscode.window.showInformationMessage(`No function matching "${word}".`);
}

// Decompile the function whose name is under the editor cursor/selection.
async function navigateAtCursor() {
    const word = wordAtCursor();
    if (word === null) { vscode.window.showInformationMessage('No active editor.'); return; }
    if (!word) { vscode.window.showInformationMessage('No symbol at cursor.'); return; }
    const r = findFunction(word, elfFiles, bins);
    if (!r || !r.sel) { reportNoSymbol(word, r); return; }
    try { await showDecompile(r.sel, false); }
    catch (e) { vscode.window.showErrorMessage(`Decompile failed: ${e.message}`); }
}

// Open a DWARF/project source location reported by the daemon's lookup
// method. `file` may be absolute or relative (to the ELF's directory or
// a compilation dir we don't know); tries the literal path, ELF-dir
// relatives, then a workspace basename search. Returns true when an
// editor was shown.
async function openSourceLoc(elf, file, line) {
    if (!vscode || !file) return false;
    const fs = require('fs');
    const ln = Math.max(1, (line | 0) || 1);
    const pos = () => new vscode.Position(ln - 1, 0);
    const tries = [file];
    if (!path.isAbsolute(file)) {
        const dir = path.dirname(elf || '');
        if (dir) {
            tries.push(path.join(dir, file));
            tries.push(path.join(dir, path.basename(file)));
        }
    }
    const seen = new Set();
    for (const p of tries) {
        if (!p || seen.has(p)) continue;
        seen.add(p);
        try {
            if (!fs.existsSync(p)) continue;
            const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(p));
            await vscode.window.showTextDocument(doc,
                { selection: new vscode.Range(pos(), pos()) });
            return true;
        } catch (_) { /* try the next candidate */ }
    }
    try {
        const hits = await vscode.workspace.findFiles(
            `**/${path.basename(file)}`, '**/{node_modules,.git}/**');
        if (hits.length) {
            const doc = await vscode.workspace.openTextDocument(hits[0]);
            await vscode.window.showTextDocument(doc,
                { selection: new vscode.Range(pos(), pos()) });
            return true;
        }
    } catch (_) { /* no workspace match */ }
    return false;
}

// Goto-definition for a function name/addr within `elf`: ask the daemon's
// `lookup` method for the resolved address and (when DWARF/project info
// exists) a source file:line; jump to the source when available,
// otherwise fall back to opening the decompile panel. Works on both
// transports — the CLI path resolves through inventory (no file/line).
async function gotoDefinition(elf, name) {
    let loc = null;
    try {
        loc = await backend.call('lookup', { elf, name });
    } catch (e) {
        log(`lookup ${name} @ ${path.basename(elf)}: ${e.message}`);
    }
    // Match the resolved record back to the local inventory so the
    // decompile-panel fallback has the func row.
    const bin = bins.get(elf);
    const funcs = (bin && bin.functions) || [];
    const addrNum = loc ? parseAddrNum(loc.addr) : NaN;
    let f = null;
    if (loc) {
        if (loc.name) f = funcs.find((x) => x.name === loc.name) || null;
        if (!f && isFinite(addrNum)) {
            f = funcs.find((x) => parseAddrNum(x.addr) === addrNum) || null;
        }
    }
    if (!f) {
        const r = findFunction(name, [elf], bins);
        if (r && r.sel) f = r.sel.func;
    }
    // Source jump wins when the daemon reported a location.
    if (loc && loc.file && await openSourceLoc(elf, loc.file, loc.line)) {
        return;
    }
    const fname = (loc && loc.name) || (f && f.name) || name;
    if (f || loc) {
        try {
            await showDecompile({ elf, name: fname, func: f || undefined }, false);
        } catch (e) {
            vscode.window.showErrorMessage(`Open ${fname} failed: ${e.message}`);
        }
        return;
    }
    // Nothing resolved in this elf — try every discovered binary.
    const r = findFunction(name, elfFiles, bins);
    if (r && r.sel) {
        try { await showDecompile(r.sel, false); }
        catch (e) { vscode.window.showErrorMessage(`Decompile failed: ${e.message}`); }
    } else {
        reportNoSymbol(name, r);
    }
}

// "Go to Definition" on the editor symbol under the cursor — same
// resolution as navigateAtCursor but jumps to source when the daemon
// reports a DWARF/project location.
async function gotoDefinitionAtCursor() {
    const word = wordAtCursor();
    if (word === null) { vscode.window.showInformationMessage('No active editor.'); return; }
    if (!word) { vscode.window.showInformationMessage('No symbol at cursor.'); return; }
    const r = findFunction(word, elfFiles, bins);
    if (!r || !r.sel) { reportNoSymbol(word, r); return; }
    await gotoDefinition(r.sel.elf, word);
}

// Rename the function named by the word under the cursor. Resolves the
// symbol exactly like Decompile Symbol at Cursor, then prompts for the
// new name only (no OLD=NEW syntax) and applies the same per-workspace
// override path as the tree Rename command.
async function renameAtCursor() {
    const word = wordAtCursor();
    if (word === null) { vscode.window.showInformationMessage('No active editor.'); return; }
    if (!word) { vscode.window.showInformationMessage('No symbol at cursor.'); return; }
    const r = findFunction(word, elfFiles, bins);
    if (!r || !r.sel) { reportNoSymbol(word, r); return; }
    const sel = r.sel;
    const cur = ((bins.get(sel.elf) || {}).overrides || {}).renames || {};
    const shown = cur[sel.name] || sel.name;
    const nv = await vscode.window.showInputBox({
        prompt: `Rename ${sel.name}`,
        value: shown === sel.name ? '' : shown,
        placeHolder: sel.name,
        validateInput: (s) => /^[A-Za-z_][A-Za-z0-9_.$]*$/.test(s.trim())
            ? null : 'Expected a C identifier'
    });
    if (nv === undefined) return;
    const val = nv.trim();
    if (!val || val === shown) return;
    await applyOverride(sel, 'rename', { key: sel.name, val });
}

// Re-fetch whatever panels are open for the last selection (sync).
async function syncViews() {
    if (!lastSel) { vscode.window.showInformationMessage('No function selected yet.'); return; }
    const sel = { elf: lastSel.elf, name: lastSel.name, func: lastSel.func };
    const jobs = [];
    if (panels.decompile?.panel) jobs.push(showDecompile(sel, false).catch((e) => log(`sync decompile: ${e.message}`)));
    if (panels.disasm?.panel) jobs.push(disassemble({ func: sel.func, elf: sel.elf }).catch((e) => log(`sync disasm: ${e.message}`)));
    if (panels.xrefs?.panel) jobs.push(xrefs({ func: sel.func, elf: sel.elf }).catch((e) => log(`sync xrefs: ${e.message}`)));
    await Promise.all(jobs);
    vscode.window.showInformationMessage('Decompiler views refreshed.');
}

async function promptOverride(kind) {
    // kind: 'rename' -> "OLD=NEW", 'type' -> "FUNC=SIG"
    if (kind === 'rename') {
        const v = await vscode.window.showInputBox({
            prompt: 'Rename function: OLD=NEW',
            placeHolder: 'add=my_add',
            validateInput: (s) => /^[^=\s]+=\S+$/.test(s) ? null : 'Expected OLD=NEW'
        });
        if (!v) return null;
        const i = v.indexOf('=');
        return { key: v.slice(0, i).trim(), val: v.slice(i + 1).trim() };
    }
    const v = await vscode.window.showInputBox({
        prompt: 'Type override: FUNC=SIG  (e.g. uint32_t(uint32_t,int32_t *))',
        placeHolder: 'max=int32_t(int32_t,int32_t)',
        validateInput: (s) => /^[^=\s]+=\S+\(.*\)$|^[^=\s]+=\S+$/.test(s) ? null : 'Expected FUNC=SIG'
    });
    if (!v) return null;
    const i = v.indexOf('=');
    return { key: v.slice(0, i).trim(), val: v.slice(i + 1).trim() };
}

// Best-effort push of an edit into the .reproj database (riscvDecomp.dbFile).
// Never blocks the workspace-override path; errors are logged only.
async function pushDbEdit(method, params) {
    const db = dbFilePath();
    if (!db) return;
    try {
        const exe = await resolveExe();
        if (!exe) return;
        const args = [`--${method}`, db, ...(params.args || [])];
        await runProcess(exe, args, timeoutMs());
        log(`db ${method} ${params.args.join(' ')} -> ${db}`);
    } catch (e) {
        log(`db ${method} failed (override still applied): ${e.message}`);
    }
}

async function setOverride(item, kind) {
    const sel = await pickFunction(item);
    if (!sel) return;
    const ov = await promptOverride(kind);
    if (!ov) return;
    await applyOverride(sel, kind, ov);
}

// Apply a resolved {key,val} override for `sel` ({elf,name,func}) —
// shared by the tree commands (setOverride) and cursor-driven flows
// (renameAtCursor). Persists to workspaceState, pushes the daemon
// rename/setType edit, and mirrors into the .reproj db when configured.
async function applyOverride(sel, kind, ov) {
    const bin = bins.get(sel.elf) || { overrides: { renames: {}, types: {} } };
    bins.set(sel.elf, bin);
    hoverCache.clear(); // decompile output changes with overrides
    const table = kind === 'rename' ? bin.overrides.renames : bin.overrides.types;
    table[ov.key] = ov.val;
    persistOverrides(sel.elf, bin.overrides);
    // Daemon session edit (if the rpc daemon supports it) — best effort.
    // dbFile is forwarded so the daemon can also persist the edit into the
    // .reproj itself (it errors "session only" without one; that error is
    // caught below and the CLI db push still runs).
    let daemonEdit = false;
    try {
        const res = await backend.call(kind === 'rename' ? 'rename' : 'setType',
            { elf: sel.elf, old: ov.key, new: ov.val, func: ov.key, sig: ov.val,
              dbFile: dbFilePath() || undefined });
        daemonEdit = !!(res && typeof res === 'object' && res.ok);
    } catch (e) { log(`${kind} daemon call failed (ignored): ${e.message}`); }
    // Persistent .reproj edit when configured — only needed on the CLI
    // path; a successful daemon call already wrote it (params.dbFile).
    if (!daemonEdit && kind === 'rename' && sel.func && sel.func.addr) {
        await pushDbEdit('db-rename', { args: [sel.func.addr, ov.val] });
    } else if (!daemonEdit && kind === 'type') {
        await pushDbEdit('db-type', { args: [ov.key, ov.val] });
    }
    refreshCollabStatus();
    vscode.window.showInformationMessage(`${kind === 'rename' ? 'Renamed' : 'Type override'} ${ov.key} → ${ov.val} (applies to future decompiles)`);
    log(`${kind} ${ov.key}=${ov.val} on ${path.basename(sel.elf)}`);
}

function persistOverrides(elf, overrides) {
    // workspaceState persists per-workspace across restarts.
    const all = providerContext?.workspaceState.get('overrides', {}) || {};
    all[elf] = overrides;
    providerContext?.workspaceState.update('overrides', all);
}

function loadOverrides() {
    const all = providerContext?.workspaceState.get('overrides', {}) || {};
    for (const [elf, ov] of Object.entries(all)) {
        const bin = bins.get(elf) || { functions: [], overrides: { renames: {}, types: {} } };
        bin.overrides = { renames: { ...(ov.renames || {}) }, types: { ...(ov.types || {}) } };
        bins.set(elf, bin);
    }
}

// Newest-first run history for the Emulate panel (capped).
const emulateRuns = [];
const EMULATE_MAX_RUNS = 20;

// Render one emulate run as a line for the panel. Pure — selftest.js.
function formatEmulateRun(name, args, out) {
    const argStr = args && args.length ? args.join(', ') : '(no args)';
    return `${name}(${argStr}) => ${String(out).trim()}`;
}

async function emulate(item) {
    const sel = await pickFunction(item);
    if (!sel) return;
    const raw = await vscode.window.showInputBox({
        prompt: `Emulate ${sel.name}: space-separated argument values (decimal or 0x…)`,
        placeHolder: '0 1 2'
    });
    if (raw === undefined) return;
    const args = raw.trim() ? raw.trim().split(/\s+/) : [];
    try {
        const out = await backend.call('emulate', { elf: sel.elf, func: sel.name, args });
        emulateRuns.unshift(formatEmulateRun(sel.name, args, out));
        if (emulateRuns.length > EMULATE_MAX_RUNS) emulateRuns.length = EMULATE_MAX_RUNS;
        const body = `<pre>${escapeHtml(emulateRuns.join('\n'))}</pre>`;
        showPanel('emulate', `Emulate — ${path.basename(sel.elf)}`, body, sel.elf, sel.name);
    } catch (e) {
        vscode.window.showErrorMessage(`Emulate failed: ${e.message}`);
    }
}

// ---------- live emulation sessions (emu* rpc methods, daemon only) ----------
// One emulation session per elf on the daemon; the panel below drives
// emuOpen/emuStep/emuRun/emuRegs/emuMemRead/emuMemWrite/emuReset/emuClose.
// There is no CLI fallback for these methods: Backend._cli returns
// undefined for them (cliArgs -> null), which emuCall turns into an error.

// elf fsPath -> { panel, arch, entry, regions, args, last, closed }
const emuSessions = new Map();

async function emuCall(method, params) {
    const res = await backend.call(method, params);
    if (res === undefined || res === null) {
        throw new Error(`${method}: live emulation requires the ` +
            '`riscv-decomp --rpc` daemon (no CLI fallback)');
    }
    return res;
}

// Static webview chrome for the live-emulation panel. All state arrives
// via {type:'emuState'|'emuMem'|'emuError'} postMessages; the page only
// posts {cmd:'emu', op, ...} requests back.
function emuPanelHtml(elf) {
    return `<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
body { font-family: 'Cascadia Code', Consolas, monospace; font-size: 12px; margin: 0; padding: 10px; }
h2 { font-size: 13px; margin: 0 0 6px; font-weight: 600; }
h3 { font-size: 11px; margin: 12px 0 3px; color: var(--vscode-descriptionForeground);
     text-transform: uppercase; letter-spacing: .05em; }
.row { display: flex; gap: 6px; align-items: center; margin: 4px 0; flex-wrap: wrap; }
button { padding: 2px 10px; }
input[type=number], input[type=text] {
    background: var(--vscode-input-background); color: var(--vscode-input-foreground);
    border: 1px solid var(--vscode-input-border, #555); padding: 2px 4px; }
table { border-collapse: collapse; }
td, th { padding: 1px 12px 1px 0; text-align: left; vertical-align: top; }
th { color: var(--vscode-descriptionForeground); font-weight: 600; }
.val { color: #9cdcfe; }
pre { white-space: pre-wrap; word-break: break-all; margin: 2px 0; }
.status { font-weight: 600; }
.err { color: #f48771; }
.ok { color: #4ec9b0; }
.muted { color: var(--vscode-descriptionForeground); }
</style></head><body>
<h2>Live Emulation — ${escapeHtml(path.basename(elf))}</h2>
<div class="row">
  <span id="arch" class="muted">…</span>
  <span id="pc" class="val"></span>
  <span id="steps" class="muted"></span>
  <span id="ret" class="ok"></span>
  <span id="stop" class="status"></span>
</div>
<div class="row">
  <button id="bStep">Step</button>
  <input id="nStep" type="number" value="1" min="1" title="instructions per step">
  <button id="bRun">Run</button>
  <input id="maxRun" type="number" value="100000" min="1" title="max steps for Run">
  <button id="bReset">Reset</button>
  <button id="bRegs">Refresh regs</button>
  <button id="bClose">Close</button>
</div>
<h3>Registers</h3>
<table id="regs"></table>
<h3>Memory</h3>
<div class="row">
  <span class="muted">read</span>
  <input id="mAddr" type="text" placeholder="0xADDR" style="width:140px">
  <input id="mLen" type="number" value="64" min="1" max="1048576" style="width:80px" title="bytes">
  <button id="bMemRead">Read</button>
</div>
<pre id="mOut" class="muted">—</pre>
<div class="row">
  <span class="muted">write</span>
  <input id="wAddr" type="text" placeholder="0xADDR" style="width:140px">
  <input id="wData" type="text" placeholder="hex bytes, e.g. deadbeef" style="width:240px">
  <button id="bMemWrite">Write</button>
</div>
<div id="msg" class="muted"></div>
<script>
const vscode = acquireVsCodeApi();
const $ = (id) => document.getElementById(id);
function post(o) { vscode.postMessage(Object.assign({ cmd: 'emu' }, o)); }
function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
$('bStep').onclick = () => post({ op: 'step', n: parseInt($('nStep').value, 10) || 1 });
$('bRun').onclick = () => post({ op: 'run', maxSteps: parseInt($('maxRun').value, 10) || 100000 });
$('bReset').onclick = () => post({ op: 'reset' });
$('bClose').onclick = () => post({ op: 'close' });
$('bRegs').onclick = () => post({ op: 'regs' });
$('bMemRead').onclick = () => post({ op: 'memread', addr: $('mAddr').value,
                                   len: parseInt($('mLen').value, 10) || 64 });
$('bMemWrite').onclick = () => post({ op: 'memwrite', addr: $('wAddr').value,
                                     data: $('wData').value });
window.addEventListener('message', (ev) => {
  const m = ev.data;
  if (!m) return;
  if (m.type === 'emuState') renderState(m.state);
  else if (m.type === 'emuMem') renderMem(m);
  else if (m.type === 'emuError') $('msg').innerHTML = '<span class="err">' + esc(m.error) + '</span>';
});
function renderState(s) {
  if (s.closed) {
    $('arch').textContent = 'session closed';
    $('pc').textContent = ''; $('steps').textContent = ''; $('ret').textContent = '';
    $('stop').textContent = ''; $('regs').innerHTML = '';
    $('msg').innerHTML = '<span class="muted">Reopen via "Emulate Live Session".</span>';
    return;
  }
  $('arch').textContent = s.arch || '';
  $('pc').textContent = s.pc !== undefined ? 'pc ' + s.pc : '';
  $('steps').textContent = s.steps !== undefined ? 'steps ' + s.steps : '';
  $('ret').textContent = s.ret ? 'ret ' + s.ret : '';
  const st = $('stop');
  st.textContent = s.stop ? ('stop: ' + s.stop + (s.halted ? ' (halted)' : '')) : '';
  st.className = 'status ' + (s.stop === 'halt' ? 'ok' : (s.stop && s.stop !== 'running' ? 'err' : ''));
  $('msg').innerHTML = s.error ? '<span class="err">' + esc(s.error) + '</span>' : '';
  let rows = '';
  const regs = s.regs || {};
  for (const k of Object.keys(regs)) {
    const v = Array.isArray(regs[k]) ? regs[k].join(' ') : String(regs[k]);
    rows += '<tr><td class="muted">' + esc(k) + '</td><td class="val">' + esc(v) + '</td></tr>';
  }
  $('regs').innerHTML = rows;
}
function renderMem(m) {
  if (m.op === 'read') {
    $('mOut').className = '';
    $('mOut').textContent = (m.addr || '') + '  (' + (m.len || 0) + ' bytes)\\n' + (m.data || '');
  } else {
    $('msg').innerHTML = m.ok
      ? '<span class="ok">wrote ' + (m.written || 0) + ' bytes</span>'
      : '<span class="err">write failed</span>';
  }
}
</script>
</body></html>`;
}

// Fetch the freshest register dump and merge it with the last step/run
// status, then push the combined state to the panel's webview.
async function emuRefresh(elf) {
    const ses = emuSessions.get(elf);
    if (!ses || !ses.panel) return;
    const st = {
        arch: ses.arch, entry: ses.entry, regions: ses.regions,
        closed: !!ses.closed
    };
    if (ses.last) {
        for (const k of ['stop', 'halted', 'ret', 'error', 'pc', 'steps'])
            if (ses.last[k] !== undefined) st[k] = ses.last[k];
    }
    if (!ses.closed) {
        try {
            const rg = await emuCall('emuRegs', { elf });
            st.arch = rg.arch || st.arch;
            st.pc = rg.pc !== undefined ? rg.pc : st.pc;
            st.steps = rg.steps !== undefined ? rg.steps : st.steps;
            st.regs = rg.regs || {};
        } catch (e) {
            st.error = `emuRegs failed: ${e.message}`;
        }
    }
    try { ses.panel.webview.postMessage({ type: 'emuState', state: st }); }
    catch (_) { /* panel gone */ }
}

// Dispatch one webview op ({op:'step'|'run'|'reset'|'close'|'regs'|
// 'memread'|'memwrite', ...}) against the daemon session for `elf`.
async function emuOp(elf, msg) {
    const ses = emuSessions.get(elf);
    if (!ses) return;
    const panel = ses.panel;
    const postErr = (e) => {
        try { panel.webview.postMessage({ type: 'emuError', error: e.message }); }
        catch (_) { /* panel gone */ }
    };
    if (ses.closed && msg.op !== 'close') { postErr(new Error('emulation session is closed')); return; }
    try {
        switch (msg.op) {
            case 'step':
                ses.last = await emuCall('emuStep',
                    { elf, n: Math.max(1, parseInt(msg.n, 10) || 1) });
                break;
            case 'run':
                ses.last = await emuCall('emuRun',
                    { elf, maxSteps: Math.max(1, parseInt(msg.maxSteps, 10) || 100000) });
                break;
            case 'reset':
                ses.last = await emuCall('emuReset', { elf });
                ses.last = { ok: true, stop: 'running', halted: false,
                             pc: ses.last.pc, steps: 0 };
                break;
            case 'regs':
                break; // emuRefresh below re-fetches emuRegs; keep last status
            case 'close': {
                await emuCall('emuClose', { elf });
                ses.closed = true;
                ses.last = null;
                await emuRefresh(elf);
                return;
            }
            case 'memread': {
                const r = await emuCall('emuMemRead',
                    { elf, addr: String(msg.addr || ''),
                      len: Math.max(1, parseInt(msg.len, 10) || 64) });
                panel.webview.postMessage({ type: 'emuMem', op: 'read',
                    addr: r.addr, len: r.len, data: r.data });
                return;
            }
            case 'memwrite': {
                const r = await emuCall('emuMemWrite',
                    { elf, addr: String(msg.addr || ''), data: String(msg.data || '') });
                panel.webview.postMessage({ type: 'emuMem', op: 'write',
                    ok: !!r.ok, written: r.written });
                return;
            }
            default:
                postErr(new Error(`unknown emu op '${msg.op}'`));
                return;
        }
    } catch (e) {
        postErr(e);
        return;
    }
    await emuRefresh(elf);
}

// Create (or reuse) the singleton live-emulation webview panel for `elf`.
function showEmuPanel(elf) {
    let ses = emuSessions.get(elf);
    if (ses && ses.panel) {
        ses.panel.reveal(vscode.ViewColumn.Beside);
        return ses.panel;
    }
    const panel = vscode.window.createWebviewPanel('riscvDecomp.emu',
        `Emulate: ${path.basename(elf)}`, vscode.ViewColumn.Beside,
        { enableScripts: true });
    panel.webview.html = emuPanelHtml(elf);
    panel.onDidDispose(() => {
        const s = emuSessions.get(elf);
        if (s) s.panel = null;
    });
    panel.webview.onDidReceiveMessage((msg) => {
        if (msg && msg.cmd === 'emu') {
            emuOp(elf, msg).catch((e) => log(`emu op failed: ${e.message}`));
        }
    });
    if (!ses) ses = {};
    ses.panel = panel;
    emuSessions.set(elf, ses);
    panel.title = `Emulate: ${path.basename(elf)}`;
    return panel;
}

// "Emulate Live Session" — open an emu* session on the chosen function
// (or the image entry when the <image entry> pseudo-item is picked) and
// show the step/run/register/memory control panel. Requires the --rpc
// daemon; the CLI fallback has no emu* methods.
async function emulateLive(item) {
    let sel = null;
    if (item && item.elf) {
        sel = { elf: item.elf, name: item.func ? item.func.name : null };
    } else {
        const entries = [];
        for (const elf of elfFiles) {
            const bin = bins.get(elf);
            if (bin && bin.functions) {
                for (const f of bin.functions) {
                    entries.push({ elf, name: f.name,
                        label: `${f.name}  (${path.basename(elf)})` });
                }
            }
            entries.push({ elf, name: null, entry: true,
                label: `<image entry>  (${path.basename(elf)})` });
        }
        if (!entries.length) {
            vscode.window.showInformationMessage('No functions discovered. Open a workspace with .elf files and refresh.');
            return;
        }
        const pick = await vscode.window.showQuickPick(entries,
            { placeHolder: 'Select a function to emulate (or the image entry)' });
        if (!pick) return;
        sel = pick;
    }
    const raw = await vscode.window.showInputBox({
        prompt: `Emulate ${sel.name || 'image entry'}: space-separated argument values (decimal or 0x…)`,
        placeHolder: '0 1 2'
    });
    if (raw === undefined) return;
    const args = raw.trim() ? raw.trim().split(/\s+/) : [];
    const params = { elf: sel.elf, args };
    if (sel.name) params.func = sel.name;
    try {
        const open = await emuCall('emuOpen', params);
        const ses = emuSessions.get(sel.elf) || {};
        ses.arch = open.arch;
        ses.entry = open.entry;
        ses.regions = open.regions;
        ses.args = args;
        ses.last = { stop: 'running', halted: false, pc: open.pc, steps: 0 };
        ses.closed = false;
        emuSessions.set(sel.elf, ses);
        showEmuPanel(sel.elf);
        await emuRefresh(sel.elf);
        log(`emuOpen ${sel.name || '<entry>'} @ ${path.basename(sel.elf)}: arch=${open.arch} entry=${open.entry}`);
    } catch (e) {
        vscode.window.showErrorMessage(`Emulate session failed: ${e.message}`);
        log(`emuOpen failed: ${e.message}`);
    }
}

// "Call Hierarchy" — transitive callers + callees of the picked function
// in one panel. Uses the existing callers/callees rpc methods with
// transitive=true (CLI fallback supported via --transitive).
async function callHierarchy(item) {
    const sel = await pickFunction(item);
    if (!sel) return;
    try {
        const [callers, callees] = await Promise.all([
            backend.call('callers', { elf: sel.elf, func: sel.name, transitive: true })
                .catch((e) => `error: ${e.message}`),
            backend.call('callees', { elf: sel.elf, func: sel.name, transitive: true })
                .catch((e) => `error: ${e.message}`),
        ]);
        const body =
            `<h3>Transitive callers</h3>${textBody(String(callers), sel.elf)}` +
            `<h3>Transitive callees</h3>${textBody(String(callees), sel.elf)}`;
        showPanel('callhier', `Call hierarchy: ${sel.name} — ${path.basename(sel.elf)}`,
            body, sel.elf, sel.name);
        lastSel = { elf: sel.elf, name: sel.name, func: sel.func };
    } catch (e) {
        vscode.window.showErrorMessage(`Call hierarchy failed: ${e.message}`);
        log(`callHierarchy ${sel.name} failed: ${e.message}`);
    }
}

async function copyC() {
    if (!lastCText) { vscode.window.showInformationMessage('No pseudo-C to copy yet.'); return; }
    await vscode.env.clipboard.writeText(lastCText);
    vscode.window.showInformationMessage('Pseudo-C copied.');
}

// ---------- status bar: transport + collab op-log ----------

let transportItem = null;
let collabItem = null;
let funcItem = null;

// Status-bar function count across all discovered ELFs. Refreshed after
// every inventory pass; click re-runs Refresh Functions.
function updateFunctionStatus() {
    if (!funcItem) return;
    let n = 0, elfs = 0;
    for (const elf of elfFiles) {
        const bin = bins.get(elf);
        if (bin && Array.isArray(bin.functions) && bin.functions.length) {
            n += bin.functions.length;
            elfs++;
        }
    }
    funcItem.text = n ? `$(symbol-function) decomp: ${n} fn${n === 1 ? '' : 's'}` : '$(symbol-function) decomp: —';
    funcItem.tooltip = n
        ? `${n} function(s) across ${elfs} ELF file(s). Click to refresh.`
        : 'No functions discovered yet. Click to refresh.';
    funcItem.show();
}

function updateTransportStatus(transport) {
    if (!transportItem) return;
    if (transport === 'daemon') {
        transportItem.text = '$(zap) decomp: rpc';
        transportItem.tooltip = 'riscv-decomp: persistent --rpc daemon (JSON-lines stdio)';
    } else {
        transportItem.text = '$(terminal) decomp: cli';
        transportItem.tooltip = 'riscv-decomp: per-invocation CLI fallback';
    }
}

// Refresh the collab status-bar item from `re-collab info <dbFile>`.
// Cheap enough to run on activate and after each edit; debounced via
// collabRefreshing. Hides the item when no .reproj is configured.
async function refreshCollabStatus() {
    if (!collabItem) return;
    const db = dbFilePath();
    if (!db) { collabItem.hide(); lastCollabInfo = null; return; }
    // Keep an open Collab Ops panel in sync — it reads the .reops
    // sidecar directly and does not need the re-collab binary.
    refreshCollabOpsPanel();
    if (collabRefreshing) return;
    collabRefreshing = true;
    try {
        const exe = await resolveCollabExe();
        if (!exe) {
            collabItem.text = '$(warning) collab: re-collab?';
            collabItem.tooltip = `riscvDecomp.dbFile is set (${db}) but no re-collab binary was found. ` +
                'Set riscvDecomp.collabExecutable or place re-collab next to riscv-decomp.';
            collabItem.show();
            return;
        }
        const out = await runProcess(exe, ['info', db], 15000);
        const info = parseCollabInfo(out);
        lastCollabInfo = { db, exe, text: out.trim(), info };
        const conf = info.conflicted ? `, ${info.conflicted} conflicted` : '';
        collabItem.text = info.conflicted
            ? `$(warning) collab: ${info.ops ?? '?'} ops`
            : `$(sync) collab: ${info.ops ?? '?'} ops`;
        collabItem.tooltip = `re-collab op-log for ${path.basename(db)}: ` +
            `${info.ops ?? '?'} ops (${info.live ?? '?'} live${conf}, maxSeq ${info.maxSeq ?? '?'})` +
            '. Click for details.';
        collabItem.show();
    } catch (e) {
        lastCollabInfo = { db, error: e.message };
        collabItem.text = '$(warning) collab: ?';
        collabItem.tooltip = `re-collab info failed for ${db}: ${e.message}`;
        collabItem.show();
    } finally {
        collabRefreshing = false;
    }
}

// "RISC-V Decomp: Show Collaboration Info" — full `re-collab info` output.
async function showCollabInfo() {
    const db = dbFilePath();
    if (!db) {
        vscode.window.showInformationMessage('Set riscvDecomp.dbFile to a .reproj database to view collab op-log info.');
        return;
    }
    const exe = await resolveCollabExe();
    if (!exe) {
        vscode.window.showWarningMessage('re-collab executable not found. Set riscvDecomp.collabExecutable.');
        return;
    }
    try {
        const out = await runProcess(exe, ['info', db], 15000);
        output.appendLine(out.trim());
        output.show(true);
        const info = parseCollabInfo(out);
        vscode.window.showInformationMessage(
            `Collab op-log: ${info.ops ?? '?'} ops, ${info.conflicted ?? '?'} conflicted (maxSeq ${info.maxSeq ?? '?'})`);
    } catch (e) {
        vscode.window.showErrorMessage(`re-collab info failed: ${e.message}`);
    }
}

// ---------- collaboration op-log: .reops sidecar view + sync ----------

// Mirror of SyncEngine::sidecarPathFor (src/collab.cpp): "x.reproj" ->
// "x.reops"; anything else gets ".reops" appended.
function sidecarPathFor(dbPath) {
    return dbPath.endsWith('.reproj')
        ? dbPath.slice(0, dbPath.length - '.reproj'.length) + '.reops'
        : dbPath + '.reops';
}

// Parse the .reops JSON-lines sidecar (operationToJson in src/collab.cpp).
// Tolerant: blank lines are skipped, malformed lines counted in badLines.
// Returns { ops, badLines }; ops are {seq, kind, author, addr, str, target,
// conflicted, ts} in file order.
function parseReops(text) {
    const ops = [];
    let badLines = 0;
    for (const line of String(text).split(/\r?\n/)) {
        const t = line.trim();
        if (!t) continue;
        try {
            const j = JSON.parse(t);
            if (!j || typeof j !== 'object' || Array.isArray(j)) { badLines++; continue; }
            ops.push({
                seq: typeof j.seq === 'number' ? j.seq : null,
                kind: typeof j.kind === 'string' ? j.kind : '?',
                author: typeof j.author === 'string' ? j.author : '?',
                addr: typeof j.addr === 'string' ? j.addr : '',
                str: typeof j.str === 'string' ? j.str : '',
                target: typeof j.target === 'string' ? j.target : '',
                conflicted: j.conflicted === true,
                ts: typeof j.ts === 'number' ? j.ts : null
            });
        } catch (_) { badLines++; }
    }
    return { ops, badLines };
}

// One-line summary of an op for the ops panel.
function describeOp(op) {
    const bits = [`#${op.seq === null ? '?' : op.seq}`, op.kind];
    if (op.addr) bits.push(op.addr);
    const what = op.str || op.target;
    if (what) bits.push(what);
    bits.push(`by ${op.author}`);
    if (op.conflicted) bits.push('(conflicted — lost its key)');
    return bits.join(' ');
}

// Reads + renders the .reops sidecar for `db`. Returns
// { sidecar, title, body, stats } or null when the sidecar is unreadable.
function collabOpsHtml(db) {
    const sidecar = sidecarPathFor(db);
    const fs = require('fs');
    let text;
    try {
        text = fs.readFileSync(sidecar, 'utf8');
    } catch (_) {
        return null;
    }
    const { ops, badLines } = parseReops(text);
    const conflicted = ops.filter((o) => o.conflicted).length;
    const live = ops.length - conflicted;
    const rows = ops.slice().reverse().map((o) =>
        `<tr class="${o.conflicted ? 'conf' : ''}">` +
        `<td>#${o.seq === null ? '?' : o.seq}</td>` +
        `<td>${escapeHtml(o.kind)}</td>` +
        `<td>${escapeHtml(o.addr)}</td>` +
        `<td>${escapeHtml(o.str || o.target)}</td>` +
        `<td>${escapeHtml(o.author)}</td>` +
        `<td>${o.conflicted ? 'conflicted' : 'live'}</td></tr>`
    ).join('\n');
    const body =
        `<style>table{border-collapse:collapse;font-size:12px}` +
        `td,th{border:1px solid var(--vscode-panel-border,#444);padding:2px 8px;text-align:left}` +
        `tr.conf td{opacity:.55;text-decoration:line-through}` +
        `th{color:var(--vscode-descriptionForeground)}</style>` +
        `<p>${ops.length} op(s): ${live} live, ${conflicted} conflicted` +
        `${badLines ? `, ${badLines} unparseable line(s)` : ''} — ` +
        `${escapeHtml(path.basename(sidecar))}</p>` +
        `<table><tr><th>seq</th><th>kind</th><th>addr</th><th>payload</th>` +
        `<th>author</th><th>state</th></tr>\n${rows}</table>`;
    return {
        sidecar,
        title: `Collab Ops: ${path.basename(db)} — ${sidecar}`,
        body,
        stats: { ops: ops.length, live, conflicted, badLines }
    };
}

// Re-render an already-open collabops panel in place (no focus steal).
// Called from refreshCollabStatus so edits/syncs stay visible.
function refreshCollabOpsPanel() {
    const st = panels.collabops;
    const db = dbFilePath();
    if (!st || !st.panel || !db) return;
    const html = collabOpsHtml(db);
    if (!html) return; // no sidecar yet — leave the stale view alone
    st.panel.title = html.title;
    st.panel.webview.html = panelHtml('collabops', html.title, html.body);
    lastCollabInfo = Object.assign({ db, sidecar: html.sidecar }, html.stats);
}

// "RISC-V Decomp: Show Collaboration Ops" — renders the .reops op log
// (live vs conflicted ops, per-author) in a webview panel. Reads the
// sidecar file directly; no re-collab round-trip needed for the view.
async function showCollabOps() {
    const db = dbFilePath();
    if (!db) {
        vscode.window.showInformationMessage('Set riscvDecomp.dbFile to a .reproj database to view collaboration ops.');
        return;
    }
    const sidecar = sidecarPathFor(db);
    const html = collabOpsHtml(db);
    if (!html) {
        vscode.window.showInformationMessage(
            `No op-log sidecar yet (${path.basename(sidecar)}). ` +
            'Rename/Set Type edits recorded via --db-*/the rpc daemon will create it.');
        return;
    }
    showPanel('collabops', html.title, html.body, null, null);
    lastCollabInfo = Object.assign({ db, sidecar: html.sidecar }, html.stats);
}

// Run a re-collab subcommand against riscvDecomp.dbFile; refresh the
// status-bar summary afterwards. Returns true on success.
async function runCollabCmd(sub, args, label) {
    const db = dbFilePath();
    if (!db) {
        vscode.window.showInformationMessage('Set riscvDecomp.dbFile to a .reproj database first.');
        return false;
    }
    const exe = await resolveCollabExe();
    if (!exe) {
        vscode.window.showWarningMessage('re-collab executable not found. Set riscvDecomp.collabExecutable.');
        return false;
    }
    try {
        const out = await runProcess(exe, [sub, db, ...args], 120000);
        log(`re-collab ${sub} ${args.join(' ')} -> ${db}: ${out.trim()}`);
        vscode.window.showInformationMessage(`Collab ${label}: ${out.trim().split(/\r?\n/).pop()}`);
        refreshCollabStatus();
        return true;
    } catch (e) {
        vscode.window.showErrorMessage(`re-collab ${sub} failed: ${e.message}`);
        return false;
    }
}

// "RISC-V Decomp: Export Collab Ops" — write the db's op log to a
// .reops delta file for sharing (re-collab export DB OUT [--since N]).
async function collabExport() {
    const db = dbFilePath();
    if (!db) {
        vscode.window.showInformationMessage('Set riscvDecomp.dbFile to a .reproj database first.');
        return;
    }
    const base = db.replace(/\.reproj$/i, '');
    const uri = await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(`${base}.export.reops`),
        filters: { 're-collab delta': ['reops'], 'All files': ['*'] },
        saveLabel: 'Export Op-Log Delta'
    });
    if (!uri) return;
    const since = await vscode.window.showInputBox({
        prompt: 'Export ops with seq > N (blank = full log)',
        placeHolder: '0',
        validateInput: (s) => (!s.trim() || /^\d+$/.test(s.trim())) ? null : 'Expected a non-negative integer'
    });
    if (since === undefined) return;
    const args = [uri.fsPath];
    if (since.trim()) args.push('--since', since.trim());
    await runCollabCmd('export', args, 'export');
}

// "RISC-V Decomp: Import Collab Ops" — merge a remote .reops delta into
// the configured db (re-collab import DB IN; LWW conflicts resolved).
async function collabImport() {
    const uris = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { 're-collab delta': ['reops', 'json', 'txt'], 'All files': ['*'] },
        openLabel: 'Import Op-Log Delta'
    });
    if (!uris || !uris.length) return;
    await runCollabCmd('import', [uris[0].fsPath], 'import');
    // Imported ops may have changed conflict state — refresh the view too.
    if (panels.collabops?.panel) showCollabOps();
}

// "RISC-V Decomp: Sync Collab Ops" — push local sidecar ops to a
// re-server and pull the merged log back (re-collab sync DB --host --port).
async function collabSync() {
    const host = await vscode.window.showInputBox({
        prompt: 're-server host',
        value: '127.0.0.1',
        validateInput: (s) => (s.trim() ? null : 'Host required')
    });
    if (host === undefined || !host.trim()) return;
    const port = await vscode.window.showInputBox({
        prompt: 're-server port',
        placeHolder: 'e.g. 47000',
        validateInput: (s) => (/^\d+$/.test(s.trim()) && +s.trim() > 0 && +s.trim() <= 65535)
            ? null : 'Port must be 1-65535'
    });
    if (port === undefined || !/^\d+$/.test(port.trim())) return;
    await runCollabCmd('sync', ['--host', host.trim(), '--port', port.trim()], 'sync');
    if (panels.collabops?.panel) showCollabOps();
}

function activate(context) {
    if (!vscode) throw new Error('vscode API unavailable — extension.js must run inside VS Code');
    providerContext = context;
    output = vscode.window.createOutputChannel('RISC-V Decomp');
    provider = new FunctionsProvider();
    context.subscriptions.push(vscode.window.registerTreeDataProvider(VIEW_ID, provider));
    context.subscriptions.push(output);

    // Status bar: which transport is live + collab op-log summary.
    transportItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 20);
    transportItem.text = '$(sync) decomp: …';
    transportItem.tooltip = 'riscv-decomp transport (click to open the RISC-V Decomp output channel)';
    transportItem.command = 'riscvDecomp.showLog';
    transportItem.show();
    context.subscriptions.push(transportItem);
    collabItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 19);
    collabItem.command = 'riscvDecomp.collabInfo';
    context.subscriptions.push(collabItem);
    funcItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 18);
    funcItem.command = 'riscvDecomp.refresh';
    funcItem.text = '$(symbol-function) decomp: …';
    funcItem.tooltip = 'Discovered function count (click to refresh)';
    funcItem.show();
    context.subscriptions.push(funcItem);

    backend = new Backend({
        resolveExe,
        rpcTimeoutMs,
        cliTimeoutMs: timeoutMs,
        getOverrides: (elf) => (bins.get(elf) || {}).overrides || { renames: {}, types: {} },
        log,
        onError: (m) => log(`daemon: ${m}`),
        onTransport: updateTransportStatus
    });
    context.subscriptions.push({ dispose: () => backend.daemon.kill() });

    const reg = (cmd, fn) => context.subscriptions.push(vscode.commands.registerCommand(cmd, fn));

    reg('riscvDecomp.refresh', async () => { await discoverElfs(); await refreshInventory(); });
    reg('riscvDecomp.decompile', (item) => decompile(item, false));
    reg('riscvDecomp.decompileCallees', (item) => decompile(item, true));
    reg('riscvDecomp.disassemble', (item) => disassemble(item));
    reg('riscvDecomp.xrefs', (item) => xrefs(item));
    reg('riscvDecomp.navigate', (item) => (item && item.func) ? decompile(item, false) : navigateAtCursor());
    reg('riscvDecomp.gotoDefinition', () => gotoDefinitionAtCursor());
    reg('riscvDecomp.renameSymbol', () => renameAtCursor());
    reg('riscvDecomp.syncViews', () => syncViews());
    reg('riscvDecomp.rename', (item) => setOverride(item, 'rename'));
    reg('riscvDecomp.typeOverride', (item) => setOverride(item, 'type'));
    reg('riscvDecomp.emulate', (item) => emulate(item));
    reg('riscvDecomp.emulateLive', (item) => emulateLive(item));
    reg('riscvDecomp.callHierarchy', (item) => callHierarchy(item));
    reg('riscvDecomp.copyC', () => copyC());
    reg('riscvDecomp.showLog', () => output.show(true));
    reg('riscvDecomp.collabInfo', () => showCollabInfo());
    reg('riscvDecomp.collabOps', () => showCollabOps());
    reg('riscvDecomp.collabExport', () => collabExport());
    reg('riscvDecomp.collabImport', () => collabImport());
    reg('riscvDecomp.collabSync', () => collabSync());
    reg('riscvDecomp.clearOverrides', async () => {
        const yes = await vscode.window.showWarningMessage('Clear all rename/type overrides?', { modal: true }, 'Clear');
        if (yes !== 'Clear') return;
        for (const bin of bins.values()) bin.overrides = { renames: {}, types: {} };
        await providerContext.workspaceState.update('overrides', {});
        hoverCache.clear();
        vscode.window.showInformationMessage('Overrides cleared.');
    });

    // Auto-discover + initial inventory on activation.
    (async () => {
        await discoverElfs();
        loadOverrides();
        if (elfFiles.length) await refreshInventory();
        else log('no .elf files in workspace');
        refreshCollabStatus();
    })();
}

function deactivate() { if (backend) backend.daemon.kill(); }

module.exports = {
    activate, deactivate,
    // exported for vscode/selftest.js (plain node, no vscode API)
    DaemonClient, Backend, cliArgs, extractDisasm, linkifyFunctions, highlightC, highlightAsm,
    parseCollabInfo, parseReops, describeOp, sidecarPathFor,
    findFunction, formatEmulateRun, parseAddrNum, findFuncByRef, lookupFromInventory
};
