// riscv-decomp VS Code extension.
// Thin client over the riscv-decomp CLI: discovers *.elf files in the
// workspace, lists functions via `--json`, and renders pseudo-C in a
// webview panel. Rename/type overrides are kept per-workspace in
// workspaceState and passed as --rename/--type on every invocation.

const vscode = require('vscode');
const cp = require('child_process');
const path = require('path');

const VIEW_ID = 'riscvDecomp.functions';
const TIMEOUT_FALLBACK = 120000;

let output;
let provider;
let exePath = null;
let elfFiles = [];
// elf fsPath -> { functions: [{name, addr, size}], overrides: {renames: {}, types: {}} }
const bins = new Map();
// panel -> last pseudo-C text is overkill; keep the most recent source.
let lastCText = null;

function log(msg) {
    output.appendLine(`[${new Date().toLocaleTimeString()}] ${msg}`);
}

// ---------- executable resolution ----------

async function resolveExe() {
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
    return vscode.workspace.getConfiguration('riscvDecomp').get('timeoutMs') || TIMEOUT_FALLBACK;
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
            const out = await runProcess(exe, ['--json', elf], timeoutMs());
            const inv = JSON.parse(out);
            bin.functions = inv.functions || [];
            bin.entry = inv.entry;
            log(`${path.basename(elf)}: ${bin.functions.length} functions`);
        } catch (e) {
            bin.functions = [];
            bin.error = e.message;
            log(`${path.basename(elf)}: inventory failed — ${e.message}`);
        }
    }
    provider?.refresh();
}

function overrideArgs(bin) {
    const args = [];
    for (const [oldName, newName] of Object.entries(bin.overrides.renames))
        args.push('--rename', `${oldName}=${newName}`);
    for (const [fn, sig] of Object.entries(bin.overrides.types))
        args.push('--type', `${fn}=${sig}`);
    return args;
}

async function decompileText(elf, funcName, withCallees) {
    const exe = await resolveExe();
    if (!exe) throw new Error('riscv-decomp executable not found');
    const bin = bins.get(elf) || { overrides: { renames: {}, types: {} } };
    const args = [...overrideArgs(bin)];
    if (withCallees) args.push('--with-callees');
    args.push('--func', funcName, elf);
    return runProcess(exe, args, timeoutMs());
}

// ---------- tree provider ----------

class FunctionItem extends vscode.TreeItem {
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
}

class FunctionsProvider {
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
}

// ---------- webview ----------

function escapeHtml(s) {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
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

function showPseudoC(title, src) {
    lastCText = src;
    const panel = vscode.window.createWebviewPanel('riscvDecomp.c', title,
        vscode.ViewColumn.Beside, { enableScripts: false });
    panel.webview.html = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
body { font-family: 'Cascadia Code', Consolas, monospace; font-size: 13px; margin: 0; padding: 12px; }
pre { margin: 0; white-space: pre-wrap; word-break: break-word; }
.kw { color: #569cd6; font-weight: 600; }
.str { color: #ce9178; }
.com { color: #6a9955; font-style: italic; }
</style></head><body><pre>${highlightC(src)}</pre></body></html>`;
}

// ---------- commands ----------

async function pickFunction(item) {
    if (item && item.func) return { elf: item.elf, name: item.func.name };
    const entries = [];
    for (const elf of elfFiles) {
        const bin = bins.get(elf);
        if (!bin || !bin.functions) continue;
        for (const f of bin.functions) entries.push({ elf, name: f.name, label: `${f.name}  (${path.basename(elf)})` });
    }
    if (!entries.length) {
        vscode.window.showInformationMessage('No functions discovered. Open a workspace with .elf files and refresh.');
        return null;
    }
    const pick = await vscode.window.showQuickPick(entries, { placeHolder: 'Select a function to decompile' });
    return pick ? { elf: pick.elf, name: pick.name } : null;
}

async function decompile(item, withCallees) {
    const sel = await pickFunction(item);
    if (!sel) return;
    try {
        const src = await decompileText(sel.elf, sel.name, withCallees);
        showPseudoC(`${sel.name}${withCallees ? ' + callees' : ''} — ${path.basename(sel.elf)}`, src);
    } catch (e) {
        vscode.window.showErrorMessage(`Decompile failed: ${e.message}`);
        log(`decompile ${sel.name} failed: ${e.message}`);
    }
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

async function setOverride(item, kind) {
    const sel = await pickFunction(item);
    if (!sel) return;
    const bin = bins.get(sel.elf) || { overrides: { renames: {}, types: {} } };
    bins.set(sel.elf, bin);
    // Pre-fill the input with the current name for convenience
    const ov = await promptOverride(kind);
    if (!ov) return;
    const table = kind === 'rename' ? bin.overrides.renames : bin.overrides.types;
    table[ov.key] = ov.val;
    persistOverrides(sel.elf, bin.overrides);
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

let providerContext = null;

async function emulate(item) {
    const sel = await pickFunction(item);
    if (!sel) return;
    const raw = await vscode.window.showInputBox({
        prompt: `Emulate ${sel.name}: space-separated a0..a7 args (decimal or 0x…)`,
        placeHolder: '0 1 2'
    });
    if (raw === undefined) return;
    const args = raw.trim() ? raw.trim().split(/\s+/) : [];
    try {
        const exe = await resolveExe();
        const bin = bins.get(sel.elf) || { overrides: { renames: {}, types: {} } };
        const out = await runProcess(exe, [...overrideArgs(bin), '--emulate', sel.name, ...args, sel.elf], timeoutMs());
        vscode.window.showInformationMessage(`${sel.name}(${args.join(', ')}) → ${out.trim()}`);
    } catch (e) {
        vscode.window.showErrorMessage(`Emulate failed: ${e.message}`);
    }
}

async function copyC() {
    if (!lastCText) { vscode.window.showInformationMessage('No pseudo-C to copy yet.'); return; }
    await vscode.env.clipboard.writeText(lastCText);
    vscode.window.showInformationMessage('Pseudo-C copied.');
}

function activate(context) {
    providerContext = context;
    output = vscode.window.createOutputChannel('RISC-V Decomp');
    provider = new FunctionsProvider();
    context.subscriptions.push(vscode.window.registerTreeDataProvider(VIEW_ID, provider));
    context.subscriptions.push(output);

    const reg = (cmd, fn) => context.subscriptions.push(vscode.commands.registerCommand(cmd, fn));

    reg('riscvDecomp.refresh', async () => { await discoverElfs(); await refreshInventory(); });
    reg('riscvDecomp.decompile', (item) => decompile(item, false));
    reg('riscvDecomp.decompileCallees', (item) => decompile(item, true));
    reg('riscvDecomp.rename', (item) => setOverride(item, 'rename'));
    reg('riscvDecomp.typeOverride', (item) => setOverride(item, 'type'));
    reg('riscvDecomp.emulate', (item) => emulate(item));
    reg('riscvDecomp.copyC', () => copyC());
    reg('riscvDecomp.clearOverrides', async () => {
        const yes = await vscode.window.showWarningMessage('Clear all rename/type overrides?', { modal: true }, 'Clear');
        if (yes !== 'Clear') return;
        for (const bin of bins.values()) bin.overrides = { renames: {}, types: {} };
        await providerContext.workspaceState.update('overrides', {});
        vscode.window.showInformationMessage('Overrides cleared.');
    });

    // Auto-discover + initial inventory on activation.
    (async () => {
        await discoverElfs();
        loadOverrides();
        if (elfFiles.length) await refreshInventory();
        else log('no .elf files in workspace');
    })();
}

function deactivate() { }

module.exports = { activate, deactivate };
