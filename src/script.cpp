// ScriptContext implementation (Phase 7 first slice) — see
// include/dc/script.hpp for the design notes. Every operation delegates
// to the same dc_* entry points the CLI uses; nothing here re-implements
// engine logic.

#include "dc/script.hpp"

#include "dc/arch.hpp"
#include "dc/cfg.hpp"
#include "dc/disasm.hpp"
#include "dc/emit.hpp"
#include "dc/passes.hpp"
#include "dc/plugin.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <system_error>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

// ---- small parsing helpers (script-local; the CLI's clidetail parsers
// are not part of libdc) ----------------------------------------------

// Parses "0x<hex>" or a decimal address. Returns false on junk.
bool parseAddr(const std::string& s, Addr& out) {
    if (s.empty()) return false;
    const bool hex = s.size() > 2 && s[0] == '0' &&
                     (s[1] == 'x' || s[1] == 'X');
    const char* first = s.data() + (hex ? 2 : 0);
    if (*first == '\0') return false;
    uint64_t v = 0;
    const auto res = std::from_chars(first, s.data() + s.size(), v,
                                     hex ? 16 : 10);
    if (res.ec != std::errc() || res.ptr != s.data() + s.size()) return false;
    out = static_cast<Addr>(v);
    return true;
}

std::string trim(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

// Minimal --type grammar: `void` | TYPE | TYPE(p0,p1,...) | void(...).
// Mirrors clidetail::parseSigOverride's shape minus the --retypes
// vocabulary (archive type resolution stays a CLI/db concern — setType
// persists the raw spec through ReprojDb::retype for that path).
bool parseSig(const std::string& spec, SigOverride& out, std::string& error) {
    out = SigOverride{};
    const std::string s = trim(spec);
    if (s.empty()) {
        error = "empty signature";
        return false;
    }
    // Split off the parameter list at the first '('.
    const size_t paren = s.find('(');
    std::string head = trim(paren == std::string::npos ? s : s.substr(0, paren));
    std::string params;
    bool hasParens = false;
    if (paren != std::string::npos) {
        if (s.back() != ')') {
            error = "signature parameter list must end with ')'";
            return false;
        }
        hasParens = true;
        params = s.substr(paren + 1, s.size() - paren - 2);
    }
    if (head == "void") {
        out.returnsValue = false;
    } else {
        out.returnsValue = true;
        out.hasRetType = true;
        out.retType = head;
    }
    if (hasParens) {
        out.hasParams = true;
        // Top-level comma split (no nesting — type tokens never contain
        // unbalanced commas in the supported grammar).
        size_t start = 0;
        while (true) {
            const size_t comma = params.find(',', start);
            const std::string tok = trim(params.substr(
                start, comma == std::string::npos ? std::string::npos
                                                 : comma - start));
            if (tok == "...") {
                out.variadic = true;
            } else if (!tok.empty()) {
                out.params.push_back(tok);
            }
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
        // A trailing "..." already set variadic; a "..." anywhere also
        // implies the parameter list continues — nothing else to do.
    }
    return true;
}

// Canonical typestr rendering of a db-persisted SigOverride (the
// functions.proto extras channel) — the inverse of parseSig's grammar:
// "void" | "TYPE" | "TYPE(p0,p1,...)" with "..." = variadic. Used by
// signatureOf() so plugin signature queries see the same spelling the
// setType() grammar accepts.
std::string renderSigOverride(const SigOverride& o) {
    std::string s;
    if (o.returnsValue) {
        // A return-value override without an explicit type renders as
        // "auto" — parseSig accepts any head token as the return type.
        s = (o.hasRetType && !o.retType.empty()) ? o.retType : "auto";
    } else {
        s = "void";
    }
    if (o.hasParams) {
        s += '(';
        for (size_t i = 0; i < o.params.size(); ++i) {
            if (i != 0) s += ", ";
            s += o.params[i];
        }
        if (o.variadic) {
            if (!o.params.empty()) s += ", ";
            s += "...";
        }
        s += ')';
    }
    return s;
}

std::string hexBytes(std::span<const uint8_t> bytes, size_t maxChars = 48) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    const size_t n = std::min(bytes.size(), static_cast<size_t>(16));
    for (size_t i = 0; i < n; ++i) {
        if (i) out += ' ';
        out += kHex[bytes[i] >> 4];
        out += kHex[bytes[i] & 0xf];
    }
    if (bytes.size() > n) out += " ...";
    (void)maxChars;
    return out;
}

}  // namespace

// Impl must be defined at dc scope — a nested class cannot be defined
// inside an anonymous namespace. The helpers above stay file-local.
struct ScriptContext::Impl {
    std::string label;
    BinaryImage img;
    // Pristine symbol table captured before session renames mutate img.
    // Database undo/redo and existing-project attach use this as the
    // baseline when deciding which db function names are true overrides.
    std::vector<ImageSymbol> originalSymbols;
    // Constructed once img is final — ImageProgramView references img.
    std::unique_ptr<ImageProgramView> view;
    std::optional<ReprojDb> db;
    Analyzer analyzer;
    std::string dbPath;

    // Session-level analyst state that survives without a database.
    std::unordered_map<Addr, std::string> renames;   // addr -> name
    TypeOverrides typeOverrides;                      // addr -> SigOverride
    // Raw setType() typestrs keyed like typeOverrides — signatureOf()
    // returns these verbatim (the SigOverride alone cannot reproduce
    // the analyst's original spelling).
    std::unordered_map<Addr, std::string> typeOverrideText;

    // Stripped-image discovery cache (lazy; view.discoveredSymbols() is
    // always empty on ImageProgramView).
    mutable bool discoveredDone = false;
    mutable std::vector<ElfSymbol> discovered;
    mutable bool haveArch = false;
    mutable const ArchInfo* archInfo = nullptr;

    // Hook registry.
    std::unordered_map<uint64_t, std::pair<ScriptEvent, ScriptHook>> hooks;
    uint64_t nextHookId = 1;

    // C-ABI plugin manager (dc/plugin.hpp). Bound back to the owning
    // ScriptContext by its constructor so host callbacks reach us.
    PluginManager plugins;

    explicit Impl(BinaryImage image, std::string lbl)
        : label(std::move(lbl)), img(std::move(image)) {
        originalSymbols = img.symbols;
        view = std::make_unique<ImageProgramView>(img);
        archInfo = archById(view->arch());
        haveArch = archInfo != nullptr;
    }

    const ArchInfo* arch() const { return haveArch ? archInfo : nullptr; }

    std::string baselineFunctionName(Addr addr) const {
        for (const ImageSymbol& s : originalSymbols) {
            if (s.value == addr &&
                (s.kind == SymbolKind::Function ||
                 s.kind == SymbolKind::Label))
                return s.name;
        }
        for (const ElfSymbol& s : discovered)
            if (s.value == addr) return s.name;
        return {};
    }

    // Rebuild the session-visible rename/type overrides from the attached
    // database. ReprojDb owns durable undo/redo state; the session maps are
    // only a view cache over it once a db is attached. Without this resync,
    // undoing a rename or retype replayed the database correctly while the
    // scripting queries and emitter kept using the pre-undo session value.
    Result<void> syncSessionFromDb() {
        if (!db) return Result<void>::success();
        ensureDiscovered();
        auto rows = db->functions();
        if (!rows) return Result<void>::failure(rows.error);

        renames.clear();
        typeOverrides.clear();
        typeOverrideText.clear();
        img.symbols = originalSymbols;

        for (const FunctionRow& f : *rows) {
            if (!f.name.empty()) {
                const std::string base = baselineFunctionName(f.addr);
                if (f.name != base) renames[f.addr] = f.name;
                for (auto& s : img.symbols) {
                    if (s.value == f.addr &&
                        (s.kind == SymbolKind::Function ||
                         s.kind == SymbolKind::Label))
                        s.name = f.name;
                }
            }

            char key[40];
            std::snprintf(key, sizeof key, "fn_type_0x%llx",
                          static_cast<unsigned long long>(f.addr));
            auto tid = db->getMeta(key);
            if (!tid) return Result<void>::failure(tid.error);
            if (!tid->has_value() || (*tid)->empty()) continue;
            uint64_t id = 0;
            try {
                id = std::stoull(**tid);
            } catch (...) {
                continue;
            }
            auto blob = db->getType(id);
            if (!blob) return Result<void>::failure(blob.error);
            if (!blob->has_value() || (*blob)->empty()) continue;
            const std::string text((*blob)->begin(), (*blob)->end());
            SigOverride ov;
            std::string error;
            if (parseSig(text, ov, error)) {
                typeOverrides[f.addr] = ov;
                typeOverrideText[f.addr] = text;
            }
        }
        return Result<void>::success();
    }

    // Adopt an opened db and synchronize durable analyst state into the
    // session view. Edits made before attach have no durable home yet, so
    // they are overlaid again after the db baseline is reconstructed.
    Result<void> adoptDb(ReprojDb&& opened, const std::string& path) {
        const auto pendingRenames = renames;
        const auto pendingTypes = typeOverrides;
        const auto pendingTypeText = typeOverrideText;
        db.emplace(std::move(opened));
        dbPath = path;
        if (auto synced = syncSessionFromDb(); !synced) {
            db.reset();
            dbPath.clear();
            return synced;
        }
        for (const auto& [addr, name] : pendingRenames) {
            renames[addr] = name;
            for (auto& s : img.symbols) {
                if (s.value == addr &&
                    (s.kind == SymbolKind::Function ||
                     s.kind == SymbolKind::Label))
                    s.name = name;
            }
        }
        for (const auto& [addr, ov] : pendingTypes) typeOverrides[addr] = ov;
        for (const auto& [addr, text] : pendingTypeText)
            typeOverrideText[addr] = text;
        return Result<void>::success();
    }

    // Merged defined-function list: view symbols plus lazily discovered
    // traversal results, deduplicated by entry address, rename overrides
    // applied. Returned by value — callers may mutate freely.
    // Non-const: the openReproj fallback reads through ReprojDb.
    std::vector<ElfSymbol> functions() {
        ensureDiscovered();
        std::vector<ElfSymbol> out;
        out.reserve(view->functions().size() + discovered.size());
        std::unordered_set<Addr> seen;
        for (const ElfSymbol* s : view->functions()) {
            ElfSymbol c = *s;
            if (auto it = renames.find(c.value); it != renames.end())
                c.name = it->second;
            seen.insert(c.value);
            out.push_back(std::move(c));
        }
        for (const ElfSymbol& s : discovered) {
            if (!seen.insert(s.value).second) continue;
            ElfSymbol c = s;
            if (auto it = renames.find(c.value); it != renames.end())
                c.name = it->second;
            out.push_back(std::move(c));
        }
        // Image-less context (openReproj): serve the database's function
        // rows so queries still answer.
        if (out.empty() && db) {
            if (auto rows = db->functions()) {
                for (const FunctionRow& f : *rows) {
                    ElfSymbol c;
                    c.name = f.name.empty()
                                 ? "sub_" + std::to_string(f.addr)
                                 : f.name;
                    c.value = f.addr;
                    c.size = f.end > f.addr ? f.end - f.addr : 0;
                    c.info = 0x12;
                    if (auto it = renames.find(c.value); it != renames.end())
                        c.name = it->second;
                    out.push_back(std::move(c));
                }
            }
        }
        std::sort(out.begin(), out.end(),
                  [](const ElfSymbol& a, const ElfSymbol& b) {
                      return a.value < b.value;
                  });
        return out;
    }

    void ensureDiscovered() const {
        if (discoveredDone) return;
        discoveredDone = true;
        if (!view->functions().empty()) return;  // symbolized image
        if (auto disc = discoverFunctions(*view)) {
            discovered = std::move(disc.value);
        }
        if (discovered.empty() && view->entry() != 0) {
            ElfSymbol e;
            e.name = "entry";
            e.value = view->entry();
            e.size = 0;
            e.info = 0x12;  // STB_GLOBAL | STT_FUNC (same as CLI fallback)
            discovered.push_back(std::move(e));
        }
    }

    // Function lookup shared by decompile()/setType(): address first,
    // then exact name, then unique substring. Returns an owning copy so
    // callers can patch the name before buildFunction.
    Result<ElfSymbol> resolve(const std::string& nameOrAddr) {
        Addr addr = 0;
        if (parseAddr(nameOrAddr, addr)) {
            // Exact start, then containment inside a sized symbol.
            for (const ElfSymbol& s : functions()) {
                if (s.value == addr) return Result<ElfSymbol>::success(s);
            }
            for (const ElfSymbol& s : functions()) {
                if (s.size != 0 && addr > s.value && addr - s.value < s.size)
                    return Result<ElfSymbol>::success(s);
            }
            if (const ElfSymbol* at = view->functionAt(addr)) {
                ElfSymbol c = *at;
                if (auto it = renames.find(c.value); it != renames.end())
                    c.name = it->second;
                return Result<ElfSymbol>::success(std::move(c));
            }
            return Result<ElfSymbol>::failure(
                "no function at address 0x" + [&] {
                    char buf[16];
                    std::snprintf(buf, sizeof buf, "%llx",
                                  static_cast<unsigned long long>(addr));
                    return std::string(buf);
                }());
        }
        const auto fns = functions();
        for (const ElfSymbol& s : fns) {
            if (s.name == nameOrAddr)
                return Result<ElfSymbol>::success(s);
        }
        std::vector<const ElfSymbol*> matches;
        for (const ElfSymbol& s : fns) {
            if (s.name.find(nameOrAddr) != std::string::npos)
                matches.push_back(&s);
        }
        if (matches.size() == 1)
            return Result<ElfSymbol>::success(*matches.front());
        if (matches.size() > 1)
            return Result<ElfSymbol>::failure(
                "ambiguous function name '" + nameOrAddr + "'");
        return Result<ElfSymbol>::failure(
            "no function matches '" + nameOrAddr + "'");
    }

    static ScriptFunctionInfo info(const ElfSymbol& s) {
        ScriptFunctionInfo i;
        i.addr = s.value;
        i.name = s.name;
        i.size = s.size;
        return i;
    }
};

// ---- ScriptContext ------------------------------------------------------

ScriptContext::~ScriptContext() = default;
ScriptContext::ScriptContext(ScriptContext&& o) noexcept
    : impl_(std::move(o.impl_)) {
    // Plugin host callbacks hold `this` — rebind after the move.
    if (impl_) impl_->plugins.bind(this);
}
ScriptContext& ScriptContext::operator=(ScriptContext&& o) noexcept {
    if (this != &o) {
        impl_ = std::move(o.impl_);
        if (impl_) impl_->plugins.bind(this);
    }
    return *this;
}
ScriptContext::ScriptContext(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {
    impl_->plugins.bind(this);
}

Result<ScriptContext> ScriptContext::open(const std::string& path,
                                          const ScriptOpenOptions& opts) {
    Result<BinaryImage> img;
    if (opts.rawBase) {
        RawImageOptions raw;
        raw.base = *opts.rawBase;
        raw.endian = opts.endian;
        raw.arch = opts.arch;
        img = BinaryImage::loadRawImage(path, raw);
    } else {
        img = BinaryImage::load(path);
    }
    if (!img) return Result<ScriptContext>::failure(img.error);
    return fromImage(std::move(img.value), path);
}

Result<ScriptContext> ScriptContext::fromImage(BinaryImage image,
                                               std::string label) {
    // Eager arch gate: a view whose arch has no ArchInfo descriptor can
    // never decompile — fail at construction, not mid-script.
    ImageProgramView probe(image);
    if (!archById(probe.arch())) {
        return Result<ScriptContext>::failure(
            "unsupported architecture (arch id " +
            std::to_string(static_cast<int>(probe.arch())) + ")");
    }
    auto impl = std::make_unique<Impl>(std::move(image), std::move(label));
    return Result<ScriptContext>::success(ScriptContext(std::move(impl)));
}

Result<ScriptContext> ScriptContext::fromImageAnyArch(
        BinaryImage image, std::string label) {
    // No arch gate: the Impl tolerates a missing ArchInfo (haveArch =
    // false) so image/function queries, db mutations, and plugin host
    // services still work for registry-resolved arches (plugin ids,
    // SLEIGH). decompile() reports the missing descriptor cleanly.
    auto impl = std::make_unique<Impl>(std::move(image), std::move(label));
    return Result<ScriptContext>::success(ScriptContext(std::move(impl)));
}

Result<ScriptContext> ScriptContext::openReproj(const std::string& path) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) {
        return Result<ScriptContext>::failure(
            "no such file '" + path + "'");
    }
    auto opened = ReprojDb::open(path);
    if (!opened) return Result<ScriptContext>::failure(opened.error);
    // Image-less context: a minimal empty image keeps view() legal while
    // every image query reports "no bytes". db-only operations work.
    BinaryImage img;
    img.setArch(ArchId::RV32);
    auto impl = std::make_unique<Impl>(std::move(img), path);
    impl->db.emplace(std::move(opened.value));
    impl->dbPath = path;
    return Result<ScriptContext>::success(ScriptContext(std::move(impl)));
}

const BinaryImage& ScriptContext::image() const { return impl_->img; }
const ProgramView& ScriptContext::view() const { return *impl_->view; }
ArchId ScriptContext::arch() const { return impl_->view->arch(); }
Addr ScriptContext::entry() const { return impl_->view->entry(); }
const std::string& ScriptContext::label() const { return impl_->label; }

bool ScriptContext::hasDb() const { return impl_->db.has_value(); }
ReprojDb* ScriptContext::db() {
    return impl_->db ? &*impl_->db : nullptr;
}
const ReprojDb* ScriptContext::db() const {
    return impl_->db ? &*impl_->db : nullptr;
}

Result<void> ScriptContext::attachDb(const std::string& path,
                                     bool allowImport) {
    if (impl_->db) {
        return Result<void>::failure("a database is already attached");
    }
    if (impl_->img.segments.empty()) {
        return Result<void>::failure(
            "attachDb() needs an image; this context was opened from a "
            ".reproj only");
    }
    std::error_code ec;
    const bool existed = std::filesystem::exists(path, ec);
    if (ec) {
        return Result<void>::failure("cannot stat '" + path + "'");
    }
    auto opened = ReprojDb::open(path);
    if (!opened) return Result<void>::failure(opened.error);
    ReprojDb db = std::move(opened.value);

    if (existed && impl_->view->fingerprint() != 0) {
        // Fingerprint gate (same rule as --reproj): never silently
        // overwrite a database built from a different image.
        const std::string sha = impl_->img.sha256();
        auto shaMeta = db.getMeta("image_sha256");
        if (!shaMeta) return Result<void>::failure(shaMeta.error);
        bool match = false;
        bool haveFingerprint = false;
        if (shaMeta->has_value()) {
            haveFingerprint = true;
            match = **shaMeta == sha;
        } else {
            auto fpMeta = db.getMeta("import_fingerprint");
            if (!fpMeta) return Result<void>::failure(fpMeta.error);
            if (fpMeta->has_value()) {
                haveFingerprint = true;
                try {
                    match = std::stoull(**fpMeta) == impl_->img.fingerprint();
                } catch (...) {
                    match = false;
                }
            }
        }
        if (!match && haveFingerprint) {
            return Result<void>::failure(
                "'" + path + "' was built from a different image "
                             "(image sha256 mismatch); refusing to "
                             "overwrite");
        }
        if (match) {
            // Same image: keep analyst edits, skip re-import.
            return impl_->adoptDb(std::move(db), path);
        }
    }

    if (!allowImport) {
        // No-import attach (CLI plugin bridge next to --db-decompile):
        // the fingerprint gate above already rejected mismatches, so
        // whatever remains is safe to edit in place. Skipping
        // importFromImage matters — it clears image-derived tables
        // (symbols included) and would clobber analyst rows.
        return impl_->adoptDb(std::move(db), path);
    }

    if (auto imp = db.importFromImage(impl_->img); !imp) {
        (void)db.close();
        return Result<void>::failure(imp.error);
    }
    return impl_->adoptDb(std::move(db), path);
}

Result<void> ScriptContext::analyze(unsigned jobs) {
    if (!impl_->db) {
        return Result<void>::failure("analyze() requires a database "
                                     "(attachDb first)");
    }
    AnalysisOptions opt;
    opt.jobs = jobs;
    auto rep = impl_->analyzer.analyze(*impl_->view, *impl_->db, opt);
    if (!rep) return Result<void>::failure(rep.error);
    if (rep->cancelled) {
        return Result<void>::failure("analysis cancelled");
    }
    std::string detail = "functions=" +
        std::to_string(rep->functionsWritten) +
        " items=" + std::to_string(rep->itemsWritten) +
        " xrefs=" + std::to_string(rep->xrefsWritten);
    fire(ScriptEvent::AnalysisFinished, 0, detail);
    return Result<void>::success();
}

Result<void> ScriptContext::closeDb() {
    if (!impl_->db) return Result<void>::success();
    auto r = impl_->db->close();
    if (!r) return r;
    impl_->db.reset();
    impl_->dbPath.clear();
    return Result<void>::success();
}

// ---- queries -----------------------------------------------------------

std::vector<ScriptFunctionInfo> ScriptContext::functions() const {
    std::vector<ScriptFunctionInfo> out;
    for (const ElfSymbol& s : impl_->functions()) out.push_back(Impl::info(s));
    return out;
}

Result<ScriptFunctionInfo> ScriptContext::functionAt(Addr addr) const {
    // Decimal spelling parses as an address inside resolve().
    auto r = impl_->resolve(std::to_string(static_cast<unsigned long long>(addr)));
    if (!r) return Result<ScriptFunctionInfo>::failure(r.error);
    return Result<ScriptFunctionInfo>::success(Impl::info(r.value));
}

Result<ScriptFunctionInfo> ScriptContext::findFunction(
    const std::string& nameOrAddr) const {
    auto r = impl_->resolve(nameOrAddr);
    if (!r) return Result<ScriptFunctionInfo>::failure(r.error);
    return Result<ScriptFunctionInfo>::success(Impl::info(r.value));
}

std::vector<ScriptSearchHit> ScriptContext::search(
    const std::string& pattern) const {
    std::vector<ScriptSearchHit> hits;
    constexpr size_t kMaxHits = 1024;

    // "str:<text>" substring search over materialized segment bytes.
    if (pattern.rfind("str:", 0) == 0) {
        const std::string needle = pattern.substr(4);
        if (needle.empty()) return hits;
        for (const ImageSegment& seg : impl_->img.segments) {
            auto bytes = impl_->img.view(seg.vaddr, static_cast<size_t>(seg.memsz));
            if (!bytes || bytes->empty()) continue;
            const uint8_t* base = bytes->data();
            const size_t n = bytes->size();
            for (size_t i = 0; i + needle.size() <= n && hits.size() < kMaxHits;
                 ++i) {
                if (std::memcmp(base + i, needle.data(), needle.size()) == 0) {
                    ScriptSearchHit h;
                    h.addr = seg.vaddr + static_cast<Addr>(i);
                    h.bytes = hexBytes(
                        std::span<const uint8_t>(base + i, needle.size()));
                    hits.push_back(std::move(h));
                }
            }
        }
        return hits;
    }

    // Masked hex bytes: whitespace-separated tokens, "??"/"?" = wildcard.
    struct Needle {
        std::vector<uint8_t> value;
        std::vector<uint8_t> mask;  // 0xFF exact, 0x00 wildcard
    };
    Needle nd;
    {
        std::string p = pattern;
        // Strip a leading 0x and split on whitespace/commas.
        size_t i = 0;
        while (i < p.size()) {
            while (i < p.size() &&
                   std::isspace(static_cast<unsigned char>(p[i])))
                ++i;
            if (i >= p.size()) break;
            size_t j = i;
            while (j < p.size() &&
                   !std::isspace(static_cast<unsigned char>(p[j])) &&
                   p[j] != ',')
                ++j;
            std::string tok = p.substr(i, j - i);
            i = j;
            if (tok == "0x" || tok == "0X") continue;
            if (tok.size() == 2 && tok[0] == '?' && tok[1] == '?') {
                nd.value.push_back(0);
                nd.mask.push_back(0);
                continue;
            }
            auto hv = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            if (tok.size() == 2) {
                const int hi = hv(tok[0]), lo = hv(tok[1]);
                if (hi >= 0 && lo >= 0) {
                    nd.value.push_back(
                        static_cast<uint8_t>((hi << 4) | lo));
                    nd.mask.push_back(0xFF);
                    continue;
                }
            }
            // Unparseable token: not a byte pattern — bail to no hits
            // rather than silently mis-searching.
            return hits;
        }
    }
    if (nd.value.empty()) return hits;

    for (const ImageSegment& seg : impl_->img.segments) {
        auto bytes = impl_->img.view(seg.vaddr, static_cast<size_t>(seg.memsz));
        if (!bytes || bytes->size() < nd.value.size()) continue;
        const uint8_t* base = bytes->data();
        const size_t n = bytes->size(), m = nd.value.size();
        for (size_t i = 0; i + m <= n && hits.size() < kMaxHits; ++i) {
            bool match = true;
            for (size_t k = 0; k < m; ++k) {
                if ((base[i + k] & nd.mask[k]) !=
                    (nd.value[k] & nd.mask[k])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                ScriptSearchHit h;
                h.addr = seg.vaddr + static_cast<Addr>(i);
                h.bytes = hexBytes(
                    std::span<const uint8_t>(base + i, m));
                hits.push_back(std::move(h));
            }
        }
    }
    return hits;
}

Result<std::vector<ScriptXref>> ScriptContext::xrefs(Addr addr) const {
    if (!impl_->db) {
        return Result<std::vector<ScriptXref>>::failure(
            "xrefs() requires a database (attachDb + analyze first)");
    }
    // Outgoing edges come from the function CONTAINING addr; incoming
    // edges are everything whose `to` is addr.
    Addr entry = addr;
    if (const ElfSymbol* at = impl_->view->functionAt(addr)) entry = at->value;
    else {
        for (const ElfSymbol& s : impl_->functions()) {
            if (s.size != 0 && addr >= s.value && addr - s.value < s.size) {
                entry = s.value;
                break;
            }
        }
    }
    std::vector<ScriptXref> out;
    auto from = impl_->db->xrefsFrom(entry);
    if (!from) return Result<std::vector<ScriptXref>>::failure(from.error);
    for (const Xref& x : *from) {
        ScriptXref sx;
        sx.from = x.from;
        sx.to = x.to;
        sx.kind = x.kind;
        sx.outgoing = true;
        out.push_back(sx);
    }
    auto to = impl_->db->xrefsTo(addr);
    if (!to) return Result<std::vector<ScriptXref>>::failure(to.error);
    for (const Xref& x : *to) {
        // Skip self-edges already reported via xrefsFrom when the
        // function's own entry == addr.
        ScriptXref sx;
        sx.from = x.from;
        sx.to = x.to;
        sx.kind = x.kind;
        sx.outgoing = false;
        out.push_back(sx);
    }
    return Result<std::vector<ScriptXref>>::success(std::move(out));
}

// ---- decompilation -----------------------------------------------------

Result<std::string> ScriptContext::decompile(const std::string& nameOrAddr) {
    if (!impl_->arch()) {
        return Result<std::string>::failure(
            "no architecture descriptor for this image");
    }
    auto sym = impl_->resolve(nameOrAddr);
    if (!sym) return Result<std::string>::failure(sym.error);
    ElfSymbol s = std::move(sym.value);
    // Session-level rename wins over the (possibly stale) view name.
    if (auto it = impl_->renames.find(s.value); it != impl_->renames.end())
        s.name = it->second;

    auto fn = buildFunction(*impl_->view, s);
    if (!fn) {
        fire(ScriptEvent::FunctionDecompiled, s.value, "error: " + fn.error);
        return Result<std::string>::failure(fn.error);
    }
    const ArchInfo& arch = *impl_->arch();
    resolveIndirectCallTargets(*fn, *impl_->view, nullptr, arch);
    prepareCalls(*fn, *impl_->view, arch);
    simplifyFunction(*fn, arch);
    // Post-simplify rerun (same rationale as the pipeline build path);
    // self-gated on remaining indirect calls.
    resolveIndirectCallTargets(*fn, *impl_->view, nullptr, arch);
    foldConstDataLoads(*fn, *impl_->view, nullptr, arch);
    recoverFrame(*fn, arch);
    foldPow2DivRem(*fn, arch);
    foldGuardedElseReturn(*fn, arch);

    // Plugin IR observer passes (dc/plugin.hpp): read-only dc_ir_view at
    // the end of the built-in chain, before emission.
    if (impl_->plugins.size() != 0) {
        dc_ir_view pv{};
        pv.version = DC_IR_VIEW_VERSION;
        pv.arch_id = static_cast<uint32_t>(arch.id);
        pv.func_addr = fn->address;
        pv.func_size = fn->size;
        pv.func_name = fn->name.c_str();
        pv.block_count = fn->blocks.size();
        pv.term_count = fn->blocks.size();
        for (const BasicBlock& b : fn->blocks)
            pv.stmt_count += b.stmts.size();
        impl_->plugins.runPasses(pv);
    }

    const TypeOverrides* overrides =
        impl_->typeOverrides.empty() ? nullptr : &impl_->typeOverrides;
    EmitDocument doc = emitFunction(*fn, *impl_->view, true, nullptr,
                                    nullptr, overrides, nullptr, nullptr,
                                    nullptr, nullptr, nullptr, nullptr,
                                    arch, nullptr, nullptr, nullptr);

    // API-v5 transform annotations (plugin.hpp "v5 additions"): text a
    // plugin transform hook returned during runPasses() above is
    // rendered as `/* plugin: ... */` lines ABOVE the function. The
    // prefix shifts every emitted line down, so TokenSpan::line and
    // SourceSpan::{offset,line} are adjusted to keep the annotation
    // map truthful (columns are unchanged — the prefix is whole lines).
    const auto anns = impl_->plugins.emitAnnotations(fn->address);
    if (!anns.empty()) {
        std::string prefix;
        for (const PluginEmitAnnotation& a : anns) {
            prefix += "/* plugin ";
            prefix += a.plugin;
            prefix += ": ";
            // Keep the annotation on one line and out of comment
            // terminators — a hostile/buggy plugin must not break the
            // emitted document's structure.
            char prev = '\0';
            for (char ch : a.text) {
                if (ch == '\n' || ch == '\r') ch = ' ';
                if (ch == '*' && prev == '/') ch = ' ';  // "/ *" safe
                prefix += ch;
                prev = ch;
            }
            prefix += " */\n";
        }
        const size_t prefixBytes = prefix.size();
        const int prefixLines = static_cast<int>(anns.size());
        for (TokenSpan& sp : doc.spans) sp.line += prefixLines;
        for (SourceSpan& sp : doc.sources) {
            sp.offset += prefixBytes;
            sp.line += prefixLines;
        }
        doc.text = prefix + std::move(doc.text);
    }
    fire(ScriptEvent::FunctionDecompiled, s.value, s.name);
    return Result<std::string>::success(std::move(doc.text));
}

// ---- analyst edits -----------------------------------------------------

Result<void> ScriptContext::rename(Addr addr, const std::string& name) {
    if (name.empty()) {
        return Result<void>::failure("empty name");
    }
    impl_->renames[addr] = name;
    // Keep the image's own symbol table consistent for anything that
    // re-reads image() (the view snapshot is unaffected — renames are
    // applied through the override map).
    for (auto& s : impl_->img.symbols) {
        if (s.value == addr &&
            (s.kind == SymbolKind::Function ||
             s.kind == SymbolKind::Label)) {
            s.name = name;
        }
    }
    if (impl_->db) {
        auto r = impl_->db->renameFunction(addr, name);
        if (!r) {
            impl_->renames.erase(addr);
            return r;
        }
    }
    fire(ScriptEvent::FunctionRenamed, addr, name);
    return Result<void>::success();
}

Result<void> ScriptContext::setType(const std::string& func,
                                    const std::string& sig) {
    auto sym = impl_->resolve(func);
    if (!sym) return Result<void>::failure(sym.error);
    SigOverride ov;
    std::string error;
    if (!parseSig(sig, ov, error)) {
        return Result<void>::failure("bad signature '" + sig + "': " + error);
    }
    Addr addr = sym.value.value;
    if (impl_->db) {
        auto r = impl_->db->retype(func, sig);
        if (!r) return Result<void>::failure(r.error);
        addr = *r;  // db-side resolution is authoritative
    }
    impl_->typeOverrides[addr] = std::move(ov);
    impl_->typeOverrideText[addr] = sig;
    fire(ScriptEvent::TypeChanged, addr, sig);
    return Result<void>::success();
}

Result<std::optional<std::string>> ScriptContext::signatureOf(
    const std::string& func) {
    auto sym = impl_->resolve(func);
    if (!sym) {
        return Result<std::optional<std::string>>::failure(sym.error);
    }
    const Addr addr = sym.value.value;
    // 1. Session override: the exact typestr setType() recorded.
    if (const auto it = impl_->typeOverrideText.find(addr);
        it != impl_->typeOverrideText.end()) {
        return Result<std::optional<std::string>>::success(it->second);
    }
    if (impl_->db) {
        // 2. retype() channel: meta "fn_type_0x<hex>" -> types.id -> the
        // raw signature blob (db.cpp stores the spec bytes verbatim).
        char key[40];
        std::snprintf(key, sizeof key, "fn_type_0x%llx",
                      static_cast<unsigned long long>(addr));
        if (auto tid = impl_->db->getMeta(key)) {
            // tid: Result<optional<string>> — *tid engages the optional,
            // **tid reaches the string.
            if (tid && *tid && !(*tid)->empty()) {
                try {
                    const uint64_t id = std::stoull(**tid);
                    if (auto blob = impl_->db->getType(id)) {
                        // blob: Result<optional<vector<uint8_t>>>
                        if (blob && *blob && !(*blob)->empty()) {
                            return Result<std::optional<std::string>>::success(
                                std::string((*blob)->begin(),
                                            (*blob)->end()));
                        }
                    }
                } catch (...) {
                    // Malformed meta value: fall through to extras.
                }
            }
        }
        // 3. functions.proto extras channel (meta-import / DWARF seeding):
        // render the persisted SigOverride back into setType grammar.
        if (auto ex = impl_->db->functionExtras(addr)) {
            // ex: Result<optional<FunctionExtras>>
            if (ex && *ex && (*ex)->sig) {
                return Result<std::optional<std::string>>::success(
                    renderSigOverride(*((*ex)->sig)));
            }
        }
    }
    // No recorded override: the emitter infers the signature.
    return Result<std::optional<std::string>>::success(std::nullopt);
}

Result<void> ScriptContext::comment(Addr addr, const std::string& text) {
    return comment(addr, kCommentEol, text);
}
Result<void> ScriptContext::comment(Addr addr, uint8_t kind,
                                    const std::string& text) {
    if (!impl_->db) {
        return Result<void>::failure("comment() requires a database");
    }
    auto r = impl_->db->setComment(addr, kind, text);
    if (!r) return Result<void>::failure(r.error);
    return Result<void>::success();
}
Result<void> ScriptContext::makeCode(Addr addr, uint32_t len) {
    if (!impl_->db) return Result<void>::failure("makeCode() requires a database");
    return impl_->db->makeCode(addr, len);
}
Result<void> ScriptContext::makeData(Addr addr, uint32_t len, int32_t typeId,
                                     uint32_t count) {
    if (!impl_->db) return Result<void>::failure("makeData() requires a database");
    return impl_->db->makeData(addr, len, typeId, count);
}
Result<void> ScriptContext::undefine(Addr addr, uint32_t len) {
    if (!impl_->db) return Result<void>::failure("undefine() requires a database");
    return impl_->db->undefine(addr, len);
}
Result<void> ScriptContext::createFunction(Addr addr) {
    if (!impl_->db) {
        return Result<void>::failure("createFunction() requires a database");
    }
    return impl_->db->createFunction(addr);
}
Result<void> ScriptContext::setFunctionEnd(Addr addr, Addr end) {
    if (!impl_->db) {
        return Result<void>::failure("setFunctionEnd() requires a database");
    }
    return impl_->db->setFunctionEnd(addr, end);
}
Result<uint64_t> ScriptContext::patchBytes(Addr addr,
                                           std::span<const uint8_t> bytes) {
    if (!impl_->db) {
        return Result<uint64_t>::failure("patchBytes() requires a database");
    }
    auto r = impl_->db->patchBytes(addr, bytes);
    if (!r) return Result<uint64_t>::failure(r.error);
    // Patches leave disassembly stale: dirty-mark covering functions so
    // the next analyze() rebuilds them (persisted dirty_functions set).
    auto dirty = impl_->db->markCodeDirty(addr, addr + bytes.size());
    if (!dirty) return Result<uint64_t>::failure(dirty.error);
    return r;
}
Result<bool> ScriptContext::undo() {
    if (!impl_->db) return Result<bool>::failure("undo() requires a database");
    auto r = impl_->db->undo();
    if (!r) return Result<bool>::failure(r.error);
    if (auto synced = impl_->syncSessionFromDb(); !synced)
        return Result<bool>::failure(synced.error);
    return Result<bool>::success(true);
}
Result<bool> ScriptContext::redo() {
    if (!impl_->db) return Result<bool>::failure("redo() requires a database");
    auto r = impl_->db->redo();
    if (!r) return Result<bool>::failure(r.error);
    if (auto synced = impl_->syncSessionFromDb(); !synced)
        return Result<bool>::failure(synced.error);
    return Result<bool>::success(true);
}

const std::unordered_map<Addr, std::string>&
ScriptContext::renameOverrides() const {
    return impl_->renames;
}

const TypeOverrides& ScriptContext::typeOverrides() const {
    return impl_->typeOverrides;
}

void ScriptContext::emitEvent(ScriptEvent event, Addr addr,
                              const std::string& detail) {
    fire(event, addr, detail);
}

// ---- hooks ---------------------------------------------------------------

void ScriptContext::fire(ScriptEvent event, Addr addr,
                         const std::string& detail) {
    if (!impl_) return;
    // Snapshot callbacks: a hook may register/unregister during dispatch.
    std::vector<ScriptHook> cbs;
    for (const auto& [id, e] : impl_->hooks) {
        if (e.first == event) cbs.push_back(e.second);
    }
    for (const auto& cb : cbs) {
        try {
            cb(event, addr, detail);
        } catch (...) {
            // Plugin callbacks must never take down the host.
        }
    }
}

uint64_t ScriptContext::registerHook(ScriptEvent event, ScriptHook callback) {
    const uint64_t id = impl_->nextHookId++;
    impl_->hooks.emplace(id, std::make_pair(event, std::move(callback)));
    return id;
}

bool ScriptContext::unregisterHook(uint64_t id) {
    return impl_->hooks.erase(id) != 0;
}

// ---- plugins ---------------------------------------------------------------

Result<uint64_t> ScriptContext::loadPlugin(const std::string& path) {
    return impl_->plugins.load(path);
}

Result<void> ScriptContext::unloadPlugin(uint64_t id) {
    return impl_->plugins.unload(id);
}

Result<void> ScriptContext::unloadPlugins() {
    return impl_->plugins.unloadAll();
}

size_t ScriptContext::pluginCount() const { return impl_->plugins.size(); }

bool ScriptContext::pluginStat(uint64_t pluginId, const char* name,
                               uint64_t& value) const {
    return impl_->plugins.stat(pluginId, name, value);
}

}  // namespace dc
