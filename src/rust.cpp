// Rust binary metadata recovery — see include/dc/rust.hpp for the
// scope, evidence rules, and deferred-work notes. Everything here is
// heuristic data recovery over a ProgramView: no IR rewriting, no
// symbol mutation, no reliance on DWARF.

#include "dc/rust.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <span>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace dc {
namespace {

// ELF SHF_* bits (same values ElfSection::flags carries; defined
// locally so this module does not depend on elf.hpp).
constexpr uint32_t kShfWrite = 0x1;
constexpr uint32_t kShfAlloc = 0x2;
constexpr uint32_t kShfExec = 0x4;

// Scan caps — hostile or simply huge images must not turn fingerprint
// or slice recovery into an unbounded read.
constexpr size_t kMaxSectionScan = 64ull << 20;    // per section, bytes
constexpr size_t kMaxPointerScan = 256ull << 20;   // total, all sections
constexpr size_t kMaxEvidence = 64;
constexpr size_t kMaxToken = 192;                  // evidence text cap
constexpr size_t kPreviewLen = 48;

// ---------------- small helpers ----------------

bool isAlloc(const ElfSection& s) { return (s.flags & kShfAlloc) != 0; }
bool isExec(const ElfSection& s) { return (s.flags & kShfExec) != 0; }
bool isWrite(const ElfSection& s) { return (s.flags & kShfWrite) != 0; }
bool isRodata(const ElfSection& s) {
    return isAlloc(s) && !isExec(s) && !isWrite(s);
}

// Printable-ASCII check for evidence tokens (tab/newline allowed so
// multi-line panic messages stay intact).
bool isTokByte(uint8_t c) {
    return c == '\t' || c == '\n' || c == '\r' ||
           (c >= 0x20 && c <= 0x7E);
}

// Extract the printable token surrounding `pos` in `buf`, bounded by
// kMaxToken and non-printable bytes. Returns "" when pos is outside.
std::string tokenAround(const std::vector<uint8_t>& buf, size_t pos) {
    if (pos >= buf.size()) return {};
    size_t lo = pos;
    while (lo > 0 && isTokByte(buf[lo - 1]) && pos - lo < kMaxToken) --lo;
    size_t hi = pos;
    while (hi < buf.size() && isTokByte(buf[hi]) && hi - lo < kMaxToken) {
        ++hi;
    }
    std::string out;
    out.reserve(hi - lo);
    for (size_t i = lo; i < hi; ++i) out.push_back(static_cast<char>(buf[i]));
    return out;
}

// Copy up to `cap` bytes of a section, or nothing when the view cannot
// serve it. Sections larger than kMaxSectionScan are truncated to the
// cap (prefix scan — documented heuristic).
std::vector<uint8_t> readSection(const ProgramView& view,
                                 const ElfSection& s, size_t cap) {
    if (s.size == 0 || s.size > (Addr{1} << 40)) return {};
    size_t want = static_cast<size_t>(s.size);
    if (want > cap) want = cap;
    auto span = view.view(s.addr, want);
    if (!span) return {};
    return std::vector<uint8_t>(span->begin(), span->end());
}

std::string lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(
            static_cast<unsigned char>(c)));
    }
    return s;
}

// Locate the first X.Y[.Z] version triple at or after `from` inside
// `tok`, searching at most `span` bytes. Returns "" when absent.
std::string parseVersionTriple(const std::string& tok, size_t from,
                               size_t span) {
    const size_t n = tok.size();
    const size_t end = std::min(n, from + span);
    for (size_t i = from; i < end; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(tok[i]))) continue;
        size_t j = i;
        bool ok = true;
        // digits (. digits){1,2}
        for (int part = 0; part < 3 && ok; ++part) {
            size_t ds = j;
            while (j < n && std::isdigit(static_cast<unsigned char>(tok[j]))) ++j;
            if (j == ds) { ok = false; break; }
            if (part < 2) {
                if (j >= n || tok[j] != '.') { ok = false; break; }
                ++j;
            }
        }
        if (ok) {
            // Requires all three components (part loop only exits with
            // ok==true after consuming digits for each of X.Y.Z).
            return tok.substr(i, j - i);
        }
        // Not a clean triple starting here; rescan from i+1 via loop.
    }
    return {};
}

// Classify a token that contains "rustc". Returns true when it looked
// like a version string and fills version/channel hints.
bool classifyRustcToken(const std::string& tok, RustFingerprint& fp) {
    std::string l = lower(tok);
    bool isVersionForm = l.find("rustc version") != std::string::npos ||
                         l.find("rustc/") != std::string::npos;
    size_t from = l.find("rustc");
    from = from == std::string::npos ? 0 : from + 5;
    std::string ver = parseVersionTriple(tok, from, 96);
    if (ver.empty() && isVersionForm) {
        // "rustc version" without digits nearby — still evidence.
        ver = "";
    }
    if (!ver.empty() && fp.rustcVersion.empty()) {
        fp.rustcVersion = ver;
        if (l.find("nightly") != std::string::npos) fp.channel = "nightly";
        else if (l.find("beta") != std::string::npos) fp.channel = "beta";
        else if (l.find("dev") != std::string::npos) fp.channel = "dev";
        else if (l.find("stable") != std::string::npos) fp.channel = "stable";
        else fp.channel = "stable";  // plain release form heuristic
    }
    return isVersionForm || !ver.empty();
}

// ---------------- 1. fingerprint ----------------

void addEvidence(RustFingerprint& fp, bool strong, const char* kind,
                 const std::string& text) {
    if (fp.evidence.size() >= kMaxEvidence) return;
    for (const auto& e : fp.evidence) {
        if (e.kind == kind && e.text == text) return;
    }
    RustEvidence ev;
    ev.strong = strong;
    ev.kind = kind;
    ev.text = text.size() > kMaxToken ? text.substr(0, kMaxToken) : text;
    if (strong) ++fp.strongHits;
    else ++fp.weakHits;
    fp.evidence.push_back(std::move(ev));
}

void scanSectionForFingerprint(const ProgramView& view,
                               const ElfSection& s,
                               const char* secName,
                               RustFingerprint& fp) {
    std::vector<uint8_t> buf = readSection(view, s, kMaxSectionScan);
    if (buf.empty()) return;
    const bool isComment = std::strcmp(secName, ".comment") == 0;

    // Weak patterns — each match is ONE weak hit. The stdlib-path
    // strings ("library/*/src/", ".cargo/registry") are scanned
    // separately below so a single string cannot count twice.
    static const char* kWeak[] = {
        "panicked at ",
        "RUST_BACKTRACE",
        "library/panic",
        "rust_begin_unwind",
    };

    // "rustc" occurrences: version strings / .comment entries are
    // strong; anywhere else weak. (buf is vector<uint8_t>, so substring
    // search is a manual memcmp scan.)
    auto findSub = [&](const char* pat, size_t from) -> size_t {
        const size_t plen = std::strlen(pat);
        if (buf.size() < plen) return std::string::npos;
        for (size_t i = from; i + plen <= buf.size(); ++i) {
            if (std::memcmp(buf.data() + i, pat, plen) == 0) return i;
        }
        return std::string::npos;
    };
    for (size_t pos = findSub("rustc", 0); pos != std::string::npos;
         pos = findSub("rustc", pos + 1)) {
        std::string tok = tokenAround(buf, pos);
        bool versionForm = classifyRustcToken(tok, fp);
        bool strong = isComment || versionForm;
        addEvidence(fp, strong,
                    isComment ? "comment" : "version-string", tok);
    }

    for (const char* pat : kWeak) {
        for (size_t pos = findSub(pat, 0); pos != std::string::npos;
             pos = findSub(pat, pos + 1)) {
            addEvidence(fp, false, "panic-string", tokenAround(buf, pos));
            break;  // one hit per pattern per section is enough
        }
    }
    // stdlib source paths get their own kind for readability.
    for (const char* pat : {"library/core/src/", "library/std/src/",
                            "library/alloc/src/", ".cargo/registry"}) {
        size_t pos = findSub(pat, 0);
        if (pos != std::string::npos) {
            addEvidence(fp, false, "stdlib-path", tokenAround(buf, pos));
        }
    }
}

void scanSymbolsForFingerprint(const ProgramView& view,
                               RustFingerprint& fp) {
    auto check = [&](const std::vector<ElfSymbol>& syms) {
        for (const auto& s : syms) {
            const std::string& n = s.name;
            if (n.find("rust_eh_personality") != std::string::npos ||
                n.find("__rust_") == 0 ||
                n.find("_RNv") == 0 ||          // v0 mangled Rust path
                (n.find("_ZN") == 0 &&
                 n.find("17h") != std::string::npos)) {  // legacy hash
                bool strong = n.find("rust_eh_personality") !=
                                  std::string::npos ||
                              n.find("__rust_") == 0;
                addEvidence(fp, strong,
                            strong ? "symbol" : "mangled-name",
                            n.size() > kMaxToken ? n.substr(0, kMaxToken)
                                                 : n);
            }
        }
    };
    check(view.symbols());
    check(view.objects());
}

}  // namespace

// ===================== 1. fingerprint =====================

RustFingerprint fingerprintRust(const ProgramView& view) {
    RustFingerprint fp;
    for (const auto& s : view.sections()) {
        // .comment is usually non-alloc (SHF_ALLOC clear) but is the
        // single best rustc-version source — scan it anyway.
        if (!isAlloc(s) && s.name != ".comment") continue;
        scanSectionForFingerprint(view, s, s.name.c_str(), fp);
    }
    scanSymbolsForFingerprint(view, fp);

    // Sort strong evidence first for readability (stable).
    std::stable_sort(fp.evidence.begin(), fp.evidence.end(),
                     [](const RustEvidence& a, const RustEvidence& b) {
                         return a.strong > b.strong;
                     });
    fp.isRust = fp.strongHits > 0 || fp.weakHits >= 2;
    return fp;
}

bool looksLikeRust(const ProgramView& view) {
    return fingerprintRust(view).isRust;
}

// ===================== 2. string-slice recovery =====================

namespace {

// Strict UTF-8 validation (rejects overlongs, surrogates, >U+10FFFF,
// truncated sequences). Returns false on any malformed byte.
bool validUtf8(std::span<const uint8_t> s) {
    const uint8_t* p = s.data();
    const uint8_t* e = p + s.size();
    while (p < e) {
        uint8_t c = *p;
        if (c < 0x80) { ++p; continue; }
        int need = 0;
        uint32_t cp = 0;
        uint32_t minv = 0;
        if ((c & 0xE0) == 0xC0) { need = 1; cp = c & 0x1F; minv = 0x80; }
        else if ((c & 0xF0) == 0xE0) { need = 2; cp = c & 0x0F; minv = 0x800; }
        else if ((c & 0xF8) == 0xF0) { need = 3; cp = c & 0x07; minv = 0x10000; }
        else return false;
        if (static_cast<size_t>(e - p) < static_cast<size_t>(need) + 1)
            return false;
        for (int i = 0; i < need; ++i) {
            uint8_t d = p[1 + i];
            if ((d & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (d & 0x3F);
        }
        if (cp < minv || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) {
            return false;
        }
        p += need + 1;
    }
    return true;
}

// "Stringish" byte: printable ASCII, common whitespace that legitimately
// appears inside strs, or any UTF-8 lead/continuation byte (>=0x80 —
// validated as UTF-8 later). NUL and other control bytes terminate a
// run.
bool isStringish(uint8_t c) {
    return c == '\t' || c == '\n' || c == '\r' ||
           (c >= 0x20 && c <= 0x7E) || c >= 0x80;
}

std::string sanitizePreview(std::span<const uint8_t> s) {
    std::string out;
    out.reserve(std::min(s.size(), kPreviewLen));
    for (size_t i = 0; i < s.size() && i < kPreviewLen; ++i) {
        uint8_t c = s[i];
        out.push_back((c >= 0x20 && c != 0x7F) ? static_cast<char>(c)
                                                : '.');
    }
    return out;
}

uint64_t loadLE(const uint8_t* p, int n) {
    uint64_t v = 0;
    for (int i = n - 1; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

struct Cand {
    Addr addr;
    uint64_t len;
    std::string preview;
};

}  // namespace

std::vector<RustStringSlice> recoverStringSlices(
    const ProgramView& view, const RustSliceOptions& opts) {
    std::vector<RustStringSlice> out;
    RustSliceOptions o = opts;
    if (o.minLen == 0) o.minLen = 1;
    if (o.maxLen < o.minLen) o.maxLen = o.minLen;
    if (o.maxCandidates == 0) o.maxCandidates = 1;
    if (o.maxResults == 0) o.maxResults = 1;

    // ---- pass 1: collect candidate string runs from rodata ----
    struct Run {
        Addr addr;
        uint64_t len;
        size_t secIdx;   // index into sections snapshot
        size_t off;      // offset inside that section's bytes
    };
    std::vector<ElfSection> rodatas;
    for (const auto& s : view.sections()) {
        if (isRodata(s)) rodatas.push_back(s);
    }

    // Candidate previews are copied eagerly, so section bytes do not
    // need to be retained between passes.
    std::vector<Cand> cands;
    std::unordered_set<uint64_t> seenAddr;  // dedup by string addr
    for (size_t si = 0; si < rodatas.size() &&
                        cands.size() < o.maxCandidates; ++si) {
        const ElfSection& s = rodatas[si];
        std::vector<uint8_t> buf = readSection(view, s, kMaxSectionScan);
        if (buf.empty()) continue;
        size_t i = 0;
        const size_t n = buf.size();
        while (i < n && cands.size() < o.maxCandidates) {
            if (!isStringish(buf[i])) { ++i; continue; }
            size_t start = i;
            while (i < n && isStringish(buf[i])) ++i;
            size_t len = i - start;
            if (len < o.minLen || len > o.maxLen) continue;
            std::span<const uint8_t> run(buf.data() + start, len);
            if (!validUtf8(run)) continue;
            Addr a = s.addr + static_cast<Addr>(start);
            if (!seenAddr.insert(static_cast<uint64_t>(a)).second) continue;
            Cand c;
            c.addr = a;
            c.len = len;
            c.preview = sanitizePreview(run);
            cands.push_back(std::move(c));
        }
    }
    if (cands.empty()) return out;

    // addr -> candidate indices (a string addr maps to exactly one
    // candidate because runs don't overlap and dedup is by addr).
    std::unordered_map<uint64_t, size_t> byAddr8;
    std::unordered_map<uint32_t, size_t> byAddr4;
    for (size_t i = 0; i < cands.size(); ++i) {
        byAddr8[cands[i].addr] = i;
        if (cands[i].addr <= 0xFFFFFFFFull && cands[i].len <= 0xFFFFFFFFull) {
            byAddr4[static_cast<uint32_t>(cands[i].addr)] = i;
        }
    }

    // ---- pass 2: scan allocated sections for {ptr,len} pairs ----
    std::unordered_set<uint64_t> hitAddr;  // dedup results by string addr
    size_t ptrScanned = 0;
    bool done = false;
    for (const auto& s : view.sections()) {
        if (done) break;
        if (!isAlloc(s) || s.size == 0 || s.size > (Addr{1} << 40)) continue;
        size_t want = static_cast<size_t>(s.size);
        if (want > kMaxSectionScan) want = kMaxSectionScan;
        if (ptrScanned + want > kMaxPointerScan) {
            want = kMaxPointerScan > ptrScanned
                       ? kMaxPointerScan - ptrScanned
                       : 0;
            if (want == 0) break;
        }
        auto span = view.view(s.addr, want);
        if (!span || span->size() < 16) continue;
        ptrScanned += span->size();
        const uint8_t* d = span->data();
        const size_t n = span->size();
        for (size_t off = 0; off + 8 <= n; ++off) {
            // 64-bit shape: u64 ptr, u64 len (usize on 64-bit targets).
            if (off + 16 <= n) {
                uint64_t p = loadLE(d + off, 8);
                auto it = byAddr8.find(p);
                if (it != byAddr8.end()) {
                    const Cand& c = cands[it->second];
                    if (loadLE(d + off + 8, 8) == c.len &&
                        hitAddr.insert(static_cast<uint64_t>(c.addr))
                            .second) {
                        RustStringSlice r;
                        r.addr = c.addr;
                        r.len = c.len;
                        r.refAddr = s.addr + static_cast<Addr>(off);
                        r.preview = c.preview;
                        out.push_back(std::move(r));
                        if (out.size() >= o.maxResults) {
                            done = true;
                            break;
                        }
                    }
                }
            }
            // 32-bit shape: u32 ptr, u32 len — only when both fit.
            uint32_t p32 = static_cast<uint32_t>(loadLE(d + off, 4));
            auto it4 = byAddr4.find(p32);
            if (it4 != byAddr4.end()) {
                const Cand& c = cands[it4->second];
                if (loadLE(d + off + 4, 4) ==
                        static_cast<uint64_t>(c.len) &&
                    hitAddr.insert(static_cast<uint64_t>(c.addr)).second) {
                    RustStringSlice r;
                    r.addr = c.addr;
                    r.len = c.len;
                    r.refAddr = s.addr + static_cast<Addr>(off);
                    r.preview = c.preview;
                    out.push_back(std::move(r));
                    if (out.size() >= o.maxResults) {
                        done = true;
                        break;
                    }
                }
            }
        }
    }

    std::sort(out.begin(), out.end(),
              [](const RustStringSlice& a, const RustStringSlice& b) {
                  return a.addr < b.addr;
              });
    return out;
}

// ===================== 3. enum layout metadata =====================

namespace {

const std::vector<RustEnumLayout> kEnumLayouts = {
    // --- pointer niches: niche field is NonNull; all-zero = niche ---
    {"Option<&T>", 8, 8, "non-null-pointer", "ptr",
     "reference is NonNull; null selects None; size == &T"},
    {"Option<NonNull<T>>", 8, 8, "non-null-pointer", "ptr",
     "NonNull niche; null selects None"},
    {"Option<Box<T>>", 8, 8, "non-null-pointer", "ptr",
     "Box's Unique ptr is NonNull; null selects None"},
    {"Option<fn(...)>", 8, 8, "non-null-pointer", "ptr",
     "function pointers are NonNull; null selects None"},
    {"Option<Vec<T>>", 24, 8, "non-null-pointer", "ptr",
     "Vec's ptr field is NonNull; null selects None; cap/len keep "
     "their values"},
    {"Option<String>", 24, 8, "non-null-pointer", "ptr",
     "String wraps Vec<u8>; same ptr niche as Option<Vec<T>>"},
    // --- integer/value niches ---
    {"Option<NonZeroUsize>", 8, 8, "invalid-value", "payload",
     "0 is outside NonZero's range; selects None"},
    {"Option<NonZeroU64>", 8, 8, "invalid-value", "payload",
     "0 selects None"},
    {"Option<bool>", 1, 1, "invalid-value", "payload",
     "bool occupies {0,1}; values 2..255 select None"},
    {"Option<char>", 4, 4, "invalid-value", "payload",
     "char valid range excludes >0x10FFFF and surrogates; an invalid "
     "scalar selects None"},
    // --- Result<T,E> niche variants ---
    // The first entry is the general rule; the rest spell out common
    // special cases. Note the observational caveat: a
    // two-variant enum with a single niche value (pointer or bool) is
    // byte-for-byte indistinguishable from the matching Option at the
    // register level — naming passes must treat "Option" as canonical.
    {"Result<T, E> (T has niche, E doesn't)", 0, 0,
     "non-null-pointer", "payload",
     "when exactly one of T/E carries a niche the Result reuses it: "
     "same size as the niche-carrying payload, niche value selects "
     "the other variant (Err). size/align are type-dependent "
     "(0 = varies)."},
    {"Result<T, E> (E has niche, T doesn't)", 0, 0,
     "non-null-pointer", "payload",
     "mirror of the T-niche rule: the niche value selects the "
     "niche-free variant (Ok). Same size/align caveat (0 = varies)."},
    {"Result<bool, ()>", 1, 1, "invalid-value", "payload",
     "Ok(bool) occupies {0,1}; niche value 2 selects Err(()) — the "
     "same one-byte shape as Option<bool>"},
    {"Result<bool, bool>", 1, 1, "invalid-value", "payload",
     "Ok(bool) occupies {0,1}; Err(false)=2 and Err(true)=3 — three "
     "encoded states in one byte (niche values nest)"},
    {"Result<T, E> (neither has niche)", 0, 0, "none", "tag",
     "no payload niche to reuse; rustc falls back to an explicit "
     "discriminant — size/align are type-dependent (0 = varies)"},
    // --- multi-variant enums on a value niche ---
    // A niche field with many invalid values (bool: 254, char: ~4G)
    // tags every non-niche variant, so >2 variants fit in the payload
    // width. These entries describe the SHAPE; the concrete variant
    // count/types are type-dependent.
    {"enum { .., bool, .. } (bool niche)", 1, 1, "invalid-value",
     "payload",
     "one variant carries bool ({0,1}); variants 2..N take niche "
     "values 2,3,... — up to 255 encoded states in one byte"},
    {"enum { .., char, .. } (char niche)", 4, 4, "invalid-value",
     "payload",
     "one variant carries char; invalid scalar values tag the other "
     "variants — rustc's niche interval starts at 0x110000, so "
     "Option<char> encodes None as exactly 0x110000"},
    // --- composites / negatives ---
    {"Option<Option<&T>>", 16, 8, "none", "tag",
     "inner Option consumed the pointer niche; outer needs an "
     "explicit discriminant"},
};

}  // namespace

const std::vector<RustEnumLayout>& rustEnumLayouts() {
    return kEnumLayouts;
}

const RustEnumLayout* rustEnumLayout(const std::string& name) {
    for (const auto& l : kEnumLayouts) {
        if (name == l.rustType) return &l;
    }
    return nullptr;
}

}  // namespace dc
