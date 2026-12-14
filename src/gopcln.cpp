// Go pclntab parsing — see include/dc/gopcln.hpp for the format overview
// and deferred-work notes. Layout details verified against Go runtime
// (runtime/symtab.go pcHeader/step/pcvalue/funcfile), runtime/runtime2.go
// (_func), and debug/gosym/pclntab.go (version dispatch, functab sizing,
// filetab/cutab decoding) for Go 1.16–1.24.

#include "dc/gopcln.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string_view>
#include <utility>

namespace dc {
namespace {

// ---------- bounds-checked little/big-endian reader ----------
struct Reader {
    std::span<const uint8_t> d;
    bool be = false;

    bool u8(size_t off, uint8_t& v) const {
        if (off >= d.size()) return false;
        v = d[off];
        return true;
    }
    bool u16(size_t off, uint16_t& v) const {
        if (off + 2 > d.size()) return false;
        if (be) {
            v = static_cast<uint16_t>((d[off] << 8) | d[off + 1]);
        } else {
            v = static_cast<uint16_t>(d[off] | (d[off + 1] << 8));
        }
        return true;
    }
    bool u32(size_t off, uint32_t& v) const {
        if (off + 4 > d.size()) return false;
        if (be) {
            v = (static_cast<uint32_t>(d[off]) << 24) |
                (static_cast<uint32_t>(d[off + 1]) << 16) |
                (static_cast<uint32_t>(d[off + 2]) << 8) | d[off + 3];
        } else {
            v = static_cast<uint32_t>(d[off]) |
                (static_cast<uint32_t>(d[off + 1]) << 8) |
                (static_cast<uint32_t>(d[off + 2]) << 16) |
                (static_cast<uint32_t>(d[off + 3]) << 24);
        }
        return true;
    }
    bool u64(size_t off, uint64_t& v) const {
        if (off + 8 > d.size()) return false;
        v = 0;
        if (be) {
            for (int i = 0; i < 8; ++i) v = (v << 8) | d[off + i];
        } else {
            for (int i = 7; i >= 0; --i) v = (v << 8) | d[off + i];
        }
        return true;
    }
    // Pointer-sized word at `off` (4 or 8 bytes per ptrSize).
    bool uptr(size_t off, uint32_t ptrSize, uint64_t& v) const {
        if (ptrSize == 4) {
            uint32_t t = 0;
            if (!u32(off, t)) return false;
            v = t;
            return true;
        }
        return u64(off, v);
    }
};

// pcHeader magics (debug/gosym pclntab.go).
constexpr uint32_t kMagicGo12 = 0xFFFFFFFB;   // Go 1.2–1.15
constexpr uint32_t kMagicGo116 = 0xFFFFFFFA;  // Go 1.16–1.17
constexpr uint32_t kMagicGo118 = 0xFFFFFFF0;  // Go 1.18–1.19
constexpr uint32_t kMagicGo120 = 0xFFFFFFF1;  // Go 1.20+

// NUL-terminated string at `off` inside `region`; "" when off is out of
// range or no terminator exists before the region end (hostile input).
std::string cstr(const std::vector<uint8_t>& region, uint32_t off) {
    if (off >= region.size()) return {};
    const uint8_t* p = region.data() + off;
    const uint8_t* e = region.data() + region.size();
    const void* nul = std::memchr(p, 0, static_cast<size_t>(e - p));
    if (!nul) return {};
    return std::string(reinterpret_cast<const char*>(p),
                       static_cast<const char*>(nul));
}
std::string cstrSpan(std::span<const uint8_t> region, uint32_t off) {
    if (off >= region.size()) return {};
    const uint8_t* p = region.data() + off;
    const uint8_t* e = region.data() + region.size();
    const void* nul = std::memchr(p, 0, static_cast<size_t>(e - p));
    if (!nul) return {};
    return std::string(reinterpret_cast<const char*>(p),
                       static_cast<const char*>(nul));
}

// Unsigned LEB128 varint, max 5 bytes (u32 payload) — mirrors runtime
// readvarint but bounded so hostile input cannot run away.
bool readVarint(const uint8_t*& p, const uint8_t* end, uint32_t& out) {
    uint32_t v = 0;
    int shift = 0;
    for (int i = 0; i < 5; ++i) {
        if (p >= end) return false;
        uint8_t b = *p++;
        v |= static_cast<uint32_t>(b & 0x7F) << shift;
        if ((b & 0x80) == 0) {
            out = v;
            return true;
        }
        shift += 7;
    }
    return false;
}

// One pcvalue-table step (runtime/symtab.go step()): reads a zigzag
// value delta and a PC delta (scaled by quantum). Returns false at the
// table terminator or on truncation — callers treat both as "no more".
bool pcStep(const uint8_t*& p, const uint8_t* end, uint64_t& pc,
            int32_t& val, uint32_t quantum, bool first) {
    uint32_t uvdelta = 0;
    if (!readVarint(p, end, uvdelta)) return false;
    if (uvdelta == 0 && !first) return false;
    int64_t d;
    if (uvdelta & 1) {
        d = -static_cast<int64_t>(uvdelta >> 1) - 1;
    } else {
        d = static_cast<int64_t>(uvdelta >> 1);
    }
    val = static_cast<int32_t>(val + d);
    uint32_t pcdelta = 0;
    if (!readVarint(p, end, pcdelta)) return false;
    pc += static_cast<uint64_t>(pcdelta) * quantum;
    return true;
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(
        static_cast<unsigned char>(c)));
    return s;
}

}  // namespace

// ===================== parse(span) =====================

Result<GoPclnTab> GoPclnTab::parse(
    std::span<const uint8_t> data,
    std::optional<uint64_t> textStartOverride) {
    if (data.size() < 16) {
        return Result<GoPclnTab>::failure("pclntab: shorter than header");
    }
    Reader r{data, false};
    if (data[4] != 0 || data[5] != 0) {
        return Result<GoPclnTab>::failure("pclntab: bad pad bytes");
    }
    uint8_t quantum = data[6];
    uint8_t ptrSize = data[7];
    if (quantum != 1 && quantum != 2 && quantum != 4) {
        return Result<GoPclnTab>::failure("pclntab: bad pc quantum");
    }
    if (ptrSize != 4 && ptrSize != 8) {
        return Result<GoPclnTab>::failure("pclntab: bad pointer size");
    }

    // Endianness: try little then big (a BE magic read as LE cannot
    // collide with the LE constants — the constants have three 0xFF
    // high bytes).
    uint32_t magicLE = 0, magicBE = 0;
    {
        Reader le{data, false}, be{data, true};
        (void)le.u32(0, magicLE);
        (void)be.u32(0, magicBE);
    }
    GoPclnVersion ver = GoPclnVersion::Unknown;
    bool be = false;
    if (magicLE == kMagicGo12) ver = GoPclnVersion::Go12;
    else if (magicLE == kMagicGo116) ver = GoPclnVersion::Go116;
    else if (magicLE == kMagicGo118) ver = GoPclnVersion::Go118;
    else if (magicLE == kMagicGo120) ver = GoPclnVersion::Go120;
    else if (magicBE == kMagicGo12) { ver = GoPclnVersion::Go12; be = true; }
    else if (magicBE == kMagicGo116) { ver = GoPclnVersion::Go116; be = true; }
    else if (magicBE == kMagicGo118) { ver = GoPclnVersion::Go118; be = true; }
    else if (magicBE == kMagicGo120) { ver = GoPclnVersion::Go120; be = true; }
    else {
        return Result<GoPclnTab>::failure("pclntab: unrecognized magic");
    }
    r.be = be;

    GoPclnTab t;
    t.version_ = ver;
    t.quantum_ = quantum;
    t.ptrSize_ = ptrSize;
    t.bigEndian_ = be;

    // ---- header words ----
    // ver118/120: nfunc,nfiles,textStart,funcnameOff,cuOff,filetabOff,
    //             pctabOff,pclnOff  (8 pointer-sized words at offset 8)
    // ver116:     nfunc,nfiles,funcnameOff,cuOff,filetabOff,pctabOff,
    //             pclnOff            (7 words — no textStart)
    // ver12:      nfunc pointer-sized word at offset 8, then functab.
    uint64_t nfunc = 0, nfiles = 0, textStart = 0;
    uint64_t funcnameOff = 0, cuOff = 0, filetabOff = 0, pctabOff = 0,
             pclnOff = 0;
    uint64_t functabOff = 0;   // absolute offset of functab inside data
    uint32_t fsz = 0;          // functab field size in bytes
    bool ver12 = (ver == GoPclnVersion::Go12);

    auto word = [&](int idx, uint64_t& out) -> bool {
        return r.uptr(8 + static_cast<size_t>(idx) * ptrSize, ptrSize, out);
    };

    if (ver12) {
        if (!r.uptr(8, ptrSize, nfunc)) {
            return Result<GoPclnTab>::failure("pclntab: truncated header");
        }
        functabOff = 8 + ptrSize;
        fsz = ptrSize;
    } else {
        const int nWords = (ver == GoPclnVersion::Go116) ? 7 : 8;
        uint64_t w[8] = {};
        for (int i = 0; i < nWords; ++i) {
            if (!word(i, w[i])) {
                return Result<GoPclnTab>::failure("pclntab: truncated header");
            }
        }
        nfunc = w[0];
        nfiles = w[1];
        int k = 2;
        if (ver != GoPclnVersion::Go116) {
            textStart = w[k++];
        }
        funcnameOff = w[k++];
        cuOff = w[k++];
        filetabOff = w[k++];
        pctabOff = w[k++];
        pclnOff = w[k++];
        functabOff = pclnOff;
        fsz = (ver == GoPclnVersion::Go118 ||
               ver == GoPclnVersion::Go120)
                  ? 4u
                  : ptrSize;
    }

    // ---- sanity bounds ----
    // Every function costs >= 2*fsz functab bytes plus a minimum-size
    // _func record inside the pclntable region [functabOff, end). The
    // 32-bytes-per-function floor is deliberately loose (the real
    // minimum is ~44) so it only rejects absurd counts.
    const uint64_t pclnRegion =
        data.size() > functabOff ? data.size() - functabOff : 0;
    if (nfunc > 0x100000 ||
        nfunc * 32 > pclnRegion) {
        return Result<GoPclnTab>::failure("pclntab: absurd nfunc");
    }
    const uint64_t functabBytes =
        (nfunc * 2 + 1) * static_cast<uint64_t>(fsz);
    if (functabOff > data.size() || functabBytes > data.size() - functabOff) {
        return Result<GoPclnTab>::failure("pclntab: functab out of range");
    }

    // The override fills in a zero header field only: real linked
    // binaries store textStart=0 in the file image (the runtime resolves
    // entry offsets against moduledata.text at startup), so the header
    // value is authoritative whenever it is nonzero.
    if (textStart == 0 && textStartOverride && *textStartOverride != 0) {
        textStart = *textStartOverride;
    }
    t.textStart_ = textStart;
    t.nfunc_ = static_cast<uint32_t>(nfunc);
    t.nfiles_ = static_cast<uint32_t>(nfiles);

    // Region containing funcnametab/cutab/filetab/pctab for ver>=116:
    // offsets are relative to the pcHeader and emitted in ascending
    // order; each region ends where the next begins.
    std::span<const uint8_t> funcnameRegion;
    if (!ver12) {
        if (!(funcnameOff <= cuOff && cuOff <= filetabOff &&
              filetabOff <= pctabOff && pctabOff <= pclnOff &&
              pclnOff <= data.size())) {
            return Result<GoPclnTab>::failure(
                "pclntab: table offsets out of order/range");
        }
        funcnameRegion = data.subspan(
            static_cast<size_t>(funcnameOff),
            static_cast<size_t>(cuOff - funcnameOff));
        // Retain the regions needed after parse() returns.
        t.cutab_.assign(data.begin() + cuOff, data.begin() + filetabOff);
        t.filetab_.assign(data.begin() + filetabOff,
                          data.begin() + pctabOff);
        t.pctab_.assign(data.begin() + pctabOff, data.begin() + pclnOff);
    } else {
        // Go <=1.15: every offset indexes the whole pclntab blob.
        t.blob_.assign(data.begin(), data.end());
        // functab end marker position -> filetab.
        uint64_t filetabPos = functabOff + functabBytes;
        uint32_t fileoff = 0;
        if (filetabPos + 4 > data.size() ||
            !r.u32(static_cast<size_t>(filetabPos), fileoff)) {
            return Result<GoPclnTab>::failure("pclntab: missing filetab");
        }
        if (static_cast<uint64_t>(fileoff) + 4 > data.size() ||
            !r.u32(fileoff, t.nfiletab_)) {
            return Result<GoPclnTab>::failure("pclntab: bad filetab");
        }
        t.filetabOff_ = fileoff;
        t.nfiles_ = t.nfiletab_;
        funcnameRegion = data;  // funcnametab offsets are absolute
    }

    // ---- functab + _func decode ----
    // nfunc is already bounded by the region size; reserve conservatively.
    t.funcs_.reserve(static_cast<size_t>(nfunc));
    uint64_t prevEntry = 0;
    for (uint64_t i = 0; i < nfunc; ++i) {
        const size_t fo =
            static_cast<size_t>(functabOff) + static_cast<size_t>(i) * 2 * fsz;
        uint64_t entryField = 0, funcoff = 0;
        if (!r.uptr(fo, fsz, entryField) ||
            !r.uptr(fo + fsz, fsz, funcoff)) {
            return Result<GoPclnTab>::failure("pclntab: functab truncated");
        }
        Addr entry = 0;
        if (ver == GoPclnVersion::Go118 || ver == GoPclnVersion::Go120) {
            entry = static_cast<Addr>(textStart) +
                    static_cast<Addr>(entryField);
        } else {
            entry = static_cast<Addr>(entryField);
        }
        if (i != 0 && entry < prevEntry) {
            return Result<GoPclnTab>::failure(
                "pclntab: functab entries out of order");
        }
        prevEntry = entry;

        // _func location: ver>=116 offsets are relative to the pclntable
        // region (pclnOff); ver12 offsets are relative to the blob start.
        const uint64_t funcBase = ver12 ? funcoff : pclnOff + funcoff;
        if (funcBase > data.size()) {
            return Result<GoPclnTab>::failure("pclntab: bad funcoff");
        }
        const size_t fb = static_cast<size_t>(funcBase);

        GoFuncInfo f;
        f.entry = entry;
        f.entryOff = static_cast<uint32_t>(entryField);
        // nameOff (i32), args (i32), deferreturn, pcsp, pcfile, pcln,
        // npcdata, cuOffset — all u32 after the entry field whose size
        // is 4 (ver118/120) or ptrSize (ver116/12).
        const size_t sz0 = (ver == GoPclnVersion::Go118 ||
                            ver == GoPclnVersion::Go120)
                               ? 4
                               : ptrSize;
        // Minimum fixed _func size that must be present: through
        // cuOffset (Go>=1.16) / npcdata (Go12); the funcID/nfuncdata
        // tail bytes are read best-effort afterwards.
        const size_t minFunc =
            (ver == GoPclnVersion::Go120) ? 44
            : (ver == GoPclnVersion::Go118) ? 40
            : (ver == GoPclnVersion::Go12) ? sz0 + 7 * 4 + 4
                                           : sz0 + 8 * 4 + 4;
        if (fb + minFunc > data.size()) {
            return Result<GoPclnTab>::failure("pclntab: _func truncated");
        }
        auto field = [&](int idx, uint32_t& out) -> bool {
            // idx 0..7 -> byte offset sz0 + idx*4
            return r.u32(fb + sz0 + static_cast<size_t>(idx) * 4, out);
        };
        uint32_t nameOff = 0, args = 0, deferret = 0, pcsp = 0;
        if (!field(0, nameOff) || !field(1, args) || !field(2, deferret) ||
            !field(3, pcsp) || !field(4, f.pcfileOff) ||
            !field(5, f.pclnOff) || !field(6, f.npcdata)) {
            return Result<GoPclnTab>::failure("pclntab: _func truncated");
        }
        f.nameOff = nameOff;
        f.argsSize = static_cast<int32_t>(args);
        f.deferreturn = deferret;
        f.pcspOff = pcsp;
        if (ver != GoPclnVersion::Go12) {
            // cuOffset is a cutab element index (Go >= 1.16).
            if (!field(7, f.cuOffset)) {
                return Result<GoPclnTab>::failure("pclntab: _func truncated");
            }
        }
        // funcID/flag/nfuncdata tail.
        if (ver == GoPclnVersion::Go120) {
            // startLine i32 @36, funcID @40, flag @41, pad @42, nfuncdata @43
            uint32_t sl = 0;
            uint8_t b0 = 0, b1 = 0, b2 = 0;
            if (fb + 44 <= data.size()) {
                (void)r.u32(fb + 36, sl);
                f.startLine = static_cast<int32_t>(sl);
                (void)r.u8(fb + 40, b0);
                (void)r.u8(fb + 41, b1);
                (void)r.u8(fb + 43, b2);
                f.funcID = b0;
                f.flag = b1;
                f.nfuncdata = b2;
            }
        } else if (ver == GoPclnVersion::Go118) {
            // funcID @36, flag @37, pad @38, nfuncdata @39 (no startLine)
            uint8_t b0 = 0, b1 = 0, b2 = 0;
            if (fb + 40 <= data.size()) {
                (void)r.u8(fb + 36, b0);
                (void)r.u8(fb + 37, b1);
                (void)r.u8(fb + 39, b2);
                f.funcID = b0;
                f.flag = b1;
                f.nfuncdata = b2;
            }
        } else {
            // ver116/12: after cuOffset (ver116) or npcdata (ver12)
            // come funcID/pad/nfuncdata; offsets differ, read best-effort.
            const size_t tail = (ver == GoPclnVersion::Go116)
                                    ? sz0 + 8 * 4
                                    : sz0 + 7 * 4;
            uint8_t b0 = 0;
            if (fb + tail < data.size() &&
                r.u8(fb + tail, b0)) {
                f.funcID = b0;
            }
        }

        // Function name: NUL-terminated inside funcnametab. nameOff==0
        // is a VALID reference — real linkers do not pad the funcnametab,
        // so the first name sits at offset 0 (verified against Go 1.27
        // output on ELF and PE; on PE it is the linker's "go:buildid"
        // carrier). Tables that do pad still resolve to an empty string
        // naturally at the NUL byte. The bounds check is the only guard.
        if (static_cast<uint64_t>(nameOff) < funcnameRegion.size()) {
            f.name = cstrSpan(funcnameRegion,
                              static_cast<uint32_t>(nameOff));
        }
        // ver12 nameOff is absolute into the whole blob (funcnametab ==
        // Data); funcnameRegion == data covers that already.
        t.funcs_.push_back(std::move(f));
    }

    // End PCs: each function ends where the next begins; the last ends
    // at the functab terminator entry (pc(nfunc)).
    for (size_t i = 0; i + 1 < t.funcs_.size(); ++i) {
        t.funcs_[i].end = t.funcs_[i + 1].entry;
    }
    if (!t.funcs_.empty()) {
        const size_t lastField =
            static_cast<size_t>(functabOff) +
            static_cast<size_t>(nfunc) * 2 * fsz;
        uint64_t endField = 0;
        if (r.uptr(lastField, fsz, endField)) {
            Addr end = (ver == GoPclnVersion::Go118 ||
                        ver == GoPclnVersion::Go120)
                           ? static_cast<Addr>(textStart) +
                                 static_cast<Addr>(endField)
                           : static_cast<Addr>(endField);
            t.funcs_.back().end = end;
        }
    }

    // Source file at each function's entry PC (best-effort; "" when the
    // function has no usable pcfile table).
    for (GoFuncInfo& f : t.funcs_) {
        if (f.pcfileOff == 0) continue;
        int32_t fileno = t.pcvalue(t.pctabRegion(), f.pcfileOff, f.entry,
                                   f.entry);
        if (fileno >= 0) {
            f.file = t.fileNameForFileIndex(f, fileno);
        }
    }

    return Result<GoPclnTab>::success(std::move(t));
}

// ===================== pcvalue decoding =====================

int32_t GoPclnTab::pcvalue(const std::vector<uint8_t>& tab, uint32_t tabOff,
                           Addr entryPC, Addr targetPC) const {
    if (tabOff == 0 || tabOff >= tab.size() || tab.empty()) return -1;
    const uint8_t* p = tab.data() + tabOff;
    const uint8_t* end = tab.data() + tab.size();
    int32_t val = -1;
    uint64_t pc = entryPC;
    for (;;) {
        if (!pcStep(p, end, pc, val, quantum_, pc == entryPC)) break;
        if (targetPC < pc) return val;
    }
    return -1;
}

std::string GoPclnTab::fileNameForFileIndex(const GoFuncInfo& f,
                                            int32_t fileno) const {
    if (fileno < 0) return {};
    if (version_ == GoPclnVersion::Go12) {
        // filetab: u32 count at filetabOff_, then u32 offsets into blob_.
        if (fileno == 0 || static_cast<uint32_t>(fileno) >= nfiletab_ ||
            blob_.empty()) {
            return {};
        }
        const uint64_t pos =
            static_cast<uint64_t>(filetabOff_) +
            static_cast<uint64_t>(fileno) * 4;
        if (pos + 4 > blob_.size()) return {};
        uint32_t strOff = 0;
        Reader r{std::span<const uint8_t>(blob_), bigEndian_};
        if (!r.u32(static_cast<size_t>(pos), strOff)) return {};
        return cstr(blob_, strOff);
    }
    // Go >= 1.16: cutab[cuOffset + fileno] -> byte offset into filetab.
    if (f.cuOffset == 0xFFFFFFFFu) return {};
    const uint64_t idx =
        static_cast<uint64_t>(f.cuOffset) + static_cast<uint64_t>(fileno);
    if (idx > (cutab_.size() / 4)) return {};
    const size_t pos = static_cast<size_t>(idx) * 4;
    uint32_t fileoff = 0;
    Reader r{std::span<const uint8_t>(cutab_), bigEndian_};
    if (!r.u32(pos, fileoff) || fileoff == 0xFFFFFFFFu) return {};
    return cstr(filetab_, fileoff);
}

// ===================== queries =====================

const GoFuncInfo* GoPclnTab::functionContaining(Addr pc) const {
    if (funcs_.empty() || pc < funcs_.front().entry) return nullptr;
    // Last function with entry <= pc.
    auto it = std::upper_bound(
        funcs_.begin(), funcs_.end(), pc,
        [](Addr v, const GoFuncInfo& f) { return v < f.entry; });
    if (it == funcs_.begin()) return nullptr;
    --it;
    if (pc >= it->entry) return &*it;
    return nullptr;
}

const GoFuncInfo* GoPclnTab::functionAt(Addr pc) const {
    const GoFuncInfo* f = functionContaining(pc);
    if (!f) return nullptr;
    // Respect the recorded end when present; fall back to the next
    // entry otherwise.
    Addr end = f->end;
    if (end == 0) {
        auto it = std::upper_bound(
            funcs_.begin(), funcs_.end(), pc,
            [](Addr v, const GoFuncInfo& g) { return v < g.entry; });
        end = (it == funcs_.end()) ? ~Addr{0} : it->entry;
    }
    return (pc >= f->entry && pc < end) ? f : nullptr;
}

GoLineInfo GoPclnTab::lineForPC(Addr pc) const {
    GoLineInfo out;
    const GoFuncInfo* f = functionAt(pc);
    if (!f) f = functionContaining(pc);
    if (!f) return out;
    if (f->pcfileOff == 0 || f->pclnOff == 0) return out;
    const auto& tab = pctabRegion();
    int32_t fileno = pcvalue(tab, f->pcfileOff, f->entry, pc);
    int32_t line = pcvalue(tab, f->pclnOff, f->entry, pc);
    if (fileno < 0 || line < 0) return out;
    out.file = fileNameForFileIndex(*f, fileno);
    out.line = line;
    out.valid = !out.file.empty() || line > 0;
    return out;
}

// ===================== locate + parse(ProgramView) =====================

Result<GoPclnTab> GoPclnTab::parse(const ProgramView& view) {
    // Candidate spans are subspans of section bytes; parse() copies what
    // it needs, so temporaries are fine.
    auto tryParse = [&](std::span<const uint8_t> s,
                        std::optional<uint64_t> ts) -> Result<GoPclnTab> {
        if (s.size() < 16) {
            return Result<GoPclnTab>::failure("pclntab: too small");
        }
        return parse(s, ts);
    };

    const auto& secs = view.sections();

    // Derive the text base functab entry offsets are relative to, in the
    // view's own coordinate space. Real linked binaries store textStart=0
    // in the pcHeader — at runtime the base is moduledata.text — so the
    // base must come from the image: the runtime.text symbol when present
    // (exact by definition), else the canonical .text/__text section,
    // else the lowest executable section. Engaged only when the header
    // field is zero (see parse(span)).
    std::optional<uint64_t> textBase;
    auto scanSymbols = [&](const std::vector<ElfSymbol>& syms) {
        for (const ElfSymbol& sym : syms) {
            if (sym.name == "runtime.text" && sym.value != 0) {
                textBase = sym.value;
                return;
            }
        }
    };
    scanSymbols(view.symbols());
    if (!textBase) scanSymbols(view.objects());
    if (!textBase) {
        for (const ElfSection& sec : secs) {
            if ((sec.name == ".text" || sec.name == "__text") &&
                sec.size != 0) {
                textBase = sec.addr;
                break;
            }
        }
    }
    if (!textBase) {
        uint64_t best = 0;
        for (const ElfSection& sec : secs) {
            if ((sec.flags & 0x4) == 0 || sec.size == 0) continue;  // SHF_EXECINSTR
            if (best == 0 || sec.addr < best) best = sec.addr;
        }
        if (best != 0) textBase = best;
    }

    // 1. Sections named *gopclntab* — the canonical location on ELF
    //    (.gopclntab) and Mach-O (__gopclntab).
    for (const ElfSection& sec : secs) {
        if (lower(sec.name).find("gopclntab") == std::string::npos) {
            continue;
        }
        auto span = view.view(sec.addr, static_cast<size_t>(sec.size));
        if (!span) continue;
        auto r = tryParse(*span, textBase);
        if (r) return r;
        // The table may not sit at the section start — fall through to
        // the magic scan below for this section.
        const uint8_t* p = span->data();
        const size_t n = span->size();
        for (size_t i = 0; i + 16 <= n; ++i) {
            // Cheap header pre-filter before the full parse.
            if (p[i + 4] != 0 || p[i + 5] != 0) continue;
            if (p[i + 6] != 1 && p[i + 6] != 2 && p[i + 6] != 4) continue;
            if (p[i + 7] != 4 && p[i + 7] != 8) continue;
            auto sub = tryParse(
                std::span<const uint8_t>(p + i, n - i), textBase);
            if (sub) return sub;
        }
    }

    // 2. runtime.pclntab symbol (present even when the section name is
    //    unhelpful, e.g. Go PE binaries keep it inside .rdata).
    auto trySymbol = [&](const ElfSymbol& sym) -> Result<GoPclnTab> {
        if (sym.name != "runtime.pclntab") {
            return Result<GoPclnTab>::failure("not pclntab");
        }
        for (const ElfSection& sec : secs) {
            if (sym.value < sec.addr ||
                sym.value >= sec.addr + sec.size) {
                continue;
            }
            auto span = view.view(sec.addr, static_cast<size_t>(sec.size));
            if (!span) continue;
            const uint64_t off = sym.value - sec.addr;
            if (off >= span->size()) continue;
            return tryParse(
                span->subspan(static_cast<size_t>(off)), textBase);
        }
        return Result<GoPclnTab>::failure("pclntab symbol unmapped");
    };
    for (const ElfSymbol& sym : view.symbols()) {
        auto r = trySymbol(sym);
        if (r) return r;
    }
    for (const ElfSymbol& sym : view.objects()) {
        auto r = trySymbol(sym);
        if (r) return r;
    }

    // 3. Fallback: magic-scan every section's bytes.
    for (const ElfSection& sec : secs) {
        auto span = view.view(sec.addr, static_cast<size_t>(sec.size));
        if (!span || span->size() < 16) continue;
        const uint8_t* p = span->data();
        const size_t n = span->size();
        for (size_t i = 0; i + 16 <= n; ++i) {
            if (p[i + 4] != 0 || p[i + 5] != 0) continue;
            if (p[i + 6] != 1 && p[i + 6] != 2 && p[i + 6] != 4) continue;
            if (p[i + 7] != 4 && p[i + 7] != 8) continue;
            uint32_t m = static_cast<uint32_t>(p[i]) |
                         (static_cast<uint32_t>(p[i + 1]) << 8) |
                         (static_cast<uint32_t>(p[i + 2]) << 16) |
                         (static_cast<uint32_t>(p[i + 3]) << 24);
            if (m != kMagicGo12 && m != kMagicGo116 && m != kMagicGo118 &&
                m != kMagicGo120) {
                // Big-endian tables have the magic byte-reversed; check
                // the reversed form too.
                uint32_t mb = (static_cast<uint32_t>(p[i]) << 24) |
                              (static_cast<uint32_t>(p[i + 1]) << 16) |
                              (static_cast<uint32_t>(p[i + 2]) << 8) |
                              static_cast<uint32_t>(p[i + 3]);
                if (mb != kMagicGo12 && mb != kMagicGo116 &&
                    mb != kMagicGo118 && mb != kMagicGo120) {
                    continue;
                }
            }
            auto sub = tryParse(
                std::span<const uint8_t>(p + i, n - i), textBase);
            if (sub) return sub;
        }
    }

    return Result<GoPclnTab>::failure(
        "gopcln: no pclntab found in image");
}

// ===================== build ID + build settings =====================
// See include/dc/gopcln.hpp for the format overview. Layout verified
// against Go debug/buildinfo (readRawBuildInfo/searchMagic/decodeString)
// and cmd/link/internal/ld (elfnote, .note.go.buildid, buildid marker).

namespace {

// "\xff Go buildinf:" — 14-byte buildinfo magic.
constexpr uint8_t kBuildInfoMagic[14] = {
    0xFF, 'G', 'o', ' ', 'b', 'u', 'i', 'l',
    'd', 'i', 'n', 'f', ':'};
// "\xff Go build ID: \"" — Mach-O/PE build-ID marker prefix (the
// closing quote and `\n \xff` trailer are parsed, not required).
constexpr uint8_t kBuildIDMarker[16] = {
    0xFF, ' ', 'G', 'o', ' ', 'b', 'u',
    'i', 'l', 'd', ' ', 'I', 'D', ':', ' ', '"'};
constexpr size_t kBuildInfoHeaderSize = 32;
constexpr size_t kBuildInfoAlign = 16;

bool readUvarintAt(std::span<const uint8_t> d, size_t off, uint64_t& out,
                   size_t& used) {
    uint64_t v = 0;
    int shift = 0;
    used = 0;
    for (int i = 0; i < 10; ++i) {
        if (off + used >= d.size()) return false;
        uint8_t b = d[off + used];
        ++used;
        if (i == 9 && b > 1) return false;  // u64 overflow guard
        v |= static_cast<uint64_t>(b & 0x7F) << shift;
        if ((b & 0x80) == 0) {
            out = v;
            return true;
        }
        shift += 7;
    }
    return false;
}

// Pointer-sized word at byte offset `o` inside `d` (4 or 8 bytes).
bool readPtrBytes(std::span<const uint8_t> d, size_t o, uint32_t ptrSize,
                  bool be, uint64_t& v) {
    if (o + ptrSize > d.size()) return false;
    v = 0;
    if (be) {
        for (uint32_t i = 0; i < ptrSize; ++i)
            v = (v << 8) | d[o + i];
    } else {
        for (uint32_t i = 0; i < ptrSize; ++i)
            v |= static_cast<uint64_t>(d[o + i]) << (8 * i);
    }
    return true;
}

// Go string header {ptr, len} at virtual address `addr` — used only by
// the pre-Go1.18 pointer form of the buildinfo blob.
std::string readGoStringAt(const ProgramView& view, uint64_t addr,
                           uint32_t ptrSize, bool be) {
    auto hdr = view.view(addr, static_cast<size_t>(2 * ptrSize));
    if (!hdr) return {};
    uint64_t dataAddr = 0, len = 0;
    if (!readPtrBytes(*hdr, 0, ptrSize, be, dataAddr) ||
        !readPtrBytes(*hdr, ptrSize, ptrSize, be, len)) {
        return {};
    }
    // len is a Go int; cap absurd values before asking the view.
    if (len > (64ull << 20)) return {};
    auto s = view.view(dataAddr, static_cast<size_t>(len));
    if (!s) return {};
    return std::string(reinterpret_cast<const char*>(s->data()), s->size());
}

// Decode the buildinfo blob whose magic sits at the start of `d`
// (d extends to the end of the containing section — inline strings may
// run past the 32-byte header). Fills vers/mod; returns false on any
// malformed input. Mirrors debug/buildinfo decodeString/readString.
bool decodeBuildInfoBlob(std::span<const uint8_t> d,
                         const ProgramView& view, std::string& vers,
                         std::string& mod) {
    if (d.size() < kBuildInfoHeaderSize + 1) return false;
    if (std::memcmp(d.data(), kBuildInfoMagic,
                    sizeof(kBuildInfoMagic)) != 0) {
        return false;
    }
    const uint32_t ptrSize = d[14];
    const uint8_t flags = d[15];
    if (ptrSize != 4 && ptrSize != 8) return false;
    const bool be = (flags & 0x1) != 0;

    if ((flags & 0x2) != 0) {
        // Inline form (Go 1.18+): uvarint-length-prefixed vers then mod
        // immediately after the 32-byte header.
        size_t off = kBuildInfoHeaderSize;
        uint64_t n = 0;
        size_t used = 0;
        if (!readUvarintAt(d, off, n, used)) return false;
        off += used;
        if (n > d.size() - off) return false;
        vers.assign(reinterpret_cast<const char*>(d.data() + off),
                    static_cast<size_t>(n));
        off += static_cast<size_t>(n);
        if (!readUvarintAt(d, off, n, used)) return false;
        off += used;
        if (n > d.size() - off) return false;
        mod.assign(reinterpret_cast<const char*>(d.data() + off),
                   static_cast<size_t>(n));
    } else {
        // Pointer form (pre-Go1.18): versPtr @16, modPtr @16+ptrSize,
        // each pointing at a Go string header elsewhere in the image.
        uint64_t versPtr = 0, modPtr = 0;
        if (!readPtrBytes(d, 16, ptrSize, be, versPtr) ||
            !readPtrBytes(d, 16 + ptrSize, ptrSize, be, modPtr)) {
            return false;
        }
        vers = readGoStringAt(view, versPtr, ptrSize, be);
        mod = readGoStringAt(view, modPtr, ptrSize, be);
    }
    return !vers.empty();
}

// Decode a Go strconv.Quote-style string literal (the modinfo writer
// quotes keys/values containing spaces, '=' or other specials). Input
// must start and end with '"'; anything else is returned verbatim.
std::string goUnquote(std::string_view s) {
    if (s.size() < 2 || s.front() != '"' || s.back() != '"') {
        return std::string(s);
    }
    auto hexVal = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    auto appendUTF8 = [](std::string& out, uint32_t cp) {
        if (cp < 0x80) {
            out += static_cast<char>(cp);
        } else if (cp < 0x800) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 1; i + 1 < s.size(); ++i) {
        const char c = s[i];
        if (c != '\\') {
            out += c;
            continue;
        }
        if (++i + 1 > s.size()) break;
        const char e = s[i];
        switch (e) {
            case 'a': out += '\a'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            case 'v': out += '\v'; break;
            case '\\': out += '\\'; break;
            case '"': out += '"'; break;
            case '\'': out += '\''; break;
            case 'x': {
                if (i + 2 >= s.size()) { out += 'x'; break; }
                const int hi = hexVal(s[i + 1]), lo = hexVal(s[i + 2]);
                if (hi < 0 || lo < 0) { out += 'x'; break; }
                out += static_cast<char>((hi << 4) | lo);
                i += 2;
                break;
            }
            case 'u':
            case 'U': {
                const int need = (e == 'u') ? 4 : 8;
                if (i + need >= s.size()) { out += e; break; }
                uint32_t cp = 0;
                bool ok = true;
                for (int h = 1; h <= need; ++h) {
                    const int hv = hexVal(s[i + h]);
                    if (hv < 0) { ok = false; break; }
                    cp = (cp << 4) | static_cast<uint32_t>(hv);
                }
                if (!ok) { out += e; break; }
                appendUTF8(out, cp);
                i += need;
                break;
            }
            default: out += e; break;
        }
    }
    return out;
}

// Parse the modinfo string (already sentinel-stripped by the caller)
// into the GoBuildInfo module/settings fields. Record format is
// tab-separated lines: `path`, `mod`, `dep`, `=>` (replace), `build`.
void parseModInfoStore(const std::string& mod, GoBuildInfo& bi) {
    // Strip the 16-byte sentinels when framed (Go >= 1.18 module
    // builds); debug/buildinfo uses len>=33 && mod[len-17]=='\n'.
    std::string_view text(mod);
    if (mod.size() >= 33 && mod[mod.size() - 17] == '\n') {
        text = std::string_view(mod.data() + 16, mod.size() - 32);
    }
    bool haveMod = false;
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t nl = text.find('\n', pos);
        const std::string_view line =
            text.substr(pos, nl == std::string_view::npos
                                ? std::string_view::npos
                                : nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1;
        if (line.compare(0, 6, "build\t") == 0) {
            const std::string_view kv = line.substr(6);
            const size_t eq = kv.find('=');
            if (eq == std::string_view::npos) continue;
            GoBuildSetting s;
            s.key = goUnquote(kv.substr(0, eq));
            s.value = goUnquote(kv.substr(eq + 1));
            bi.settings.push_back(std::move(s));
        } else if (!haveMod && line.compare(0, 4, "mod\t") == 0) {
            haveMod = true;
            // mod\t<path>\t<version>[\t<sum-or-replace>]
            const std::string_view rest = line.substr(4);
            const size_t t1 = rest.find('\t');
            if (t1 == std::string_view::npos) continue;
            bi.modulePath = std::string(rest.substr(0, t1));
            const std::string_view ver = rest.substr(t1 + 1);
            const size_t t2 = ver.find('\t');
            bi.moduleVersion =
                std::string(ver.substr(0, t2));
        } else if (line.compare(0, 4, "dep\t") == 0) {
            // dep\t<path>\t<version>[\t<sum>]
            const std::string_view rest = line.substr(4);
            const size_t t1 = rest.find('\t');
            if (t1 == std::string_view::npos) continue;
            GoModuleDep dep;
            dep.path = std::string(rest.substr(0, t1));
            const std::string_view ver = rest.substr(t1 + 1);
            const size_t t2 = ver.find('\t');
            dep.version = std::string(ver.substr(0, t2));
            if (t2 != std::string_view::npos) {
                dep.sum = std::string(ver.substr(t2 + 1));
            }
            bi.deps.push_back(std::move(dep));
        }
        // "path\t" (main package path) and "=>\t" (replace records)
        // are parsed but not surfaced — modulePath/version cover the
        // main module and deps cover the rest.
    }
}

// Scan `d` for the buildinfo magic at 16-byte-aligned offsets
// (debug/buildinfo searchMagic aligns on the virtual address).
bool findBuildInfoInSpan(std::span<const uint8_t> d, Addr secAddr,
                         const ProgramView& view, GoBuildInfo& bi) {
    if (d.size() < kBuildInfoHeaderSize + 1) return false;
    size_t i = 0;
    while (i + kBuildInfoHeaderSize + 1 <= d.size()) {
        // memchr for the 0xFF lead byte, then verify magic + alignment.
        const void* hit = std::memchr(d.data() + i, 0xFF,
                                      d.size() - i);
        if (!hit) return false;
        i = static_cast<size_t>(
            static_cast<const uint8_t*>(hit) - d.data());
        if (i + kBuildInfoHeaderSize + 1 > d.size()) return false;
        if ((secAddr + i) % kBuildInfoAlign == 0 &&
            std::memcmp(d.data() + i, kBuildInfoMagic,
                        sizeof(kBuildInfoMagic)) == 0) {
            std::string vers, mod;
            if (decodeBuildInfoBlob(d.subspan(i), view, vers, mod)) {
                bi.found = true;
                bi.addr = secAddr + i;
                bi.goVersion = std::move(vers);
                parseModInfoStore(mod, bi);
                return true;
            }
        }
        ++i;
    }
    return false;
}

// ELF note walk: namesz/descsz/type u32 triplets, 4-byte aligned name
// and desc. Returns the desc bytes of the first NT_GO_BUILDID(=4)
// note owned by "Go", "" when absent/malformed.
std::string parseGoBuildIDNote(std::span<const uint8_t> d, bool be) {
    auto rd32 = [&](size_t o, uint32_t& v) -> bool {
        if (o + 4 > d.size()) return false;
        if (be) {
            v = (static_cast<uint32_t>(d[o]) << 24) |
                (static_cast<uint32_t>(d[o + 1]) << 16) |
                (static_cast<uint32_t>(d[o + 2]) << 8) | d[o + 3];
        } else {
            v = static_cast<uint32_t>(d[o]) |
                (static_cast<uint32_t>(d[o + 1]) << 8) |
                (static_cast<uint32_t>(d[o + 2]) << 16) |
                (static_cast<uint32_t>(d[o + 3]) << 24);
        }
        return true;
    };
    size_t off = 0;
    while (off + 12 <= d.size()) {
        uint32_t namesz = 0, descsz = 0, type = 0;
        if (!rd32(off, namesz) || !rd32(off + 4, descsz) ||
            !rd32(off + 8, type)) {
            break;
        }
        if (namesz == 0 || namesz > 64 || descsz > d.size()) break;
        const size_t nameOff = off + 12;
        if (nameOff + namesz > d.size()) break;
        const size_t descOff = (nameOff + namesz + 3) & ~size_t(3);
        if (descOff > d.size() || descOff + descsz > d.size()) break;
        if (type == 4 && namesz >= 2 && d[nameOff] == 'G' &&
            d[nameOff + 1] == 'o') {
            std::string id(reinterpret_cast<const char*>(d.data()) +
                               descOff,
                           descsz);
            while (!id.empty() && id.back() == '\0') id.pop_back();
            const bool printable =
                !id.empty() &&
                std::all_of(id.begin(), id.end(), [](char c) {
                    return c >= 0x20 && c < 0x7F;
                });
            if (printable) return id;
        }
        const size_t next = (descOff + descsz + 3) & ~size_t(3);
        if (next <= off) break;
        off = next;
    }
    return {};
}

// Scan a byte span for the `\xff Go build ID: "<id>"` marker (Mach-O/PE
// text-segment form). Returns the quoted ID, "" when absent.
std::string scanBuildIDMarker(std::span<const uint8_t> d) {
    for (size_t i = 0; i + sizeof(kBuildIDMarker) <= d.size(); ++i) {
        if (d[i] != 0xFF) continue;
        if (std::memcmp(d.data() + i, kBuildIDMarker,
                        sizeof(kBuildIDMarker)) != 0) {
            continue;
        }
        const size_t j = i + sizeof(kBuildIDMarker);
        const size_t end = std::min(d.size(), j + 512);
        size_t k = j;
        while (k < end && d[k] != '"') ++k;
        if (k >= end || k == j) continue;
        const std::string id(reinterpret_cast<const char*>(d.data()) + j,
                             k - j);
        // Go build IDs are url-safe-base64 fields joined by '/'.
        const bool ok = std::all_of(id.begin(), id.end(), [](char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                   (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                   c == '/';
        });
        if (ok) return id;
    }
    return {};
}

std::string findGoBuildID(const ProgramView& view) {
    const auto& secs = view.sections();
    // 1. Sections named *buildid* (.note.go.buildid on ELF): ELF note
    //    decode in both endiannesses, then the raw marker as a fallback
    //    (covers non-ELF images that reuse the section name).
    for (const ElfSection& sec : secs) {
        if (lower(sec.name).find("buildid") == std::string::npos) continue;
        auto span = view.view(sec.addr, static_cast<size_t>(sec.size));
        if (!span) continue;
        for (bool be : {false, true}) {
            std::string id = parseGoBuildIDNote(*span, be);
            if (!id.empty()) return id;
        }
        std::string id = scanBuildIDMarker(*span);
        if (!id.empty()) return id;
    }
    // 2. `go:buildid` symbol — present when the marker's symbol table
    //    entry survives (common on Mach-O, sometimes ELF).
    auto trySym = [&](const ElfSymbol& sym) -> std::string {
        if (sym.name != "go:buildid") return {};
        auto span = view.view(sym.value, 512);
        if (!span) return {};
        return scanBuildIDMarker(*span);
    };
    for (const ElfSymbol& sym : view.symbols()) {
        std::string id = trySym(sym);
        if (!id.empty()) return id;
    }
    for (const ElfSymbol& sym : view.objects()) {
        std::string id = trySym(sym);
        if (!id.empty()) return id;
    }
    // 3. Fallback: marker scan of every allocated section.
    for (const ElfSection& sec : secs) {
        if ((sec.flags & 0x2 /*SHF_ALLOC*/) == 0) continue;
        auto span = view.view(sec.addr, static_cast<size_t>(sec.size));
        if (!span) continue;
        std::string id = scanBuildIDMarker(*span);
        if (!id.empty()) return id;
    }
    return {};
}

void findBuildInfoBlob(const ProgramView& view, GoBuildInfo& bi) {
    const auto& secs = view.sections();
    // 1. Named sections first: .go.buildinfo (ELF), __go_buildinfo
    //    (Mach-O). The magic may sit at the section start or anywhere
    //    inside it.
    for (const ElfSection& sec : secs) {
        if (lower(sec.name).find("buildinfo") == std::string::npos) {
            continue;
        }
        auto span = view.view(sec.addr, static_cast<size_t>(sec.size));
        if (span && findBuildInfoInSpan(*span, sec.addr, view, bi)) {
            return;
        }
    }
    // 2. Fallback: magic-scan every allocated section (PE keeps the blob
    //    in the first writable data section; same strategy as
    //    debug/buildinfo's searchMagic over DataStart).
    for (const ElfSection& sec : secs) {
        if ((sec.flags & 0x2 /*SHF_ALLOC*/) == 0) continue;
        auto span = view.view(sec.addr, static_cast<size_t>(sec.size));
        if (span && findBuildInfoInSpan(*span, sec.addr, view, bi)) {
            return;
        }
    }
}

}  // namespace

const std::string* GoBuildInfo::setting(const std::string& key) const {
    for (const GoBuildSetting& s : settings) {
        if (s.key == key) return &s.value;
    }
    return nullptr;
}

GoBuildInfo parseGoBuildInfo(const ProgramView& view) {
    GoBuildInfo bi;
    bi.buildID = findGoBuildID(view);
    findBuildInfoBlob(view, bi);
    return bi;
}

}  // namespace dc
