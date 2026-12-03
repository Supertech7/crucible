// .eh_frame / .gcc_except_table parsing for exception-handling landing
// pads — see include/dc/ehframe.hpp for the decoded surface and the
// documented scope limits. DWARF CFI *instructions* inside CIE/FDE
// records are skipped (only augmentation fields are decoded); malformed
// or truncated input degrades to skipped records, never guessed data.

#include "dc/ehframe.hpp"

#include <algorithm>
#include <cstring>

namespace dc {
namespace {

// ---- bounded little-endian cursor over one section ------------------------

struct Cur {
    std::span<const uint8_t> b;
    size_t p = 0;
    bool fail = false;

    bool left(size_t n) const { return !fail && p + n <= b.size() && p <= b.size(); }
    uint8_t u8() {
        if (!left(1)) { fail = true; return 0; }
        return b[p++];
    }
    uint16_t u16() {
        if (!left(2)) { fail = true; return 0; }
        const uint16_t v = static_cast<uint16_t>(b[p]) |
                           (static_cast<uint16_t>(b[p + 1]) << 8);
        p += 2;
        return v;
    }
    uint32_t u32() {
        if (!left(4)) { fail = true; return 0; }
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(b[p + i]) << (8 * i);
        p += 4;
        return v;
    }
    uint64_t u64() {
        if (!left(8)) { fail = true; return 0; }
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<uint64_t>(b[p + i]) << (8 * i);
        p += 8;
        return v;
    }
    // Unsigned/signed LEB128; `neg` selects sleb128 semantics.
    uint64_t leb(bool neg) {
        uint64_t v = 0;
        int shift = 0;
        for (int i = 0; i < 10; ++i) {  // u64/s64 bound
            if (!left(1)) { fail = true; return 0; }
            const uint8_t c = b[p++];
            v |= static_cast<uint64_t>(c & 0x7f) << shift;
            if (!(c & 0x80)) {
                if (neg && (c & 0x40) && shift < 63)
                    v |= (~uint64_t{0}) << (shift + 7);
                return v;
            }
            shift += 7;
        }
        fail = true;  // overlong encoding
        return 0;
    }
};

// ---- DW_EH_PE_* pointer encodings ------------------------------------------
// unwind.h values: format in the low nibble, application in bits 4-6,
// DW_EH_PE_indirect = 0x80, DW_EH_PE_omit = 0xff.
constexpr uint8_t kPeOmit = 0xff;

// Reads one value encoded with `enc`'s *format* only (uleb/sleb/udata/
// sdata/absptr) at cursor position `off` inside `sec`. Sign-extends
// signed formats into int64; absptr consumes `ptrSize` bytes. Advances
// `off`. Fails (returns false) on unsupported/truncated encodings —
// callers treat that as "no value", never a guess.
bool readEncodedFormat(std::span<const uint8_t> sec, size_t& off, uint8_t enc,
                       uint32_t ptrSize, int64_t& out) {
    const uint8_t fmt = enc & 0x0f;
    switch (fmt) {
        case 0x00: {  // absptr
            if (ptrSize != 4 && ptrSize != 8) return false;
            if (off + ptrSize > sec.size()) return false;
            uint64_t v = 0;
            for (uint32_t i = 0; i < ptrSize; ++i)
                v |= static_cast<uint64_t>(sec[off + i]) << (8 * i);
            off += ptrSize;
            out = static_cast<int64_t>(v);
            return true;
        }
        case 0x01: {  // uleb128
            Cur c{sec, off};
            out = static_cast<int64_t>(c.leb(false));
            if (c.fail) return false;
            off = c.p;
            return true;
        }
        case 0x02:
        case 0x03:
        case 0x04: {  // udata2/4/8
            const uint32_t n = fmt == 0x02 ? 2 : (fmt == 0x03 ? 4 : 8);
            if (off + n > sec.size()) return false;
            uint64_t v = 0;
            for (uint32_t i = 0; i < n; ++i)
                v |= static_cast<uint64_t>(sec[off + i]) << (8 * i);
            off += n;
            out = static_cast<int64_t>(v);
            return true;
        }
        case 0x09: {  // sleb128
            Cur c{sec, off};
            out = static_cast<int64_t>(c.leb(true));
            if (c.fail) return false;
            off = c.p;
            return true;
        }
        case 0x0a:
        case 0x0b:
        case 0x0c: {  // sdata2/4/8 — sign-extend
            const uint32_t n = fmt == 0x0a ? 2 : (fmt == 0x0b ? 4 : 8);
            if (off + n > sec.size()) return false;
            uint64_t v = 0;
            for (uint32_t i = 0; i < n; ++i)
                v |= static_cast<uint64_t>(sec[off + i]) << (8 * i);
            off += n;
            const uint32_t bits = n * 8;
            if (bits < 64 && (v >> (bits - 1)) & 1)
                v |= (~uint64_t{0}) << bits;
            out = static_cast<int64_t>(v);
            return true;
        }
        default:
            return false;
    }
}

// Reads a full encoded *pointer* (format + application bits) at section
// offset `off`; `fieldVA` is the VA of the field itself (the pcrel
// base). `secAddr`/`secSize` bound the section so DW_EH_PE_indirect
// pointers that land back inside the same section can be followed —
// indirect targets outside the section are unsupported (fail).
bool readEncodedPtr(std::span<const uint8_t> sec, Addr secAddr, size_t& off,
                    uint8_t enc, Addr fieldVA, uint32_t ptrSize,
                    uint64_t& out) {
    if (enc == kPeOmit) return false;
    const uint8_t app = enc & 0x70;
    const bool indirect = (enc & 0x80) != 0;
    // 'aligned' (0x50) and the section/segment-relative applications
    // (textrel/datarel/funcrel) need bases this span-only parser does
    // not have — unsupported.
    if (app != 0x00 && app != 0x10) return false;

    int64_t raw = 0;
    const size_t fieldOff = off;
    if (!readEncodedFormat(sec, off, enc, ptrSize, raw)) return false;
    uint64_t val = static_cast<uint64_t>(raw);
    if (app == 0x10) val += fieldVA;  // pcrel: relative to the field

    if (indirect) {
        // The value is an address holding the real pointer. Only
        // resolvable when it points back inside this same section.
        if (val < secAddr || val >= secAddr + sec.size()) return false;
        const size_t target = static_cast<size_t>(val - secAddr);
        if (target + ptrSize > sec.size()) return false;
        uint64_t deref = 0;
        for (uint32_t i = 0; i < ptrSize; ++i)
            deref |= static_cast<uint64_t>(sec[target + i]) << (8 * i);
        val = deref;
    }
    (void)fieldOff;
    out = val;
    return true;
}

// Reads an encoded *offset/length* (no pcrel base applied) — used for
// FDE pc_range and the LSDA call-site fields, which are plain values in
// the encoding's format.
bool readEncodedOffset(std::span<const uint8_t> sec, size_t& off, uint8_t enc,
                       uint32_t ptrSize, uint64_t& out) {
    if (enc == kPeOmit) return false;
    int64_t raw = 0;
    if (!readEncodedFormat(sec, off, enc, ptrSize, raw)) return false;
    out = static_cast<uint64_t>(raw);
    return true;
}

// ---- .eh_frame CIE ----------------------------------------------------------

struct CieInfo {
    size_t start = 0;        // section offset of the record's length field
    uint8_t fdeEnc = 0x00;   // 'R' augmentation: FDE pointer encoding
    bool hasR = false;
    uint8_t lsdaEnc = 0x00;  // 'L' augmentation: LSDA pointer encoding
    bool hasL = false;
    uint8_t persEnc = 0x00;  // 'P' augmentation: personality encoding
    bool hasP = false;
    uint64_t personality = 0;
    bool zAug = false;       // augmentation string began with 'z'
    bool bad = false;        // unknown/oversized augmentation data
};

// Parses one CIE record starting at `off` (the length field). Advances
// `off` past the record on success; returns false on malformed input.
bool parseCie(std::span<const uint8_t> sec, Addr secAddr, size_t& off,
              uint32_t ptrSize, CieInfo& cie) {
    Cur c{sec, off};
    const uint32_t len32 = c.u32();
    if (c.fail || len32 == 0) {  // DWARF64 length handled by caller
        return false;
    }
    // `off` is the record's length-field offset; recLen counts the bytes
    // after it, so the record spans [off, off + 4 + recLen).
    const size_t recLen = len32;
    if (recLen < 8 || off + 4 + recLen > sec.size()) return false;
    const size_t recEnd = off + 4 + recLen;

    // CIE id (must be 0).
    const uint32_t id = c.u32();
    if (c.fail || id != 0) return false;

    cie.start = off;  // offset of the record's length field

    const uint8_t version = c.u8();
    if (c.fail || version == 0 || version > 8) return false;

    // Augmentation string (NUL-terminated, bounded by the record).
    char aug[64];
    size_t augLen = 0;
    for (;;) {
        if (!c.left(1) || c.p >= recEnd) return false;
        const uint8_t ch = c.b[c.p++];
        if (ch == 0) break;
        if (augLen + 1 >= sizeof(aug)) return false;  // absurdly long
        aug[augLen++] = static_cast<char>(ch);
    }
    aug[augLen] = '\0';

    // code alignment (uleb), data alignment (sleb), return-address reg
    // (uleb128 on all targets the decompiler lifts). Bounded by the
    // record end: a truncated header must not consume the next record.
    (void)c.leb(false);
    (void)c.leb(true);
    (void)c.leb(false);
    if (c.fail || c.p > recEnd) return false;

    cie.zAug = augLen > 0 && aug[0] == 'z';

    // Remaining bytes up to recEnd are the CFI instruction stream, except
    // the 'z' augmentation data which sits between the header fields and
    // the instructions.
    size_t augDataOff = 0, augDataLen = 0;
    if (cie.zAug) {
        Cur ac{sec, c.p};
        const uint64_t alen = ac.leb(false);
        if (ac.fail) return false;
        augDataOff = ac.p;
        augDataLen = static_cast<size_t>(alen);
        if (augDataOff > recEnd || augDataLen > recEnd - augDataOff)
            return false;
    }

    if (cie.zAug && augDataLen > 0) {
        // Walk the augmentation string's data-bearing letters in order.
        size_t ap = augDataOff;
        const size_t aend = augDataOff + augDataLen;
        for (size_t i = 1; i < augLen && !cie.bad; ++i) {  // skip 'z'
            const char ch = aug[i];
            auto need = [&](size_t n) { return ap + n <= aend; };
            switch (ch) {
                case 'R':
                    if (!need(1)) { cie.bad = true; break; }
                    cie.fdeEnc = sec[ap++];
                    cie.hasR = true;
                    break;
                case 'P': {
                    if (!need(1)) { cie.bad = true; break; }
                    cie.persEnc = sec[ap++];
                    cie.hasP = true;
                    const Addr fieldVA = secAddr + ap;
                    const size_t fieldStart = ap;
                    uint64_t pers = 0;
                    size_t tp = ap;
                    if (readEncodedPtr(sec, secAddr, tp, cie.persEnc, fieldVA,
                                       ptrSize, pers)) {
                        cie.personality = pers;
                        ap = tp;
                    } else {
                        // Personality undecodable (unsupported application
                        // or indirect target outside the section): still
                        // advance past the encoded field so the remaining
                        // augmentation letters stay aligned. If even the
                        // format can't be sized, the CIE is malformed.
                        int64_t dummy = 0;
                        size_t t = fieldStart;
                        if (readEncodedFormat(sec, t, cie.persEnc, ptrSize,
                                              dummy))
                            ap = t;
                        else
                            cie.bad = true;
                    }
                    break;
                }
                case 'L':
                    if (!need(1)) { cie.bad = true; break; }
                    cie.lsdaEnc = sec[ap++];
                    cie.hasL = true;
                    break;
                case 'S':
                case 'G':
                    break;  // no augmentation data
                default:
                    cie.bad = true;  // 'B' and unknowns: bail honestly
                    break;
            }
        }
        if (cie.bad) return false;
    } else if (cie.zAug) {
        // 'z' present but zero-length augmentation data: only valid when
        // the string carried no data-bearing letters (e.g. "zS").
        for (size_t i = 1; i < augLen; ++i)
            if (aug[i] != 'S' && aug[i] != 'G') return false;
    }

    off = recEnd;
    return true;
}

// Decodes one FDE's LSDA (call-site table + first-level action records)
// given the LSDA's section offset inside exceptTable.
void decodeLsda(std::span<const uint8_t> tab, Addr tabAddr, size_t lsdaOff,
                Addr fdeLowPc, EhFde& fde, uint32_t ptrSize) {
    size_t off = lsdaOff;
    if (off >= tab.size()) return;

    // Landing-pad base encoding, then the base pointer when present.
    const uint8_t lpBaseEnc = tab[off++];
    Addr lpBase = fdeLowPc;  // DW_EH_PE_omit: base is the function start
    if (lpBaseEnc != kPeOmit) {
        uint64_t base = 0;
        const Addr fieldVA = tabAddr + off;
        if (!readEncodedPtr(tab, tabAddr, off, lpBaseEnc, fieldVA, ptrSize,
                            base))
            return;
        lpBase = static_cast<Addr>(base);
    }

    if (off + 2 > tab.size()) return;
    const uint8_t typeTableEnc = tab[off++];  // recorded for completeness;
    const uint8_t csEnc = tab[off++];         // type table itself skipped
    (void)typeTableEnc;

    // Call-site table length (ULEB128), then the table bytes.
    Cur lc{tab, off};
    const uint64_t csLen = lc.leb(false);
    if (lc.fail) return;
    off = lc.p;
    const size_t csStart = off;
    if (csLen > tab.size() - csStart) return;  // truncated table
    const size_t csEnd = csStart + static_cast<size_t>(csLen);

    // Action table begins right after the call-site table.
    const size_t actionBase = csEnd;

    // Each entry: start, length, landing pad, action — all offsets from
    // lpBase, encoded per csEnc's format.
    while (off < csEnd) {
        const size_t entryStart = off;
        uint64_t startOff = 0, len = 0, lpOff = 0, actionOff = 0;
        if (!readEncodedOffset(tab, off, csEnc, ptrSize, startOff) ||
            !readEncodedOffset(tab, off, csEnc, ptrSize, len) ||
            !readEncodedOffset(tab, off, csEnc, ptrSize, lpOff) ||
            !readEncodedOffset(tab, off, csEnc, ptrSize, actionOff)) {
            break;  // malformed tail: keep entries decoded so far
        }
        if (off > csEnd) break;  // a field straddled the table end

        EhCallSite cs;
        cs.start = lpBase + startOff;
        cs.end = cs.start + len;
        cs.landingPad = lpOff != 0 ? lpBase + lpOff : 0;
        cs.hasAction = actionOff != 0;
        if (cs.hasAction) {
            // Action record: {sdata4 type filter, sdata4 next offset},
            // offsets measured from the action-table base.
            const size_t aoff = actionBase + static_cast<size_t>(actionOff);
            if (aoff + 8 <= tab.size()) {
                int32_t filter = 0;
                uint32_t next = 0;
                std::memcpy(&filter, tab.data() + aoff, 4);
                std::memcpy(&next, tab.data() + aoff + 4, 4);
                // sdata4 is little-endian on every supported target.
                cs.typeFilter = filter;
                cs.nextAction = next;
            }
        }
        fde.callSites.push_back(cs);
        if (off == entryStart) break;  // paranoia: no forward progress
    }
}

}  // namespace

const EhFde* EhFrameInfo::fdeFor(Addr pc) const {
    for (const EhFde& f : fdes)
        if (pc >= f.lowPc && pc < f.highPc) return &f;
    return nullptr;
}

const EhCallSite* EhFrameInfo::callSiteCovering(const EhFde& fde, Addr pc) {
    for (const EhCallSite& cs : fde.callSites)
        if (pc >= cs.start && pc < cs.end) return &cs;
    return nullptr;
}

EhFrameInfo parseEhFrameSections(std::span<const uint8_t> ehFrame,
                                 Addr ehFrameAddr,
                                 std::span<const uint8_t> exceptTable,
                                 Addr exceptTableAddr,
                                 uint32_t addrSize) {
    EhFrameInfo info;
    if (ehFrame.empty() || addrSize != 4 && addrSize != 8) return info;

    info.hasExceptTable = !exceptTable.empty();

    // First pass state: CIEs seen so far (FDEs reference them by offset).
    std::vector<CieInfo> cies;
    auto cieAt = [&](size_t start) -> const CieInfo* {
        for (const CieInfo& c : cies)
            if (c.start == start) return &c;
        return nullptr;
    };

    size_t off = 0;
    while (off + 4 <= ehFrame.size()) {
        // Record header: 4-byte length. A zero length is either the
        // DWARF64 extended-length marker (followed by a nonzero 8-byte
        // length) or inter-record zero padding — producers align entries
        // and pad with zeros outside the length field. Eight zero bytes
        // therefore mean padding; skip them.
        size_t pos = off;
        uint32_t len32 = 0;
        std::memcpy(&len32, ehFrame.data() + pos, 4);
        bool dwarf64 = false;
        size_t lenFieldSize = 4;
        uint64_t recLen = len32;
        if (len32 == 0) {
            if (pos + 12 > ehFrame.size()) break;
            uint64_t extLen = 0;
            std::memcpy(&extLen, ehFrame.data() + pos + 4, 8);
            if (extLen == 0) { off = pos + 4; continue; }  // zero padding
            recLen = extLen;
            dwarf64 = true;
            lenFieldSize = 12;
        }
        if (recLen < 4 || recLen > ehFrame.size() - pos - lenFieldSize) {
            // Length is nonsense — try a bounded resync for the next
            // plausible record header (real producers never emit this;
            // it only guards against a corrupt/truncated section).
            bool found = false;
            const size_t lim = std::min(off + 16, ehFrame.size() - 4);
            for (size_t probe = off + 1; probe <= lim; ++probe) {
                uint32_t l = 0;
                std::memcpy(&l, ehFrame.data() + probe, 4);
                if (l >= 8 && l <= ehFrame.size() - probe - 4) {
                    off = probe;
                    found = true;
                    break;
                }
            }
            if (!found) break;
            continue;
        }
        const size_t bodyStart = pos + lenFieldSize; // id field offset
        // recLen counts the bytes after the (extended) length field —
        // the id field included.
        const size_t end = bodyStart + static_cast<size_t>(recLen);
        if (end > ehFrame.size()) break;

        const size_t idSize = dwarf64 ? 8 : 4;
        if (bodyStart + idSize > end) { off = end; continue; }
        uint64_t id = 0;
        for (uint32_t i = 0; i < idSize; ++i)
            id |= static_cast<uint64_t>(ehFrame[bodyStart + i]) << (8 * i);

        if (id == 0) {
            // CIE.
            CieInfo cie;
            size_t cpos = pos;
            if (!parseCie(ehFrame, ehFrameAddr, cpos, addrSize, cie)) {
                off = end;
                continue;
            }
            cies.push_back(cie);
            off = end;
            continue;
        }

        // FDE: id is the offset back to the CIE, measured from the id
        // field's own position.
        const size_t cieStart = bodyStart - static_cast<size_t>(id);
        const CieInfo* cie = cieAt(cieStart);
        if (!cie) { off = end; continue; }  // unknown CIE: skip honestly

        const uint8_t fdeEnc = cie->hasR ? cie->fdeEnc : 0x00;  // default absptr
        if (fdeEnc == kPeOmit) { off = end; continue; }

        // Decode fields on the record-bounded subspan so a truncated FDE
        // can never read into the next record. `roff` is the offset
        // within `rec`; field VAs stay absolute via recBase.
        const std::span<const uint8_t> rec(ehFrame.data() + pos,
                                           end - pos);
        const Addr recBase = ehFrameAddr + pos;
        size_t roff = lenFieldSize + idSize;

        // pc_begin: full pointer decode (pcrel base = field VA).
        uint64_t pcBegin = 0;
        if (!readEncodedPtr(rec, recBase, roff, fdeEnc,
                            recBase + roff, addrSize, pcBegin)) {
            off = end;
            continue;
        }
        // pc_range: format-only value (never pcrel).
        uint64_t pcRange = 0;
        if (!readEncodedOffset(rec, roff, fdeEnc, addrSize, pcRange)) {
            off = end;
            continue;
        }

        EhFde fde;
        fde.lowPc = static_cast<Addr>(pcBegin);
        fde.highPc = fde.lowPc + pcRange;
        fde.personality = cie->hasP ? cie->personality : 0;

        // 'z' augmentation: ULEB length then augmentation data whose first
        // field is the LSDA pointer (only when the CIE carried 'R').
        if (cie->zAug) {
            Cur ac{rec, roff};
            const uint64_t alen = ac.leb(false);
            if (ac.fail) { off = end; continue; }
            const size_t astart = ac.p;
            if (alen > rec.size() - astart) { off = end; continue; }
            if (cie->hasR && alen > 0) {
                // LSDA pointer uses the 'L' encoding (default absptr).
                const uint8_t lsdaEnc = cie->hasL ? cie->lsdaEnc : 0x00;
                if (lsdaEnc != kPeOmit) {
                    size_t lo = astart;
                    uint64_t lsda = 0;
                    if (readEncodedPtr(rec, recBase, lo, lsdaEnc,
                                       recBase + lo, addrSize, lsda))
                        fde.lsda = static_cast<Addr>(lsda);
                }
            }
        }

        // Decode the LSDA's call-site table.
        if (fde.lsda != 0 && !exceptTable.empty() &&
            fde.lsda >= exceptTableAddr &&
            fde.lsda - exceptTableAddr < exceptTable.size()) {
            decodeLsda(exceptTable, exceptTableAddr,
                       static_cast<size_t>(fde.lsda - exceptTableAddr),
                       fde.lowPc, fde, addrSize);
        }

        info.fdes.push_back(std::move(fde));
        off = end;
    }

    info.ok = !info.fdes.empty() || !cies.empty();
    return info;
}

}  // namespace dc
