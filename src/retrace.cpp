// .retrace trace-file serialization (see include/dc/retrace.hpp for the
// format spec). Little-endian throughout; version 1.

#include "dc/retrace.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>

namespace dc {
namespace {

constexpr char kMagic[8] = {'D', 'C', 'R', 'T', 'R', 'A', 'C', 'E'};
constexpr uint32_t kVersion = 1;
constexpr uint32_t kFnvOffset = 0x811c9dc5u;
constexpr uint32_t kFnvPrime = 0x01000193u;
constexpr uint32_t kCsrNone = 0xffffffffu;

// Section ids.
constexpr uint32_t kSecBaseState = 1;
constexpr uint32_t kSecCsrImages = 2;
constexpr uint32_t kSecRecords = 3;
constexpr uint32_t kSecComment = 4;
// Arch-generic delta records (Arm64Emu/X64Emu trace rings — see
// include/dc/retrace.hpp). Additive under format version 1: RV32
// files never carry it and 64-bit files never carry kSecRecords.
constexpr uint32_t kSecArchRecords = 5;

constexpr size_t kSimSnapSize =
    32 * 4 +   // regs
    32 * 8 +   // fregs
    4096 * 4 + // csr
    8 +        // pc
    8 +        // steps
    8;         // reservationAddr
constexpr size_t kWriteRecSize = 8 + 4 + 4 + 4;  // addr,size,value,oldValue
// Fixed per-record prefix: result,step,pc,insnLen,insn,nextPc,steps,
// reservationAddr,regs,fregs,writeCount,csrIndex.
constexpr size_t kRecordFixed =
    4 + 8 + 8 + 4 + 4 + 8 + 8 + 8 + 32 * 4 + 32 * 8 + 4 + 4;
constexpr size_t kCsrImageBytes = 4096 * 4;
// Minimum bytes one section-5 record can occupy: result, step,
// stepsAfter, pc, nextPc, insnLen, nWrites, nRegs (writes/regs/insn
// bytes are all count/length-prefixed extras on top).
constexpr size_t kArchRecordFixed =
    4 + 8 + 8 + 8 + 8 + 4 + 4 + 4;   // = 48
constexpr uint32_t kArchMaxInsn = 16;
constexpr uint32_t kArchMaxWriteBytes = 64;   // x64 zmm store width
constexpr uint32_t kArchMaxRegBits = 512;     // x64 zmm chunk width

uint32_t fnv1a(const uint8_t* p, size_t n) {
    uint32_t h = kFnvOffset;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= kFnvPrime;
    }
    return h;
}

struct Writer {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) {
        u8(static_cast<uint8_t>(v));
        u8(static_cast<uint8_t>(v >> 8));
    }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) u8(static_cast<uint8_t>(v >> (8 * i)));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i) u8(static_cast<uint8_t>(v >> (8 * i)));
    }
    void bytes(const void* p, size_t n) {
        const uint8_t* c = static_cast<const uint8_t*>(p);
        b.insert(b.end(), c, c + n);
    }
    void str(const std::string& s) {
        u32(static_cast<uint32_t>(s.size()));
        bytes(s.data(), s.size());
    }
    void padTo(size_t align) {
        while (b.size() % align) u8(0);
    }
};

void putSim(Writer& w, const Sim& s) {
    w.bytes(s.regs, sizeof(s.regs));
    w.bytes(s.fregs, sizeof(s.fregs));
    w.bytes(s.csr, sizeof(s.csr));
    w.u64(s.pc);
    w.u64(s.steps);
    w.u64(s.reservationAddr);
}

void putRecordFixed(Writer& w, const TraceRecord& r) {
    w.u32(static_cast<uint32_t>(r.result));
    w.u64(r.step);
    w.u64(r.pc);
    w.u32(r.insnLen);
    w.u32(r.insn);
    w.u64(r.nextPc);
    w.u64(r.steps);
    w.u64(r.reservationAddr);
    w.bytes(r.regs, sizeof(r.regs));
    w.bytes(r.fregs, sizeof(r.fregs));
}

Result<void> writeFile(const std::string& path, const std::vector<uint8_t>& b) {
    FILE* fp = nullptr;
#ifdef _MSC_VER
    if (fopen_s(&fp, path.c_str(), "wb") != 0) fp = nullptr;
#else
    fp = std::fopen(path.c_str(), "wb");
#endif
    if (!fp) return Result<void>::failure("cannot open " + path + " for writing");
    const bool ok =
        std::fwrite(b.data(), 1, b.size(), fp) == b.size();
    std::fclose(fp);
    if (!ok) return Result<void>::failure("short write on " + path);
    return Result<void>::success();
}

// Serializes records + metadata into the .retrace byte image. Shared by
// both saveTrace overloads.
Result<std::vector<uint8_t>> encodeTrace(
    const std::vector<TraceRecord>& records, TraceFileMeta meta,
    const Sim* baseState) {
    // Dedupe CSR images by pointer identity (the emulator's COW sharing
    // means adjacent records typically share one image).
    std::map<const TraceCsrImage*, uint32_t> csrIndex;
    std::vector<const TraceCsrImage*> csrOrder;
    auto csrIdx = [&](const TraceRecord& r) -> uint32_t {
        if (!r.csr) return kCsrNone;
        auto it = csrIndex.find(r.csr.get());
        if (it != csrIndex.end()) return it->second;
        const uint32_t idx = static_cast<uint32_t>(csrOrder.size());
        csrIndex.emplace(r.csr.get(), idx);
        csrOrder.push_back(r.csr.get());
        return idx;
    };

    // Populate the CSR dedupe table before writing sections: the image
    // table section must be emitted before the records that index it.
    for (const TraceRecord& r : records) csrIdx(r);

    Writer w;
    w.bytes(kMagic, 8);
    w.u32(kVersion);
    const size_t headerLenPos = w.b.size();
    w.u32(0);  // headerLen placeholder

    // ---- header block (v1, 48 bytes) ----
    w.u32(meta.archId);
    w.u32(meta.traceMode);
    w.u64(meta.recordCount);
    w.u64(meta.capacity);
    w.u64(meta.baseSteps);
    w.u64(meta.entryPc);
    w.u32(meta.hasBaseState ? 1u : 0u);
    w.u32(0);  // reserved
    const size_t headerLen = w.b.size() - 16;  // bytes after magic+ver+len
    w.b[headerLenPos + 0] = static_cast<uint8_t>(headerLen);
    w.b[headerLenPos + 1] = static_cast<uint8_t>(headerLen >> 8);
    w.b[headerLenPos + 2] = static_cast<uint8_t>(headerLen >> 16);
    w.b[headerLenPos + 3] = static_cast<uint8_t>(headerLen >> 24);

    // ---- section: base Sim snapshot ----
    if (meta.hasBaseState && baseState) {
        w.u32(kSecBaseState);
        w.u64(kSimSnapSize);
        putSim(w, *baseState);
    }

    // ---- section: CSR image table ----
    if (!csrOrder.empty()) {
        w.u32(kSecCsrImages);
        w.u64(8 + csrOrder.size() * kCsrImageBytes);
        w.u64(csrOrder.size());
        for (const TraceCsrImage* img : csrOrder)
            w.bytes(img->v.data(), img->v.size() * sizeof(uint32_t));
    }

    // ---- section: records ----
    {
        // Two-pass sizing is unnecessary — Writer grows dynamically.
        const size_t secStart = w.b.size();
        w.u32(kSecRecords);
        w.u64(0);  // length placeholder
        const size_t payloadStart = w.b.size();
        for (const TraceRecord& r : records) {
            putRecordFixed(w, r);
            w.u32(static_cast<uint32_t>(r.writes.size()));
            for (const MemWriteRecord& wr : r.writes) {
                w.u64(wr.addr);
                w.u32(wr.size);
                w.u32(wr.value);
                w.u32(wr.oldValue);
            }
            w.u32(csrIdx(r));
        }
        const uint64_t payloadLen =
            static_cast<uint64_t>(w.b.size() - payloadStart);
        w.b[secStart + 4 + 0] = static_cast<uint8_t>(payloadLen);
        w.b[secStart + 4 + 1] = static_cast<uint8_t>(payloadLen >> 8);
        w.b[secStart + 4 + 2] = static_cast<uint8_t>(payloadLen >> 16);
        w.b[secStart + 4 + 3] = static_cast<uint8_t>(payloadLen >> 24);
        w.b[secStart + 4 + 4] = static_cast<uint8_t>(payloadLen >> 32);
        w.b[secStart + 4 + 5] = static_cast<uint8_t>(payloadLen >> 40);
        w.b[secStart + 4 + 6] = static_cast<uint8_t>(payloadLen >> 48);
        w.b[secStart + 4 + 7] = static_cast<uint8_t>(payloadLen >> 56);
    }

    // ---- section: comment ----
    if (!meta.comment.empty()) {
        w.u32(kSecComment);
        w.u64(4 + meta.comment.size());
        w.str(meta.comment);
    }

    // ---- checksum footer ----
    const uint32_t sum = fnv1a(w.b.data(), w.b.size());
    w.u32(sum);
    return Result<std::vector<uint8_t>>::success(std::move(w.b));
}

// Bounds-checked little-endian reader over a byte span.
struct Reader {
    const uint8_t* p = nullptr;
    size_t n = 0;
    size_t pos = 0;
    bool ok = true;
    std::string err;

    bool need(size_t k) {
        if (k > n - pos) {  // pos <= n always
            ok = false;
            err = "truncated file";
            return false;
        }
        return true;
    }
    uint8_t u8() {
        if (!need(1)) return 0;
        return p[pos++];
    }
    uint16_t u16() {
        if (!need(2)) return 0;
        const uint16_t v = static_cast<uint16_t>(p[pos]) |
                           static_cast<uint16_t>(p[pos + 1]) << 8;
        pos += 2;
        return v;
    }
    uint32_t u32() {
        if (!need(4)) return 0;
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[pos + i]) << (8 * i);
        pos += 4;
        return v;
    }
    uint64_t u64() {
        if (!need(8)) return 0;
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[pos + i]) << (8 * i);
        pos += 8;
        return v;
    }
    bool bytes(void* out, size_t k) {
        if (!need(k)) return false;
        std::memcpy(out, p + pos, k);
        pos += k;
        return true;
    }
    // Skips k bytes (bounded).
    bool skip(size_t k) {
        if (!need(k)) return false;
        pos += k;
        return true;
    }
};

Result<Sim> getSim(Reader& r) {
    Sim s{};
    if (!r.bytes(s.regs, sizeof(s.regs)) ||
        !r.bytes(s.fregs, sizeof(s.fregs)) ||
        !r.bytes(s.csr, sizeof(s.csr)))
        return Result<Sim>::failure(r.err);
    s.pc = r.u64();
    s.steps = r.u64();
    s.reservationAddr = r.u64();
    if (!r.ok) return Result<Sim>::failure(r.err);
    return Result<Sim>::success(s);
}

}  // namespace

Result<void> saveTrace(const std::string& path, const Emulator& emu) {
    if (!emu.tracing() && emu.trace().empty()) {
        return Result<void>::failure("emulator has no trace to save");
    }
    std::vector<TraceRecord> records(emu.trace().begin(), emu.trace().end());
    TraceFileMeta meta;
    meta.archId = static_cast<uint32_t>(ArchId::RV32);
    meta.traceMode = static_cast<uint32_t>(emu.traceMode());
    meta.recordCount = records.size();
    meta.capacity = emu.traceCapacity();
    meta.baseSteps = emu.traceBaseState().steps;
    meta.entryPc = emu.traceBaseState().pc;
    meta.hasBaseState = true;
    const Sim* base = &emu.traceBaseState();
    auto enc = encodeTrace(records, meta, base);
    if (!enc) return Result<void>::failure(enc.error);
    return writeFile(path, *enc);
}

Result<void> saveTrace(const std::string& path,
                       const std::vector<TraceRecord>& records,
                       TraceFileMeta meta, const Sim* baseState) {
    meta.recordCount = records.size();  // loader cross-checks this
    meta.hasBaseState = baseState != nullptr;
    auto enc = encodeTrace(records, meta, baseState);
    if (!enc) return Result<void>::failure(enc.error);
    return writeFile(path, *enc);
}

Result<TraceData> loadTrace(const std::string& path) {
    FILE* fp = nullptr;
#ifdef _MSC_VER
    if (fopen_s(&fp, path.c_str(), "rb") != 0) fp = nullptr;
#else
    fp = std::fopen(path.c_str(), "rb");
#endif
    if (!fp) return Result<TraceData>::failure("cannot open " + path);
    std::fseek(fp, 0, SEEK_END);
    const long fsz = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    if (fsz < 0) {
        std::fclose(fp);
        return Result<TraceData>::failure("cannot size " + path);
    }
    if (static_cast<size_t>(fsz) < 16 + 4) {  // magic+ver+len + checksum
        std::fclose(fp);
        return Result<TraceData>::failure(path + ": file too small");
    }
    std::vector<uint8_t> file(static_cast<size_t>(fsz));
    const bool rd =
        std::fread(file.data(), 1, file.size(), fp) == file.size();
    std::fclose(fp);
    if (!rd) return Result<TraceData>::failure(path + ": short read");

    // Checksum covers everything except the trailing u32.
    const size_t sumOff = file.size() - 4;
    const uint32_t want = fnv1a(file.data(), sumOff);
    uint32_t got = 0;
    for (int i = 0; i < 4; ++i)
        got |= static_cast<uint32_t>(file[sumOff + i]) << (8 * i);
    if (want != got)
        return Result<TraceData>::failure(path + ": checksum mismatch");

    Reader r;
    r.p = file.data();
    r.n = sumOff;  // sections end where the checksum begins

    // magic + version + headerLen
    char magic[8];
    if (!r.bytes(magic, 8)) return Result<TraceData>::failure(r.err);
    if (std::memcmp(magic, kMagic, 8) != 0)
        return Result<TraceData>::failure(path + ": bad magic (not a .retrace file)");
    const uint32_t ver = r.u32();
    if (!r.ok) return Result<TraceData>::failure(r.err);
    if (ver != kVersion)
        return Result<TraceData>::failure(path + ": unsupported version " +
                                           std::to_string(ver));
    const uint32_t headerLen = r.u32();
    if (!r.ok) return Result<TraceData>::failure(r.err);
    if (headerLen < 48 || headerLen > r.n - r.pos)
        return Result<TraceData>::failure(path + ": bad header length");

    // ---- header fields (v1 layout; extra header bytes skipped) ----
    TraceData out;
    out.meta.archId = r.u32();
    out.meta.traceMode = r.u32();
    out.meta.recordCount = r.u64();
    out.meta.capacity = r.u64();
    out.meta.baseSteps = r.u64();
    out.meta.entryPc = r.u64();
    const uint32_t hasBase = r.u32();
    out.meta.hasBaseState = hasBase != 0;
    r.u32();  // reserved (v1)
    if (!r.ok || !r.skip(headerLen - 48))
        return Result<TraceData>::failure(path + ": " + r.err);

    // Sanity: record count cannot exceed what the file could hold
    // (each record is at least kRecordFixed bytes).
    if (out.meta.recordCount > (r.n - r.pos) / kRecordFixed + 1)
        return Result<TraceData>::failure(path + ": record count too large");

    // ---- TLV sections ----
    std::vector<std::shared_ptr<TraceCsrImage>> csrImages;
    bool sawRecords = false;
    bool sawBase = false;
    while (r.pos + 12 <= r.n) {
        const uint32_t secId = r.u32();
        const uint64_t secLen = r.u64();
        if (!r.ok) return Result<TraceData>::failure(r.err);
        if (secLen > r.n - r.pos)
            return Result<TraceData>::failure(path + ": section length out of bounds");
        const size_t secEnd = r.pos + static_cast<size_t>(secLen);
        switch (secId) {
        case kSecBaseState: {
            if (secLen != kSimSnapSize)
                return Result<TraceData>::failure(path + ": bad base-state size");
            auto sim = getSim(r);
            if (!sim) return Result<TraceData>::failure(path + ": " + sim.error);
            out.baseState = *sim;
            out.meta.baseSteps = out.baseState.steps;
            out.meta.entryPc = out.baseState.pc;
            sawBase = true;
            break;
        }
        case kSecCsrImages: {
            Reader sr{r.p + r.pos, static_cast<size_t>(secLen), 0, true, {}};
            if (secLen < 8)
                return Result<TraceData>::failure(path + ": bad CSR image table");
            const uint64_t count = sr.u64();
            if (!sr.ok || count > (secLen - 8) / kCsrImageBytes)
                return Result<TraceData>::failure(path + ": bad CSR image table");
            // Bound allocation by actual section bytes.
            if (count > (1u << 22))
                return Result<TraceData>::failure(path + ": too many CSR images");
            csrImages.reserve(static_cast<size_t>(count));
            for (uint64_t i = 0; i < count; ++i) {
                auto img = std::make_shared<TraceCsrImage>();
                if (!sr.bytes(img->v.data(), kCsrImageBytes))
                    return Result<TraceData>::failure(path + ": " + sr.err);
                csrImages.push_back(std::move(img));
            }
            if (sr.pos != secLen)
                return Result<TraceData>::failure(path + ": trailing CSR table bytes");
            r.pos = secEnd;
            break;
        }
        case kSecRecords: {
            Reader rr{r.p + r.pos, static_cast<size_t>(secLen), 0, true, {}};
            out.records.reserve(
                static_cast<size_t>(std::min<uint64_t>(
                    out.meta.recordCount, 1u << 20)));
            for (uint64_t i = 0; i < out.meta.recordCount; ++i) {
                if (rr.pos + kRecordFixed > rr.n) {
                    return Result<TraceData>::failure(
                        path + ": truncated record " + std::to_string(i));
                }
                TraceRecord rec;
                rec.result = static_cast<int>(rr.u32());
                rec.step = rr.u64();
                rec.pc = rr.u64();
                rec.insnLen = rr.u32();
                rec.insn = rr.u32();
                rec.nextPc = rr.u64();
                rec.steps = rr.u64();
                rec.reservationAddr = rr.u64();
                if (!rr.bytes(rec.regs, sizeof(rec.regs)) ||
                    !rr.bytes(rec.fregs, sizeof(rec.fregs)))
                    return Result<TraceData>::failure(path + ": " + rr.err);
                const uint32_t nw = rr.u32();
                if (!rr.ok || nw > (rr.n - rr.pos) / kWriteRecSize)
                    return Result<TraceData>::failure(
                        path + ": bad write count in record " +
                        std::to_string(i));
                rec.writes.reserve(nw);
                for (uint32_t j = 0; j < nw; ++j) {
                    MemWriteRecord wr;
                    wr.addr = rr.u64();
                    wr.size = rr.u32();
                    wr.value = rr.u32();
                    wr.oldValue = rr.u32();
                    // Writes come from MemAccess::write (<=4 bytes);
                    // reject absurd sizes so rewind()'s patchMem loop
                    // stays bounded on hostile files.
                    if (wr.size == 0 || wr.size > 8)
                        return Result<TraceData>::failure(
                            path + ": bad write size in record " +
                            std::to_string(i));
                    rec.writes.push_back(wr);
                }
                const uint32_t ci = rr.u32();
                if (!rr.ok)
                    return Result<TraceData>::failure(path + ": " + rr.err);
                if (ci != kCsrNone) {
                    if (ci >= csrImages.size())
                        return Result<TraceData>::failure(
                            path + ": CSR image index out of range");
                    rec.csr = csrImages[ci];
                }
                if (rec.insnLen > 8)
                    return Result<TraceData>::failure(
                        path + ": bad insn length in record " +
                        std::to_string(i));
                out.records.push_back(std::move(rec));
            }
            if (rr.pos != rr.n)
                return Result<TraceData>::failure(
                    path + ": trailing bytes in record section");
            r.pos = secEnd;
            sawRecords = true;
            break;
        }
        case kSecComment: {
            if (secLen < 4)
                return Result<TraceData>::failure(path + ": bad comment");
            const uint32_t len = r.u32();
            if (!r.ok || static_cast<uint64_t>(len) > secLen - 4)
                return Result<TraceData>::failure(path + ": bad comment");
            if (len > 0)
                out.meta.comment.assign(
                    reinterpret_cast<const char*>(r.p + r.pos), len);
            if (!r.skip(len))
                return Result<TraceData>::failure(path + ": " + r.err);
            if (r.pos != secEnd)
                return Result<TraceData>::failure(
                    path + ": trailing bytes in comment section");
            break;
        }
        default:
            // Unknown section: skip payload (forward compatibility).
            if (!r.skip(static_cast<size_t>(secLen)))
                return Result<TraceData>::failure(path + ": " + r.err);
            break;
        }
        if (!r.ok) return Result<TraceData>::failure(r.err);
        r.pos = secEnd;  // uniform advance (sub-readers already validated)
    }
    if (r.pos != r.n)
        return Result<TraceData>::failure(path + ": trailing garbage");
    if (!sawRecords)
        return Result<TraceData>::failure(path + ": missing record section");
    if (out.records.size() != out.meta.recordCount)
        return Result<TraceData>::failure(path + ": record count mismatch");
    out.meta.recordCount = out.records.size();
    // The header's hasBaseState flag is advisory; the section's presence
    // is authoritative.
    out.meta.hasBaseState = sawBase;
    if (out.meta.hasBaseState) {
        // baseSteps/entryPc were already refreshed from the snapshot.
    }
    return Result<TraceData>::success(std::move(out));
}

Result<void> replayTrace(Emulator& emu, const TraceData& trace) {
    std::deque<TraceRecord> recs(trace.records.begin(), trace.records.end());
    const Sim base = trace.meta.hasBaseState ? trace.baseState : Sim{};
    emu.importTrace(std::move(recs),
                    static_cast<TraceMode>(trace.meta.traceMode),
                    trace.meta.capacity, base);
    return Result<void>::success();
}

Result<void> replayTrace(Emulator& emu,
                         const std::vector<TraceRecord>& records,
                         const TraceFileMeta& meta, const Sim* baseState) {
    TraceData td;
    td.meta = meta;
    td.records = records;
    if (baseState) {
        td.baseState = *baseState;
        td.meta.hasBaseState = true;
    }
    return replayTrace(emu, td);
}

// ---------------------------------------------------------------------------
// Section 5: arch-generic delta records (Arm64Emu/X64Emu)
// ---------------------------------------------------------------------------

namespace {

// Writes one section-5 record. Counts/lengths are clamped to the wire
// limits (the engines never produce wider values; a hostile in-memory
// record would be a bug, not a file-format concern — decode stays
// strict).
void putArchRecord(Writer& w, const ArchTraceRecord& r) {
    w.u32(static_cast<uint32_t>(r.result));
    w.u64(r.step);
    w.u64(r.stepsAfter);
    w.u64(r.pc);
    w.u64(r.nextPc);
    const uint32_t ilen =
        r.insnLen > kArchMaxInsn ? kArchMaxInsn : r.insnLen;
    w.u32(ilen);
    if (ilen) w.bytes(r.insn.data(), ilen);
    w.u32(static_cast<uint32_t>(r.writes.size()));
    for (const ArchMemWrite& wr : r.writes) {
        w.u64(wr.addr);
        w.u32(wr.size);
        const uint32_t nw = (wr.size + 7) / 8;
        for (uint32_t i = 0; i < nw; ++i) w.u64(wr.old[i]);
        for (uint32_t i = 0; i < nw; ++i) w.u64(wr.val[i]);
    }
    w.u32(static_cast<uint32_t>(r.regs.size()));
    for (const ArchRegWrite& g : r.regs) {
        w.u32(g.id);
        w.u32(g.nbits);
        const uint32_t nw = (g.nbits + 63) / 64;
        for (uint32_t i = 0; i < nw; ++i) w.u64(g.old[i]);
    }
}

// Reads one section-5 record. Returns false (r.ok == false, r.err set)
// on any truncation or out-of-range field.
bool getArchRecord(Reader& r, ArchTraceRecord& rec) {
    rec = ArchTraceRecord{};
    rec.result = static_cast<int>(r.u32());
    rec.step = r.u64();
    rec.stepsAfter = r.u64();
    rec.pc = r.u64();
    rec.nextPc = r.u64();
    const uint32_t ilen = r.u32();
    if (!r.ok) return false;
    if (ilen > kArchMaxInsn) {
        r.ok = false;
        r.err = "bad insn length in arch record";
        return false;
    }
    rec.insnLen = ilen;
    if (ilen != 0 && !r.bytes(rec.insn.data(), ilen)) return false;
    const uint32_t nWrites = r.u32();
    // Smallest write entry: addr(8) + size(4) + one old word + one val
    // word = 28 bytes.
    if (!r.ok || nWrites > (r.n - r.pos) / 28) {
        r.ok = false;
        r.err = "bad write count in arch record";
        return false;
    }
    // Cap the reservation: the count bound above is in BYTES, so a
    // large section could still imply a big (but file-bounded) count.
    rec.writes.reserve(std::min<uint32_t>(nWrites, 1u << 16));
    for (uint32_t j = 0; j < nWrites; ++j) {
        ArchMemWrite wr;
        wr.addr = r.u64();
        wr.size = r.u32();
        if (!r.ok) return false;
        if (wr.size == 0 || wr.size > kArchMaxWriteBytes) {
            r.ok = false;
            r.err = "bad write size in arch record";
            return false;
        }
        const uint32_t nw = (wr.size + 7) / 8;
        if (nw * 8 > r.n - r.pos) {
            r.ok = false;
            r.err = "truncated write in arch record";
            return false;
        }
        for (uint32_t i = 0; i < nw; ++i) wr.old[i] = r.u64();
        for (uint32_t i = 0; i < nw; ++i) wr.val[i] = r.u64();
        rec.writes.push_back(wr);
    }
    const uint32_t nRegs = r.u32();
    // Smallest reg entry: id(4) + nbits(4) + one old word = 16 bytes.
    if (!r.ok || nRegs > (r.n - r.pos) / 16) {
        r.ok = false;
        r.err = "bad reg count in arch record";
        return false;
    }
    rec.regs.reserve(std::min<uint32_t>(nRegs, 1u << 16));
    for (uint32_t j = 0; j < nRegs; ++j) {
        ArchRegWrite g;
        g.id = r.u32();
        g.nbits = r.u32();
        if (!r.ok) return false;
        if (g.nbits == 0 || g.nbits > kArchMaxRegBits) {
            r.ok = false;
            r.err = "bad reg width in arch record";
            return false;
        }
        const uint32_t nw = (g.nbits + 63) / 64;
        if (nw * 8 > r.n - r.pos) {
            r.ok = false;
            r.err = "truncated reg in arch record";
            return false;
        }
        for (uint32_t i = 0; i < nw; ++i) g.old[i] = r.u64();
        rec.regs.push_back(g);
    }
    return r.ok;
}

}  // namespace

Result<void> saveArchTrace(const std::string& path, uint32_t archId,
                           const std::vector<ArchTraceRecord>& records,
                           TraceFileMeta meta) {
    meta.recordCount = records.size();
    meta.hasBaseState = false;   // delta records need no Sim snapshot
    Writer w;
    w.bytes(kMagic, 8);
    w.u32(kVersion);
    const size_t headerLenPos = w.b.size();
    w.u32(0);  // headerLen placeholder

    // ---- header block (v1, 48 bytes) ----
    w.u32(archId);
    w.u32(meta.traceMode);
    w.u64(meta.recordCount);
    w.u64(meta.capacity);
    w.u64(meta.baseSteps);
    w.u64(meta.entryPc);
    w.u32(0);  // hasBaseState
    w.u32(0);  // reserved
    const size_t headerLen = w.b.size() - 16;
    w.b[headerLenPos + 0] = static_cast<uint8_t>(headerLen);
    w.b[headerLenPos + 1] = static_cast<uint8_t>(headerLen >> 8);
    w.b[headerLenPos + 2] = static_cast<uint8_t>(headerLen >> 16);
    w.b[headerLenPos + 3] = static_cast<uint8_t>(headerLen >> 24);

    // ---- section: arch-generic records ----
    {
        const size_t secStart = w.b.size();
        w.u32(kSecArchRecords);
        w.u64(0);  // length placeholder
        const size_t payloadStart = w.b.size();
        for (const ArchTraceRecord& r : records) putArchRecord(w, r);
        const uint64_t payloadLen =
            static_cast<uint64_t>(w.b.size() - payloadStart);
        for (int i = 0; i < 8; ++i)
            w.b[secStart + 4 + i] =
                static_cast<uint8_t>(payloadLen >> (8 * i));
    }

    // ---- section: comment ----
    if (!meta.comment.empty()) {
        w.u32(kSecComment);
        w.u64(4 + meta.comment.size());
        w.str(meta.comment);
    }

    const uint32_t sum = fnv1a(w.b.data(), w.b.size());
    w.u32(sum);
    return writeFile(path, w.b);
}

Result<ArchTraceData> loadArchTrace(const std::string& path) {
    FILE* fp = nullptr;
#ifdef _MSC_VER
    if (fopen_s(&fp, path.c_str(), "rb") != 0) fp = nullptr;
#else
    fp = std::fopen(path.c_str(), "rb");
#endif
    if (!fp) return Result<ArchTraceData>::failure("cannot open " + path);
    std::fseek(fp, 0, SEEK_END);
    const long fsz = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    if (fsz < 0) {
        std::fclose(fp);
        return Result<ArchTraceData>::failure("cannot size " + path);
    }
    if (static_cast<size_t>(fsz) < 16 + 4) {
        std::fclose(fp);
        return Result<ArchTraceData>::failure(path + ": file too small");
    }
    std::vector<uint8_t> file(static_cast<size_t>(fsz));
    const bool rd =
        std::fread(file.data(), 1, file.size(), fp) == file.size();
    std::fclose(fp);
    if (!rd) return Result<ArchTraceData>::failure(path + ": short read");

    const size_t sumOff = file.size() - 4;
    const uint32_t want = fnv1a(file.data(), sumOff);
    uint32_t got = 0;
    for (int i = 0; i < 4; ++i)
        got |= static_cast<uint32_t>(file[sumOff + i]) << (8 * i);
    if (want != got)
        return Result<ArchTraceData>::failure(path + ": checksum mismatch");

    Reader r;
    r.p = file.data();
    r.n = sumOff;

    char magic[8];
    if (!r.bytes(magic, 8))
        return Result<ArchTraceData>::failure(r.err);
    if (std::memcmp(magic, kMagic, 8) != 0)
        return Result<ArchTraceData>::failure(
            path + ": bad magic (not a .retrace file)");
    const uint32_t ver = r.u32();
    if (!r.ok) return Result<ArchTraceData>::failure(r.err);
    if (ver != kVersion)
        return Result<ArchTraceData>::failure(
            path + ": unsupported version " + std::to_string(ver));
    const uint32_t headerLen = r.u32();
    if (!r.ok) return Result<ArchTraceData>::failure(r.err);
    if (headerLen < 48 || headerLen > r.n - r.pos)
        return Result<ArchTraceData>::failure(path + ": bad header length");

    ArchTraceData out;
    out.meta.archId = r.u32();
    out.meta.traceMode = r.u32();
    out.meta.recordCount = r.u64();
    out.meta.capacity = r.u64();
    out.meta.baseSteps = r.u64();
    out.meta.entryPc = r.u64();
    const uint32_t hasBase = r.u32();
    out.meta.hasBaseState = hasBase != 0;
    r.u32();  // reserved (v1)
    if (!r.ok || !r.skip(headerLen - 48))
        return Result<ArchTraceData>::failure(path + ": " + r.err);

    // Sanity: each section-5 record is at least kArchRecordFixed bytes.
    if (out.meta.recordCount > (r.n - r.pos) / kArchRecordFixed + 1)
        return Result<ArchTraceData>::failure(
            path + ": record count too large");

    bool sawRecords = false;
    while (r.pos + 12 <= r.n) {
        const uint32_t secId = r.u32();
        const uint64_t secLen = r.u64();
        if (!r.ok) return Result<ArchTraceData>::failure(r.err);
        if (secLen > r.n - r.pos)
            return Result<ArchTraceData>::failure(
                path + ": section length out of bounds");
        const size_t secEnd = r.pos + static_cast<size_t>(secLen);
        switch (secId) {
        case kSecArchRecords: {
            Reader rr{r.p + r.pos, static_cast<size_t>(secLen), 0, true, {}};
            out.records.reserve(
                static_cast<size_t>(std::min<uint64_t>(
                    out.meta.recordCount, 1u << 20)));
            for (uint64_t i = 0; i < out.meta.recordCount; ++i) {
                ArchTraceRecord rec;
                if (!getArchRecord(rr, rec))
                    return Result<ArchTraceData>::failure(
                        path + ": " + rr.err);
                out.records.push_back(std::move(rec));
            }
            if (rr.pos != rr.n)
                return Result<ArchTraceData>::failure(
                    path + ": trailing bytes in record section");
            r.pos = secEnd;
            sawRecords = true;
            break;
        }
        case kSecComment: {
            if (secLen < 4)
                return Result<ArchTraceData>::failure(path + ": bad comment");
            const uint32_t len = r.u32();
            if (!r.ok || static_cast<uint64_t>(len) > secLen - 4)
                return Result<ArchTraceData>::failure(
                    path + ": bad comment");
            if (len > 0)
                out.meta.comment.assign(
                    reinterpret_cast<const char*>(r.p + r.pos), len);
            if (!r.skip(len))
                return Result<ArchTraceData>::failure(path + ": " + r.err);
            if (r.pos != secEnd)
                return Result<ArchTraceData>::failure(
                    path + ": trailing bytes in comment section");
            break;
        }
        default:
            // Unknown/RV32-only sections: skip payload (a file may
            // legally carry both record formats; each loader reads its
            // own).
            if (!r.skip(static_cast<size_t>(secLen)))
                return Result<ArchTraceData>::failure(path + ": " + r.err);
            break;
        }
        if (!r.ok) return Result<ArchTraceData>::failure(r.err);
        r.pos = secEnd;
    }
    if (r.pos != r.n)
        return Result<ArchTraceData>::failure(path + ": trailing garbage");
    if (!sawRecords)
        return Result<ArchTraceData>::failure(
            path + ": missing arch-record section (RV32 .retrace file? "
                  "use the Emulator retrace path)");
    if (out.records.size() != out.meta.recordCount)
        return Result<ArchTraceData>::failure(
            path + ": record count mismatch");
    out.meta.recordCount = out.records.size();
    // Delta records carry no base Sim snapshot; the header flag is
    // advisory and ignored here (rewind-to-base uses the traceStart
    // markers in meta.baseSteps/meta.entryPc instead).
    out.meta.hasBaseState = false;
    return Result<ArchTraceData>::success(std::move(out));
}

}  // namespace dc
