// PDB 7.0 (MSF) parser — see include/dc/pdb.hpp for the format overview.
// All offsets/sizes are validated against the input span before every
// read; nothing here throws.

#include "dc/pdb.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

constexpr char kMsfMagic[] =
    "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS";
constexpr size_t kMsfMagicLen = 28;  // without trailing NULs
constexpr uint32_t kInvalidStream = 0xffff;

// Well-known MSF 7.0 stream indices.
constexpr uint32_t kStreamPdbInfo = 1;
constexpr uint32_t kStreamTpi = 2;
constexpr uint32_t kStreamDbi = 3;

// DBI optional-debug-header type indices (DbgHeaderType).
constexpr uint32_t kDbgSectionHdr = 5;
constexpr uint32_t kDbgSectionHdrOrig = 10;
constexpr size_t kDbgStreamCount = 11;

// TPI record framing: u16 length (kind+payload bytes, excluding the
// length field itself), u16 kind, payload, padded to a 4-byte boundary.
constexpr uint32_t kTpiHeaderSize = 56;

// Type record kinds (subset we decode).
constexpr uint16_t kLFModifier = 0x1001;
constexpr uint16_t kLFPointer = 0x1002;
constexpr uint16_t kLFProcedure = 0x1008;
constexpr uint16_t kLFMemberFunction = 0x1009;
constexpr uint16_t kLFArgList = 0x1201;
constexpr uint16_t kLFBitField = 0x1205;
constexpr uint16_t kLFFieldList = 0x1203;
constexpr uint16_t kLFMethodList = 0x1206;
constexpr uint16_t kLFArray = 0x1503;
constexpr uint16_t kLFClass = 0x1504;
constexpr uint16_t kLFStruct = 0x1505;
constexpr uint16_t kLFUnion = 0x1506;
constexpr uint16_t kLFEnum = 0x1507;
constexpr uint16_t kLFInterface = 0x1519;

// Member-record kinds inside LF_FIELDLIST / LF_METHODLIST payloads.
constexpr uint16_t kMemEnumerator = 0x1502;        // LF_ENUMERATE
constexpr uint16_t kMemDataMember = 0x150d;        // LF_MEMBER
constexpr uint16_t kMemStaticData = 0x150e;        // LF_STMEMBER
constexpr uint16_t kMemOverloadedMethod = 0x150f;  // LF_METHOD
constexpr uint16_t kMemNestedType = 0x1510;        // LF_NESTTYPE
constexpr uint16_t kMemNestedTypeEx = 0x1512;      // LF_NESTTYPEEX
constexpr uint16_t kMemOneMethod = 0x1511;         // LF_ONEMETHOD
constexpr uint16_t kMemBaseClass = 0x1400;         // LF_BCLASS
constexpr uint16_t kMemVirtualBase = 0x1401;       // LF_VBCLASS
constexpr uint16_t kMemIndirectVirtualBase = 0x1402;  // LF_IVBCLASS
constexpr uint16_t kMemVFTable = 0x1409;           // LF_VFUNCTAB
constexpr uint16_t kMemListContinuation = 0x1404;  // LF_INDEX

constexpr uint16_t kPropForwardRef = 0x0080;       // CV_PROP_FORWARD_REFERENCE

// Symbol record kinds we decode.
constexpr uint16_t kSymPub32 = 0x110e;
constexpr uint16_t kSymGProc32 = 0x1110;
constexpr uint16_t kSymLProc32 = 0x110f;
constexpr uint16_t kSymGData32 = 0x110d;
constexpr uint16_t kSymLData32 = 0x110c;

constexpr uint32_t kDbiSecContribVer60 = 0xeffe0000u + 19970605u;
constexpr uint32_t kDbiSecContribVer2 = 0xeffe0000u + 20140516u;

uint16_t rd16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rd64(const uint8_t* p) {
    return static_cast<uint64_t>(rd32(p)) |
           (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

bool isPow2(uint32_t v) { return v != 0 && (v & (v - 1)) == 0; }

// NUL-terminated string within `buf` starting at `pos`; writes the byte
// after the terminator to `endOut` (or `pos` on failure). Capped at 4 KiB.
std::string cstrAt(std::span<const uint8_t> buf, size_t pos,
                   size_t* endOut = nullptr) {
    if (pos >= buf.size()) {
        if (endOut) *endOut = pos;
        return {};
    }
    const size_t limit = std::min(buf.size(), pos + 4096);
    size_t end = pos;
    while (end < limit && buf[end] != 0) ++end;
    const bool terminated = end < buf.size() && buf[end] == 0;
    if (endOut) *endOut = terminated ? end + 1 : end;
    return std::string(reinterpret_cast<const char*>(buf.data() + pos),
                       end - pos);
}

std::string formatGuidHex(const uint8_t* p) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    auto byte = [&](uint8_t b) {
        out += kHex[b >> 4];
        out += kHex[b & 0xf];
    };
    // GUID text form: Data1 (u32 BE hex), Data2/Data3 (u16 BE hex),
    // Data4 (8 raw bytes).
    const uint32_t d1 = rd32(p);
    for (int i = 3; i >= 0; --i) {
        byte(static_cast<uint8_t>(d1 >> (i * 8)));
    }
    out += '-';
    const uint16_t d2 = rd16(p + 4);
    byte(static_cast<uint8_t>(d2 >> 8));
    byte(static_cast<uint8_t>(d2));
    out += '-';
    const uint16_t d3 = rd16(p + 6);
    byte(static_cast<uint8_t>(d3 >> 8));
    byte(static_cast<uint8_t>(d3));
    out += '-';
    for (int i = 8; i < 16; ++i) byte(p[i]);
    return out;
}

// Bounds-checked cursor over a byte span.
struct Reader {
    std::span<const uint8_t> buf;
    size_t pos = 0;

    size_t remaining() const { return buf.size() - pos; }
    bool empty() const { return pos >= buf.size(); }
    bool need(size_t n) const { return n <= remaining(); }
    const uint8_t* ptr() const { return buf.data() + pos; }

    bool u8(uint8_t& v) {
        if (!need(1)) return false;
        v = buf[pos++];
        return true;
    }
    bool u16(uint16_t& v) {
        if (!need(2)) return false;
        v = rd16(ptr());
        pos += 2;
        return true;
    }
    bool u32(uint32_t& v) {
        if (!need(4)) return false;
        v = rd32(ptr());
        pos += 4;
        return true;
    }
    bool u64(uint64_t& v) {
        if (!need(8)) return false;
        v = rd64(ptr());
        pos += 8;
        return true;
    }
    bool i32(int32_t& v) {
        uint32_t u;
        if (!u32(u)) return false;
        v = static_cast<int32_t>(u);
        return true;
    }
    bool cstring(std::string& out) {
        out = cstrAt(buf, pos, &pos);
        return true;
    }
    // CodeView "encoded integer": values < 0x8000 are stored as u16;
    // otherwise a u16 numeric leaf tag (LF_*) followed by the payload.
    bool encInt(int64_t& out) {
        uint16_t tag;
        if (!u16(tag)) return false;
        switch (tag) {
        case 0x8000: {  // LF_CHAR (signed 8)
            if (!need(1)) return false;
            out = static_cast<int8_t>(buf[pos]);
            pos += 1;
            return true;
        }
        case 0x8001: {  // LF_SHORT (signed 16)
            if (!need(2)) return false;
            out = static_cast<int16_t>(rd16(ptr()));
            pos += 2;
            return true;
        }
        case 0x8002: {  // LF_USHORT
            uint16_t v;
            if (!u16(v)) return false;
            out = v;
            return true;
        }
        case 0x8003: {  // LF_LONG (signed 32)
            int32_t v;
            if (!i32(v)) return false;
            out = v;
            return true;
        }
        case 0x8004: {  // LF_ULONG
            uint32_t v;
            if (!u32(v)) return false;
            out = static_cast<int64_t>(v);
            return true;
        }
        case 0x8009: {  // LF_QUADWORD (signed 64)
            if (!need(8)) return false;
            out = static_cast<int64_t>(rd64(ptr()));
            pos += 8;
            return true;
        }
        case 0x800a: {  // LF_UQUADWORD
            uint64_t v;
            if (!u64(v)) return false;
            out = static_cast<int64_t>(v);
            return true;
        }
        default:
            if (tag < 0x8000) {
                out = tag;
                return true;
            }
            return false;  // float/complex/decimal: unsupported
        }
    }
};

// Align a member-stream offset up to the next 4-byte boundary.
inline size_t align4(size_t v) { return (v + 3) & ~size_t(3); }

}  // namespace

std::string PdbFile::guidToHex(const uint8_t* p) { return formatGuidHex(p); }

// ---------------------------------------------------------------- MSF ----

Result<PdbFile> PdbFile::load(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<PdbFile>::failure("cannot open '" + path + "'");
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0 || end > 0xffffffffll) {
        return Result<PdbFile>::failure("empty or unreadable file");
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(end))) {
        return Result<PdbFile>::failure("failed to read file");
    }
    auto res = load(std::span<const uint8_t>(data));
    if (res) res.value.path_ = path;
    return res;
}

Result<PdbFile> PdbFile::load(std::span<const uint8_t> data) {
    PdbFile f;
    f.data_.assign(data.begin(), data.end());
    const auto& d = f.data_;

    // Header: 32-byte magic + 6 u32 fields = 56 bytes (page 0).
    if (d.size() < 56 ||
        std::memcmp(d.data(), kMsfMagic, kMsfMagicLen) != 0) {
        return Result<PdbFile>::failure("not a PDB 7.0 (MSF) file");
    }
    const uint8_t* h = d.data() + 32;
    const uint32_t blockSize = rd32(h);
    /*freePageMap*/ (void)rd32(h + 4);
    const uint32_t numPages = rd32(h + 8);
    const uint32_t dirSize = rd32(h + 12);
    /*reserved*/ (void)rd32(h + 16);
    const uint32_t blockMapAddr = rd32(h + 20);

    if (!isPow2(blockSize) || blockSize < 512 || blockSize > 65536) {
        return Result<PdbFile>::failure("invalid MSF block size");
    }
    if (numPages == 0 || dirSize == 0) {
        return Result<PdbFile>::failure("empty MSF directory");
    }
    const uint64_t minFileSize =
        static_cast<uint64_t>(blockSize) +
        static_cast<uint64_t>(numPages - 1) * blockSize;
    if (d.size() < minFileSize) {
        return Result<PdbFile>::failure("file truncated for MSF page count");
    }
    const uint64_t bmOff = static_cast<uint64_t>(blockMapAddr) * blockSize;
    if (bmOff + 4 > d.size()) {
        return Result<PdbFile>::failure("block map page out of range");
    }
    const uint64_t dirPages =
        (static_cast<uint64_t>(dirSize) + blockSize - 1) / blockSize;
    if (dirPages == 0 || dirPages > numPages) {
        return Result<PdbFile>::failure("invalid stream directory size");
    }
    if (bmOff + dirPages * 4 > d.size()) {
        return Result<PdbFile>::failure("block map truncated");
    }

    // Block map: page numbers stored contiguously from blockMapAddr.
    std::vector<uint8_t> dir;
    dir.reserve(dirSize);
    for (uint64_t i = 0; i < dirPages && dir.size() < dirSize; ++i) {
        const uint32_t pg = rd32(d.data() + bmOff + i * 4);
        if (pg >= numPages) {
            return Result<PdbFile>::failure("directory page out of range");
        }
        const uint64_t off = static_cast<uint64_t>(pg) * blockSize;
        if (off + blockSize > d.size()) {
            return Result<PdbFile>::failure("directory page out of file");
        }
        const size_t take =
            std::min<uint64_t>(blockSize, dirSize - dir.size());
        dir.insert(dir.end(), d.begin() + off, d.begin() + off + take);
    }
    if (dir.size() < dirSize) {
        return Result<PdbFile>::failure("stream directory truncated");
    }

    Reader dr{std::span<const uint8_t>(dir.data(), dirSize)};
    uint32_t numStreams = 0;
    if (!dr.u32(numStreams)) {
        return Result<PdbFile>::failure("bad stream count");
    }
    if (numStreams > 0x100000 ||
        static_cast<uint64_t>(numStreams) * 4 + 4 > dirSize) {
        return Result<PdbFile>::failure("implausible stream count");
    }
    std::vector<uint32_t> sizes(numStreams);
    for (auto& sz : sizes) {
        if (!dr.u32(sz)) {
            return Result<PdbFile>::failure("bad stream size table");
        }
    }

    // Page counts per stream: ceil(size/blockSize); size 0 has no pages;
    // size 0xFFFFFFFF is a sentinel meaning "unsized" — LLVM treats it
    // as zero blocks, so do we (the stream just reads back empty).
    std::vector<uint32_t> pageCounts(numStreams, 0);
    for (uint32_t i = 0; i < numStreams; ++i) {
        const uint32_t sz = sizes[i];
        if (sz == 0 || sz == 0xffffffffu) {
            pageCounts[i] = 0;
        } else {
            pageCounts[i] = static_cast<uint32_t>(
                (static_cast<uint64_t>(sz) + blockSize - 1) / blockSize);
        }
    }
    {
        uint64_t need = 0;
        for (uint32_t i = 0; i < numStreams; ++i) need += pageCounts[i];
        if (need * 4 > dirSize - dr.pos) {
            return Result<PdbFile>::failure("stream page table truncated");
        }
    }

    f.blockSize_ = blockSize;
    f.streams_.reserve(numStreams);
    f.streamPages_.reserve(numStreams);
    f.streamCache_.resize(numStreams);
    for (uint32_t i = 0; i < numStreams; ++i) {
        const uint32_t npg = pageCounts[i];
        std::vector<uint32_t> pgs(npg);
        for (uint32_t j = 0; j < npg; ++j) {
            if (!dr.u32(pgs[j])) {
                return Result<PdbFile>::failure(
                    "stream page list truncated");
            }
            if (pgs[j] >= numPages) {
                return Result<PdbFile>::failure("stream page out of range");
            }
        }
        PdbStreamInfo si;
        si.index = i;
        si.size = sizes[i];
        si.pageCount = npg;
        f.streams_.push_back(si);
        f.streamPages_.push_back(std::move(pgs));
    }

    f.parseStreams();
    return Result<PdbFile>::success(std::move(f));
}

std::span<const uint8_t> PdbFile::streamData(uint32_t index) const {
    if (index >= streams_.size()) return {};
    std::vector<uint8_t>& cache = streamCache_[index];
    if (!cache.empty()) return cache;
    const PdbStreamInfo& si = streams_[index];
    if (si.pageCount == 0 || si.size == 0) return {};
    cache.reserve(static_cast<size_t>(
        std::min<uint64_t>(si.size, 256ull << 20)));
    const uint64_t want = si.size;
    for (uint32_t pg : streamPages_[index]) {
        const uint64_t off = static_cast<uint64_t>(pg) * blockSize_;
        if (off + blockSize_ > data_.size()) break;
        const uint8_t* p = data_.data() + off;
        const size_t room = static_cast<size_t>(want - cache.size());
        const size_t take = std::min<uint64_t>(blockSize_, room);
        cache.insert(cache.end(), p, p + take);
        if (cache.size() >= want) break;
    }
    return cache;
}

void PdbFile::parseStreams() {
    parsePdbInfo(kStreamPdbInfo);
    parseDbi(kStreamDbi);
    parseSymbolStream(symbolRecordStream_);
    parseModuleSymbols();
    parseTpi(kStreamTpi);
}

// ---------------------------------------------------------------- PDB ----

void PdbFile::parsePdbInfo(uint32_t index) {
    if (index >= streams_.size()) return;
    std::span<const uint8_t> s = streamData(index);
    if (s.size() < 28) return;
    const uint8_t* p = s.data();
    info_.version = rd32(p);
    info_.signature = rd32(p + 4);
    info_.age = rd32(p + 8);
    info_.guid = PdbFile::guidToHex(p + 12);
    // Stream 4 (IPI) presence implies the ID stream exists; stream count
    // alone is a weak signal, so just report whether IPI is present.
    info_.hasIdStream = streams_.size() > 4;
    // The VC110/VC140 feature signatures that follow the named-stream
    // map are not decoded.

    // Named-stream map: u32 namesSize, names block of NUL-terminated
    // names, then a map {u32 count, u32 mapBytes, u32 okWords,
    // okWords*u32 bits, u32 delWords, delWords*u32 bits,
    // count * {u32 nameOffset, u32 streamId}}. We only need "/names".
    if (s.size() < 36) return;
    const uint32_t namesSize = rd32(p + 28);
    const size_t namesOff = 32;
    if (namesSize == 0 || namesOff + namesSize > s.size()) return;
    size_t mpos = namesOff + namesSize;
    auto need = [&](size_t n) { return mpos + n <= s.size(); };
    if (!need(12)) return;
    const uint32_t count = rd32(s.data() + mpos);
    /*mapBytes*/ (void)rd32(s.data() + mpos + 4);
    const uint32_t okWords = rd32(s.data() + mpos + 8);
    mpos += 12;
    if (okWords > 0x100000 || !need(okWords * 4 + 4)) return;
    mpos += okWords * 4;
    const uint32_t delWords = rd32(s.data() + mpos);
    mpos += 4;
    if (delWords > 0x100000 || !need(delWords * 4)) return;
    mpos += delWords * 4;
    if (count > 0x10000 || count * 8 > s.size() - mpos) return;
    const std::span<const uint8_t> namesBlk =
        s.subspan(namesOff, namesSize);
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t nameOff = rd32(s.data() + mpos);
        const uint32_t streamId = rd32(s.data() + mpos + 4);
        mpos += 8;
        if (nameOff >= namesSize) continue;
        const std::string nm = cstrAt(namesBlk, nameOff);
        if (nm == "/names" && streamId < streams_.size()) {
            namesStreamIndex_ = streamId;
            break;
        }
    }
}

// ---------------------------------------------------------------- DBI ----

void PdbFile::parseDbi(uint32_t index) {
    if (index >= streams_.size()) return;
    std::span<const uint8_t> s = streamData(index);
    if (s.size() < 64) return;
    const uint8_t* p = s.data();
    const uint32_t sig = rd32(p);
    const uint32_t ver = rd32(p + 4);
    if (sig != 0xffffffffu || ver < 930803u) return;  // pre-V41 DBI

    globalSymbolStream_ = static_cast<uint16_t>(rd16(p + 12));
    /*buildNumber*/ (void)rd16(p + 14);
    publicSymbolStream_ = static_cast<uint16_t>(rd16(p + 16));
    /*pdbDllVersion*/ (void)rd16(p + 18);
    symbolRecordStream_ = static_cast<uint16_t>(rd16(p + 20));
    /*pdbDllRbld*/ (void)rd16(p + 22);
    const uint32_t modiSize = rd32(p + 24);
    const uint32_t secConSize = rd32(p + 28);
    const uint32_t secMapSize = rd32(p + 32);
    const uint32_t fileInfoSize = rd32(p + 36);
    const uint32_t tsMapSize = rd32(p + 40);
    /*mfcTypeServer*/ (void)rd32(p + 44);
    const uint32_t optDbgSize = rd32(p + 48);
    const uint32_t ecSize = rd32(p + 52);
    /*flags*/ (void)rd16(p + 56);
    /*machine*/ (void)rd16(p + 58);

    const uint64_t expect = 64ull + modiSize + secConSize + secMapSize +
                            fileInfoSize + tsMapSize + optDbgSize + ecSize;
    if (expect > s.size()) return;  // inconsistent DBI: skip entirely

    // ---- module info substream ----
    // Each record: 64-byte ModuleInfoHeader (Mod u32; embedded 28-byte
    // section contribution; Flags u16; ModDiStream u16; SymBytes /
    // C11Bytes / C13Bytes u32; NumFiles u16 + pad u16; FileNameOffs /
    // SrcFileNameNI / PdbFilePathNI u32) followed by module-name and
    // object-file-name NUL-terminated strings, 4-byte aligned.
    constexpr size_t kModInfoHeader = 64;
    size_t off = 64;
    const size_t modiEnd = off + modiSize;
    if (modiEnd <= s.size()) {
        size_t pos = off;
        uint32_t ordinal = 0;
        while (pos + kModInfoHeader <= modiEnd && ordinal < 0x100000) {
            const uint8_t* rec = s.data() + pos;
            PdbModule m;
            m.index = ordinal;
            m.modi = rd32(rec);
            m.debugStream = rd16(rec + 34);
            m.symbolBytes = rd32(rec + 36);
            m.c11Bytes = rd32(rec + 40);
            m.c13Bytes = rd32(rec + 44);
            m.fileCount = rd16(rec + 48);
            // Names live inside the modi substream; bound string reads
            // to it so a malformed record can't bleed into the next
            // substream.
            const std::span<const uint8_t> recSpan =
                s.subspan(pos, modiEnd - pos);
            size_t sp = kModInfoHeader;
            size_t e = sp;
            m.name = cstrAt(recSpan, sp, &e);
            sp = e;
            m.objectFile =
                (sp < recSpan.size()) ? cstrAt(recSpan, sp, &e)
                                      : std::string();
            sp = e;
            modules_.push_back(std::move(m));
            pos = align4(pos + sp);
            ++ordinal;
        }
    }
    off += modiSize;

    // ---- section contribution substream ----
    const size_t secEnd = off + secConSize;
    if (secEnd <= s.size() && secConSize >= 4) {
        const uint32_t cv = rd32(s.data() + off);
        const size_t recSize = (cv == kDbiSecContribVer2) ? 32 : 28;
        if (cv == kDbiSecContribVer60 || cv == kDbiSecContribVer2) {
            size_t pos = off + 4;
            while (pos + recSize <= secEnd &&
                   contributions_.size() < 0x100000) {
                const uint8_t* r = s.data() + pos;
                PdbSectionContribution c;
                c.section = rd16(r);
                c.offset = rd32(r + 4);
                c.size = rd32(r + 8);
                c.characteristics = rd32(r + 12);
                c.module = rd16(r + 16);
                c.dataCrc = rd32(r + 20);
                c.relocCrc = rd32(r + 24);
                contributions_.push_back(c);
                pos += recSize;
            }
        }
    }
    off += secConSize;
    off += secMapSize;

    // ---- file info substream: module -> source file mapping ----
    if (fileInfoSize != 0 && off + fileInfoSize <= s.size()) {
        parseFileInfo(s, off, fileInfoSize);
    }
    off += fileInfoSize;
    off += tsMapSize;

    // ---- optional debug header stream table (u16 per DbgHeaderType) ----
    uint16_t dbgStreams[kDbgStreamCount] = {};
    if (off + optDbgSize <= s.size() && optDbgSize % 2 == 0) {
        const size_t n = std::min<size_t>(optDbgSize / 2, kDbgStreamCount);
        for (size_t i = 0; i < n; ++i) {
            dbgStreams[i] = rd16(s.data() + off + i * 2);
        }
    }
    off += optDbgSize;
    off += ecSize;

    // ---- embedded PE section headers (coff_section = 40 bytes) ----
    for (uint32_t want : {kDbgSectionHdr, kDbgSectionHdrOrig}) {
        const uint16_t si = dbgStreams[want];
        if (si == kInvalidStream || si >= streams_.size()) continue;
        std::span<const uint8_t> sh = streamData(si);
        if (sh.empty() || sh.size() % 40 != 0) continue;
        sections_.clear();
        for (size_t sp = 0; sp + 40 <= sh.size(); sp += 40) {
            PdbSection sec;
            const uint8_t* r = sh.data() + sp;
            sec.name.assign(reinterpret_cast<const char*>(r), 8);
            while (!sec.name.empty() && sec.name.back() == '\0') {
                sec.name.pop_back();
            }
            sec.virtualSize = rd32(r + 8);
            sec.virtualAddress = rd32(r + 12);
            sec.sizeOfRawData = rd32(r + 16);
            sec.pointerToRawData = rd32(r + 20);
            sec.characteristics = rd32(r + 36);
            sections_.push_back(std::move(sec));
        }
        if (!sections_.empty()) break;
    }
}

// ------------------------------------------------------- file info ----

// DBI FileInfo substream layout:
//   u16 NumModules, u16 NumSourceFiles (unreliable — ignored)
//   u16 ModIndices[NumModules]      (cumulative file-table offsets;
//                                    treated as informational only)
//   u16 ModFileCounts[NumModules]
//   u32 FileNameOffsets[total]     total = sum(ModFileCounts)
//   char Names[]                   NUL-terminated names; each
//                                  FileNameOffsets[i] is a byte offset
//                                  into this buffer.
void PdbFile::parseFileInfo(std::span<const uint8_t> dbi, size_t off,
                            size_t size) {
    if (off + size > dbi.size() || size < 4) return;
    const uint8_t* p = dbi.data() + off;
    const uint16_t numModules = rd16(p);
    /*numSourceFiles*/ (void)rd16(p + 2);
    const size_t countsOff = 4 + static_cast<size_t>(numModules) * 2;
    const size_t offsOff = countsOff + static_cast<size_t>(numModules) * 2;
    if (offsOff > size) return;

    uint64_t total = 0;
    for (uint32_t i = 0; i < numModules; ++i) {
        total += rd16(p + countsOff + i * 2);
    }
    if (total > 0x100000 ||
        offsOff + total * 4 > size) {
        return;
    }
    const size_t namesOff = offsOff + static_cast<size_t>(total) * 4;
    const std::span<const uint8_t> namesBlk =
        dbi.subspan(off + namesOff, size - namesOff);

    sourceFiles_.clear();
    sourceFiles_.reserve(static_cast<size_t>(total));
    for (uint64_t i = 0; i < total; ++i) {
        const uint32_t nameOff = rd32(p + offsOff + i * 4);
        sourceFiles_.push_back(
            nameOff < namesBlk.size() ? cstrAt(namesBlk, nameOff)
                                      : std::string());
    }

    moduleFileBegin_.assign(numModules, 0);
    moduleFileCount_.assign(numModules, 0);
    uint32_t run = 0;
    for (uint32_t i = 0; i < numModules; ++i) {
        const uint32_t cnt = rd16(p + countsOff + i * 2);
        moduleFileBegin_[i] = run;
        moduleFileCount_[i] = cnt;
        run += cnt;
    }
    // Guard against counts that overrun the resolved name table.
    if (run > sourceFiles_.size()) {
        moduleFileBegin_.clear();
        moduleFileCount_.clear();
        sourceFiles_.clear();
    }
}

// ------------------------------------------------------------ symbols ----

void PdbFile::parseSymbolStream(uint32_t index) {
    if (index == kInvalidStream || index >= streams_.size()) return;
    walkSymbolRecords(streamData(index), 0,
                      std::numeric_limits<size_t>::max());
}

// Walks raw symbol records (u16 len, u16 kind, payload) in s[begin,end)
// and decodes the kinds we care about. Used for the DBI symbol-record
// stream and for each module's ModDiStream symbol region — modern PDBs
// keep S_LPROC32/S_GPROC32/S_*DATA32 records inside the per-module
// streams, not the DBI-level streams.
void PdbFile::walkSymbolRecords(std::span<const uint8_t> s, size_t begin,
                                size_t end) {
    if (end > s.size()) end = s.size();
    if (begin >= end) return;

    size_t pos = begin;
    while (pos + 4 <= end) {
        const uint16_t len = rd16(s.data() + pos);
        const uint16_t kind = rd16(s.data() + pos + 2);
        // len = bytes after the u16 length field (kind + payload).
        if (len < 2 || pos + 2 + static_cast<size_t>(len) > end) break;
        const size_t recEnd = pos + 2 + len;
        const uint8_t* r = s.data() + pos + 4;
        const size_t payLen = len - 2;
        const size_t nameOff = pos + 4;  // payload start; name offsets below

        switch (kind) {
        case kSymPub32:
            if (payLen >= 10) {
                PdbSymbol sym;
                sym.kind = PdbSymbol::Kind::Public;
                sym.recordKind = kind;
                sym.flags = rd32(r);
                sym.offset = rd32(r + 4);
                sym.section = rd16(r + 8);
                sym.name = cstrAt(s, nameOff + 10);
                pushSymbol(publics_, sym);
            }
            break;
        case kSymGProc32:
        case kSymLProc32:
            if (payLen >= 35) {
                // ProcSym: parent,end,next,codesize,dbgstart,dbgend,
                // type(TI u32), codeoffset(u32), segment(u16), flags(u8),
                // name.
                PdbSymbol sym;
                sym.kind = PdbSymbol::Kind::Procedure;
                sym.recordKind = kind;
                sym.codeSize = rd32(r + 12);
                sym.typeIndex = rd32(r + 24);  // LF_PROCEDURE type index
                sym.offset = rd32(r + 28);
                sym.section = rd16(r + 32);
                sym.flags = r[34];
                sym.name = cstrAt(s, nameOff + 35);
                pushSymbol(functions_, sym);
            }
            break;
        case kSymGData32:
        case kSymLData32:
            if (payLen >= 10) {
                // DataSym: type(TI u32), dataoffset(u32), segment(u16),
                // name.
                PdbSymbol sym;
                sym.kind = PdbSymbol::Kind::Data;
                sym.recordKind = kind;
                sym.flags = rd32(r);  // TypeIndex of the data
                sym.typeIndex = rd32(r);
                sym.offset = rd32(r + 4);
                sym.section = rd16(r + 8);
                sym.name = cstrAt(s, nameOff + 10);
                pushSymbol(dataSymbols_, sym);
            }
            break;
        default:
            break;
        }
        pos = recEnd;
        if (publics_.size() + functions_.size() + dataSymbols_.size() >
            0x200000)
            break;
    }
}

// Decodes the symbol-record region of every module's ModDiStream.
// Layout (mirroring decodeModuleLines): u32 signature, then SymBytes-4
// bytes of packed symbol records, then C11, then C13, then global refs.
// Only modules with SymBytes > 4 carry records.
void PdbFile::parseModuleSymbols() {
    for (const PdbModule& m : modules_) {
        if (m.debugStream == kInvalidStream ||
            m.debugStream >= streams_.size() || m.symbolBytes <= 4) {
            continue;
        }
        std::span<const uint8_t> s = streamData(m.debugStream);
        if (s.size() < 8) continue;
        const size_t symEnd =
            static_cast<size_t>(std::min<uint64_t>(m.symbolBytes, s.size()));
        walkSymbolRecords(s, 4, symEnd);
        if (publics_.size() + functions_.size() + dataSymbols_.size() >
            0x400000)
            break;
    }
}

// Dedupes symbol records across the DBI record stream and every module
// ModDiStream (records can repeat between streams). Keyed on
// kind|section|offset — name text is not part of the identity.
void PdbFile::pushSymbol(std::vector<PdbSymbol>& dst,
                         const PdbSymbol& sym) {
    const uint64_t key = (static_cast<uint64_t>(sym.recordKind) << 48) |
                         (static_cast<uint64_t>(sym.section) << 32) |
                         sym.offset;
    if (!symSeen_.insert(key).second) return;
    dst.push_back(sym);
}

// ---------------------------------------------------------------- TPI ----

void PdbFile::parseTpi(uint32_t index) {
    if (index >= streams_.size()) return;
    std::span<const uint8_t> s = streamData(index);
    if (s.size() < kTpiHeaderSize) return;
    const uint8_t* p = s.data();
    /*version*/ (void)rd32(p);
    const uint32_t headerSize = rd32(p + 4);
    typeIndexBegin_ = rd32(p + 8);
    const uint32_t typeIndexEnd = rd32(p + 12);
    const uint32_t recordBytes = rd32(p + 16);
    /*hashStreamIndex*/ (void)rd16(p + 20);
    /*hashAuxStreamIndex*/ (void)rd16(p + 22);
    /*hashKeySize*/ (void)rd32(p + 24);
    /*numHashBuckets*/ (void)rd32(p + 28);

    if (headerSize != kTpiHeaderSize || typeIndexBegin_ == 0 ||
        typeIndexEnd <= typeIndexBegin_ ||
        static_cast<uint64_t>(headerSize) + recordBytes > s.size()) {
        typeIndexBegin_ = 0;
        return;
    }
    const size_t recStart = headerSize;
    const size_t recEnd = recStart + recordBytes;

    // Pass 1: walk the record stream, remember every record's extent.
    tpiRecs_.clear();
    const uint32_t expected = typeIndexEnd - typeIndexBegin_;
    tpiRecs_.reserve(std::min<uint32_t>(expected, 1u << 20));
    size_t pos = recStart;
    uint32_t idx = typeIndexBegin_;
    while (pos + 4 <= recEnd && idx < typeIndexEnd) {
        const uint16_t len = rd16(s.data() + pos);
        const uint16_t kind = rd16(s.data() + pos + 2);
        if (len < 2 || pos + 2 + static_cast<size_t>(len) > recEnd) break;
        PdbFile::TpiRec r;
        r.index = idx;
        r.offset = static_cast<uint32_t>(pos);
        r.len = len;
        r.kind = kind;
        tpiRecs_.push_back(r);
        ++idx;
        pos = align4(pos + 2 + len);
    }
    // Pass 2: decode records of interest into PdbType.
    types_.reserve(tpiRecs_.size());
    for (const TpiRec& r : tpiRecs_) {
        PdbType t;
        t.index = r.index;
        t.leaf = r.kind;
        t.typeIndexBegin = typeIndexBegin_;
        const uint8_t* rec = s.data() + r.offset;
        const size_t payLen = r.len - 2;
        Reader rd{std::span<const uint8_t>(rec + 4, payLen)};

        // Reads `name` then the optional `.?` decorated unique name.
        auto readNames = [&]() {
            rd.cstring(t.name);
            if (!rd.empty()) {
                const size_t save = rd.pos;
                std::string uniq;
                rd.cstring(uniq);
                if (uniq.rfind(".?", 0) != 0) rd.pos = save;
            }
        };

        switch (r.kind) {
        case kLFModifier: {
            t.kind = PdbTypeKind::Modifier;
            uint32_t mt = 0;
            uint16_t mods = 0;
            if (rd.u32(mt) && rd.u16(mods)) {
                t.referent = mt;
                t.modifiers = mods;
            }
            break;
        }
        case kLFPointer: {
            t.kind = PdbTypeKind::Pointer;
            uint32_t ref = 0, attrs = 0;
            if (rd.u32(ref) && rd.u32(attrs)) {
                t.referent = ref;
                t.size = (attrs >> 13) & 0x3fu;
                const uint32_t mode = (attrs >> 5) & 0x7u;
                // PointerToDataMember (2) / PointerToMemberFunction (3).
                if (mode == 2 || mode == 3) {
                    uint32_t cont = 0;
                    uint16_t rep = 0;
                    rd.u32(cont);
                    rd.u16(rep);
                }
            }
            break;
        }
        case kLFProcedure:
        case kLFMemberFunction: {
            t.kind = r.kind == kLFProcedure ? PdbTypeKind::Function
                                            : PdbTypeKind::MemberFunction;
            uint32_t rv = 0, al = 0;
            uint8_t cc = 0, fo = 0;
            uint16_t pc = 0;
            if (r.kind == kLFMemberFunction) {
                uint32_t ct = 0, th = 0;
                if (!rd.u32(rv) || !rd.u32(ct) || !rd.u32(th)) break;
                t.classType = ct;
            } else if (!rd.u32(rv)) {
                break;
            }
            if (!rd.u8(cc) || !rd.u8(fo) || !rd.u16(pc) || !rd.u32(al)) break;
            t.returnType = rv;
            t.argList = al;
            t.paramCount = pc;
            break;
        }
        case kLFArgList: {
            t.kind = PdbTypeKind::ArgList;
            uint32_t count = 0;
            if (rd.u32(count)) {
                t.params.reserve(std::min<uint32_t>(count, 1u << 15));
                for (uint32_t i = 0; i < count && rd.remaining() >= 4; ++i) {
                    uint32_t a = 0;
                    if (!rd.u32(a)) break;
                    t.params.push_back(a);
                }
            }
            break;
        }
        case kLFArray: {
            t.kind = PdbTypeKind::Array;
            uint32_t et = 0, it2 = 0;
            int64_t sz = 0;
            if (rd.u32(et) && rd.u32(it2) && rd.encInt(sz)) {
                t.referent = et;
                t.arrayIndexType = it2;
                t.size = sz > 0 ? static_cast<uint64_t>(sz) : 0;
                rd.cstring(t.arrayName);
            }
            break;
        }
        case kLFBitField: {
            t.kind = PdbTypeKind::BitField;
            uint32_t bt = 0;
            uint8_t bs = 0, bo = 0;
            if (rd.u32(bt) && rd.u8(bs) && rd.u8(bo)) {
                t.referent = bt;
                t.bitSize = bs;
                t.bitOffset = bo;
            }
            break;
        }
        case kLFClass:
        case kLFStruct:
        case kLFInterface: {
            t.kind = PdbTypeKind::Struct;
            uint16_t count = 0, opts = 0;
            uint32_t fl = 0, der = 0, vs = 0;
            int64_t sz = 0;
            if (!rd.u16(count) || !rd.u16(opts) || !rd.u32(fl) ||
                !rd.u32(der) || !rd.u32(vs) || !rd.encInt(sz))
                break;
            t.options = opts;
            t.isForwardRef = (opts & kPropForwardRef) != 0;
            t.fieldList = fl;
            t.size = sz > 0 ? static_cast<uint64_t>(sz) : 0;
            readNames();
            break;
        }
        case kLFUnion: {
            t.kind = PdbTypeKind::Union;
            uint16_t count = 0, opts = 0;
            uint32_t fl = 0;
            int64_t sz = 0;
            if (!rd.u16(count) || !rd.u16(opts) || !rd.u32(fl) ||
                !rd.encInt(sz))
                break;
            t.options = opts;
            t.isForwardRef = (opts & kPropForwardRef) != 0;
            t.fieldList = fl;
            t.size = sz > 0 ? static_cast<uint64_t>(sz) : 0;
            readNames();
            break;
        }
        case kLFEnum: {
            t.kind = PdbTypeKind::Enum;
            uint16_t count = 0, opts = 0;
            uint32_t ut = 0, fl = 0;
            if (!rd.u16(count) || !rd.u16(opts) || !rd.u32(ut) ||
                !rd.u32(fl))
                break;
            t.options = opts;
            t.isForwardRef = (opts & kPropForwardRef) != 0;
            t.underlyingType = ut;
            t.fieldList = fl;
            readNames();
            break;
        }
        case kLFFieldList:
            t.kind = PdbTypeKind::FieldList;
            break;
        case kLFMethodList:
            t.kind = PdbTypeKind::MethodList;
            break;
        default:
            t.kind = PdbTypeKind::Other;
            break;
        }
        types_.push_back(std::move(t));
    }

    // Pass 3: link aggregates to their field-list members, methods to
    // their method lists, and functions to their arg lists.
    std::unordered_map<uint32_t, size_t> slotOf;
    slotOf.reserve(types_.size() * 2);
    for (size_t i = 0; i < types_.size(); ++i) slotOf[types_[i].index] = i;

    for (size_t i = 0; i < types_.size(); ++i) {
        PdbType& t = types_[i];
        if ((t.kind == PdbTypeKind::Struct || t.kind == PdbTypeKind::Union ||
             t.kind == PdbTypeKind::Enum) &&
            t.fieldList != 0) {
            std::unordered_set<uint32_t> visited;
            decodeFieldListMembers(t.fieldList, 0, visited, t.members);
        } else if (t.kind == PdbTypeKind::MethodList) {
            std::unordered_set<uint32_t> visited;
            decodeFieldListMembers(t.index, 0, visited, t.members);
        } else if ((t.kind == PdbTypeKind::Function ||
                    t.kind == PdbTypeKind::MemberFunction) &&
                   t.argList != 0) {
            auto it = slotOf.find(t.argList);
            if (it != slotOf.end() &&
                types_[it->second].kind == PdbTypeKind::ArgList) {
                t.params = types_[it->second].params;
            }
        }
    }
}

// Decode the member records inside an LF_FIELDLIST or LF_METHODLIST
// type record. `fieldListTi` is the type index of that record.
void PdbFile::decodeFieldListMembers(uint32_t fieldListTi, int depth,
                                     std::unordered_set<uint32_t>& visited,
                                     std::vector<PdbTypeMember>& out) {
    if (depth > 64 || typeIndexBegin_ == 0 || fieldListTi < typeIndexBegin_)
        return;
    if (!visited.insert(fieldListTi).second) return;
    // O(1) lookup: tpiRecs_ is built in contiguous index order starting at
    // typeIndexBegin_.
    const uint32_t slot = fieldListTi - typeIndexBegin_;
    if (slot >= tpiRecs_.size() || tpiRecs_[slot].index != fieldListTi) return;
    const TpiRec* rec = &tpiRecs_[slot];
    if (rec->kind != kLFFieldList && rec->kind != kLFMethodList) return;
    std::span<const uint8_t> s = streamData(kStreamTpi);
    if (s.empty() || static_cast<uint64_t>(rec->offset) + 4 > s.size()) return;
    const size_t payStart = static_cast<size_t>(rec->offset) + 4;
    const size_t payEnd = payStart + (rec->len - 2);
    if (payEnd > s.size()) return;

    const bool methodList = rec->kind == kLFMethodList;
    size_t pos = payStart;
    size_t guard = 0;
    while (pos + 2 <= payEnd && guard++ < 0x100000) {
        // Member records have no length prefix: u16 kind + payload,
        // followed by LF_PADn (0xF0..0xFF) pad bytes to a 4-byte
        // boundary. A pad byte's low nibble is the remaining pad count
        // (0 means "unknown" -> treat as a single byte).
        const uint8_t lead = s[pos];
        if (lead >= 0xf0) {
            const unsigned n = lead & 0x0f;
            pos += (n != 0) ? n : 1;
            continue;
        }
        const uint16_t mk = rd16(s.data() + pos);
        Reader rd{std::span<const uint8_t>(s.data() + pos + 2,
                                           payEnd - pos - 2)};
        PdbTypeMember m;
        bool ok = true;
        bool contTi = false;
        uint32_t contIndex = 0;

        auto methodKindIsVirtual = [](uint16_t attr) {
            const uint32_t k = (attr >> 2) & 0x7;
            // IntroducingVirtual (4) / PureIntroducingVirtual (6).
            return k == 4 || k == 6;
        };

        switch (mk) {
        case kMemDataMember: {  // LF_MEMBER: attr u16, type u32,
                                // offset encInt, name
            uint16_t attr = 0;
            uint32_t ty = 0;
            int64_t off = 0;
            if (!rd.u16(attr) || !rd.u32(ty) || !rd.encInt(off)) { ok = false; break; }
            rd.cstring(m.name);
            m.attributes = attr;
            m.typeIndex = ty;
            m.offset = off > 0 ? static_cast<uint64_t>(off) : 0;
            break;
        }
        case kMemStaticData: {  // LF_STMEMBER: attr u16, type u32, name
            uint16_t attr = 0;
            uint32_t ty = 0;
            if (!rd.u16(attr) || !rd.u32(ty)) { ok = false; break; }
            rd.cstring(m.name);
            m.attributes = attr;
            m.typeIndex = ty;
            m.isStatic = true;
            break;
        }
        case kMemEnumerator: {  // LF_ENUMERATE: attr u16, value encInt,
                                // name
            uint16_t attr = 0;
            int64_t val = 0;
            if (!rd.u16(attr) || !rd.encInt(val)) { ok = false; break; }
            rd.cstring(m.name);
            m.attributes = attr;
            m.value = static_cast<uint64_t>(val);
            break;
        }
        case kMemOverloadedMethod: {  // LF_METHOD: count u16,
                                     // methodList u32, name
            uint16_t count = 0;
            uint32_t ml = 0;
            if (!rd.u16(count) || !rd.u32(ml)) { ok = false; break; }
            rd.cstring(m.name);
            m.isMethod = true;
            m.typeIndex = ml;  // LF_METHODLIST type index
            break;
        }
        case kMemOneMethod: {  // LF_ONEMETHOD
            uint16_t attr = 0;
            if (!rd.u16(attr)) { ok = false; break; }
            if (methodList) {
                uint16_t pad = 0;
                rd.u16(pad);
            }
            uint32_t ty = 0;
            if (!rd.u32(ty)) { ok = false; break; }
            m.attributes = attr;
            m.typeIndex = ty;
            m.isMethod = true;
            if (methodKindIsVirtual(attr)) {
                int32_t vto = -1;
                if (rd.i32(vto)) m.vtableOffset = vto;
            }
            if (!methodList) rd.cstring(m.name);
            break;
        }
        case kMemNestedType:     // LF_NESTTYPE: pad u16, type u32, name
        case kMemNestedTypeEx: { // LF_NESTTYPEEX: attr u16, type u32, name
            uint16_t attr = 0;
            uint32_t ty = 0;
            if (!rd.u16(attr) || !rd.u32(ty)) { ok = false; break; }
            rd.cstring(m.name);
            m.attributes = attr;
            m.typeIndex = ty;
            break;
        }
        case kMemBaseClass: {  // LF_BCLASS: attr u16, type u32,
                               // offset encInt
            uint16_t attr = 0;
            uint32_t ty = 0;
            int64_t off = 0;
            if (!rd.u16(attr) || !rd.u32(ty) || !rd.encInt(off)) {
                ok = false;
                break;
            }
            m.attributes = attr;
            m.typeIndex = ty;
            m.offset = off > 0 ? static_cast<uint64_t>(off) : 0;
            m.name = "<base>";
            break;
        }
        case kMemVirtualBase:          // LF_VBCLASS: attr u16, base u32,
        case kMemIndirectVirtualBase: {// vbptr u32, vbptoff enc, vtidx enc
            uint16_t attr = 0;
            uint32_t bt = 0, vp = 0;
            int64_t vo = 0, vi = 0;
            if (!rd.u16(attr) || !rd.u32(bt) || !rd.u32(vp) ||
                !rd.encInt(vo) || !rd.encInt(vi)) {
                ok = false;
                break;
            }
            m.attributes = attr;
            m.typeIndex = bt;
            m.offset = vo > 0 ? static_cast<uint64_t>(vo) : 0;
            m.name = "<virtual base>";
            break;
        }
        case kMemVFTable: {  // LF_VFUNCTAB: pad u16, type u32
            uint16_t pad = 0;
            uint32_t ty = 0;
            if (!rd.u16(pad) || !rd.u32(ty)) { ok = false; break; }
            m.typeIndex = ty;
            m.name = "<vftable>";
            break;
        }
        case kMemListContinuation: {  // LF_INDEX: pad u16, TI u32
            uint16_t pad = 0;
            uint32_t ti = 0;
            if (!rd.u16(pad) || !rd.u32(ti)) { ok = false; break; }
            contTi = true;
            contIndex = ti;
            break;
        }
        default:
            ok = false;  // unknown member kind: cannot determine length
            break;
        }

        // Advance past this member record (kind + consumed payload).
        pos += 2 + rd.pos;
        if (!ok) break;
        if (contTi) {
            // Follow the continuation into the next field list.
            decodeFieldListMembers(contIndex, depth + 1, visited, out);
            continue;
        }
        out.push_back(std::move(m));
        if (out.size() > 0x100000) break;
    }
}

// ------------------------------------------------------------ helpers ----

const PdbSection* PdbFile::findSection(uint16_t section) const {
    const std::vector<PdbSection>& tbl =
        !peSections_.empty() ? peSections_ : sections_;
    if (section == 0 || section > tbl.size()) return nullptr;
    return &tbl[section - 1];
}

std::optional<uint64_t> PdbFile::rvaOf(uint16_t section,
                                       uint32_t offset) const {
    const PdbSection* s = findSection(section);
    if (!s) return std::nullopt;
    const uint64_t span = s->virtualSize ? s->virtualSize : s->sizeOfRawData;
    if (span != 0 && offset < span) {
        return static_cast<uint64_t>(s->virtualAddress) + offset;
    }
    // BSS tail: offsets beyond VirtualSize but inside raw data are still
    // mappable when the section is raw-backed.
    if (offset < s->sizeOfRawData && s->sizeOfRawData != 0) {
        return static_cast<uint64_t>(s->virtualAddress) + offset;
    }
    return std::nullopt;
}

std::optional<uint64_t> PdbFile::imageOffsetOf(uint16_t section,
                                               uint32_t offset) const {
    const PdbSection* s = findSection(section);
    if (!s || s->pointerToRawData == 0) return std::nullopt;
    const uint64_t span = s->virtualSize ? s->virtualSize : s->sizeOfRawData;
    if (span != 0 && offset >= span && offset >= s->sizeOfRawData) {
        return std::nullopt;
    }
    return static_cast<uint64_t>(s->pointerToRawData) + offset;
}

std::string PdbFile::simpleTypeName(uint32_t ti) {
    // SimpleTypeKind: low byte = kind, bits 8-10 = pointer mode.
    const uint32_t kind = ti & 0xff;
    const uint32_t mode = (ti >> 8) & 0x7;
    std::string base;
    switch (kind) {
    case 0x0000:
    case 0x0003: base = "void"; break;
    case 0x0007: base = "<untranslated>"; break;
    case 0x0008: base = "HRESULT"; break;
    case 0x0010: base = "signed char"; break;
    case 0x0020: base = "unsigned char"; break;
    case 0x0070: base = "char"; break;
    case 0x0071: base = "wchar_t"; break;
    case 0x007a: base = "char16_t"; break;
    case 0x007b: base = "char32_t"; break;
    case 0x007c: base = "char8_t"; break;
    case 0x0068: base = "int8_t"; break;
    case 0x0069: base = "uint8_t"; break;
    case 0x0011: base = "int16_t"; break;
    case 0x0021: base = "uint16_t"; break;
    case 0x0072: base = "int16_t"; break;
    case 0x0073: base = "uint16_t"; break;
    case 0x0012: base = "int32_t"; break;
    case 0x0022: base = "uint32_t"; break;
    case 0x0074: base = "int32_t"; break;
    case 0x0075: base = "uint32_t"; break;
    case 0x0013: base = "int64_t"; break;
    case 0x0023: base = "uint64_t"; break;
    case 0x0076: base = "int64_t"; break;
    case 0x0077: base = "uint64_t"; break;
    case 0x0014: base = "__int128"; break;
    case 0x0024: base = "unsigned __int128"; break;
    case 0x0078: base = "__int128"; break;
    case 0x0079: base = "unsigned __int128"; break;
    case 0x0040:
    case 0x0045: base = "float"; break;
    case 0x0044: base = "double"; break;
    case 0x0041: base = "double"; break;
    case 0x0042: base = "long double"; break;
    case 0x0043: base = "__float128"; break;
    case 0x0046: base = "_Float16"; break;
    case 0x0030:
    case 0x0031:
    case 0x0032:
    case 0x0033:
    case 0x0034: base = "bool"; break;
    default: return {};
    }
    if (mode != 0) base += " *";  // any pointer mode decorates with *
    return base;
}

std::string PdbFile::typeName(uint32_t ti, int depth) const {
    if (ti == 0) return "void";
    if (ti < typeIndexBegin_) {
        std::string s = simpleTypeName(ti);
        if (!s.empty()) return s;
        char buf[40];
        std::snprintf(buf, sizeof(buf), "<simple 0x%x>", ti);
        return buf;
    }
    if (depth <= 0 || typeIndexBegin_ == 0) return "<type>";
    const uint32_t slot = ti - typeIndexBegin_;
    if (slot >= types_.size()) {
        char buf[40];
        std::snprintf(buf, sizeof(buf), "<type 0x%x>", ti);
        return buf;
    }
    const PdbType& t = types_[slot];
    switch (t.kind) {
    case PdbTypeKind::Void: return "void";
    case PdbTypeKind::Simple: return simpleTypeName(ti);
    case PdbTypeKind::Pointer:
        return typeName(t.referent, depth - 1) + " *";
    case PdbTypeKind::Modifier: {
        std::string inner = typeName(t.referent, depth - 1);
        if (t.modifiers & 1) inner += " const";
        if (t.modifiers & 2) inner += " volatile";
        return inner;
    }
    case PdbTypeKind::Array:
        if (!t.arrayName.empty()) return t.arrayName;
        return typeName(t.referent, depth - 1) + "[]";
    case PdbTypeKind::Struct:
    case PdbTypeKind::Union:
    case PdbTypeKind::Enum:
        if (!t.name.empty()) return t.name;
        return t.kind == PdbTypeKind::Enum ? "<enum>" : "<aggregate>";
    case PdbTypeKind::Function:
    case PdbTypeKind::MemberFunction: {
        std::string sig = typeName(t.returnType, depth - 1);
        sig += "(";
        // Cap the spelling: real C++ PDBs carry template-heavy names and
        // arglists with hundreds of parameters — an unbounded join can
        // produce megabyte strings for pathological records.
        for (size_t i = 0; i < t.params.size(); ++i) {
            if (i) sig += ", ";
            if (sig.size() > 2048) {
                sig += "...";
                break;
            }
            sig += typeName(t.params[i], depth - 1);
        }
        sig += ")";
        return sig;
    }
    case PdbTypeKind::ArgList: return "<arglist>";
    case PdbTypeKind::BitField:
        return typeName(t.referent, depth - 1) + " : " +
               std::to_string(t.bitSize);
    default: {
        char buf[40];
        std::snprintf(buf, sizeof(buf), "<type 0x%x>", ti);
        return buf;
    }
    }
}

// ------------------------------------------------- PE enrichment ----

const PdbType* PdbFile::typeByIndex(uint32_t index) const {
    if (typeIndexBegin_ == 0 || index < typeIndexBegin_) return nullptr;
    const uint32_t slot = index - typeIndexBegin_;
    if (slot >= types_.size()) return nullptr;
    // types_ is record-order aligned with type indices; verify anyway.
    return types_[slot].index == index ? &types_[slot] : nullptr;
}

const PdbType* PdbFile::findType(uint32_t typeIndex) const {
    return typeByIndex(typeIndex);
}

const PdbType* PdbFile::findTypeByName(const std::string& name) const {
    if (name.empty()) return nullptr;
    const PdbType* fwd = nullptr;
    for (const PdbType& t : types_) {
        if ((t.kind == PdbTypeKind::Struct || t.kind == PdbTypeKind::Union ||
             t.kind == PdbTypeKind::Enum) &&
            t.name == name) {
            if (!t.isForwardRef) return &t;
            if (!fwd) fwd = &t;
        }
    }
    return fwd;
}

const PdbTypeMember* PdbFile::memberAtOffset(const PdbType& aggregate,
                                             uint64_t offset) {
    for (const PdbTypeMember& m : aggregate.members) {
        if (m.isStatic || m.isMethod) continue;
        if (m.offset == offset) return &m;
    }
    return nullptr;
}

namespace {

// Pointer/array decay normalization shared by canonType: the canonical
// vocabulary only spells pointers to the four int widths (and uint8_t*
// for void*/char*). Returns "" for anything else — same policy as the
// DWARF resolveType() pointer case.
std::string canonPtr(const std::string& elem) {
    if (elem.empty() || elem.find('*') != std::string::npos) return {};
    if (elem == "void") return "uint8_t *";
    if (elem == "int8_t" || elem == "uint8_t") return "uint8_t *";
    if (elem == "int16_t" || elem == "uint16_t") return "uint16_t *";
    if (elem == "int32_t" || elem == "uint32_t") return "int32_t *";
    if (elem == "int64_t" || elem == "uint64_t") return "int64_t *";
    return {};
}

// Maps a simpleTypeName() spelling onto the canonical vocabulary.
// Returns "" for spellings the vocabulary cannot express (wchar/char16,
// bool is kept as uint8_t mirroring DWARF EncBoolean, floats, HRESULT,
// __int128, "<untranslated>"). A trailing " *" (pointer-mode simple
// kinds) recurses through canonPtr.
std::string canonSimple(uint32_t ti) {
    std::string s = PdbFile::simpleTypeName(ti);
    if (s.empty()) return {};
    bool ptr = false;
    if (s.size() > 2 && s.compare(s.size() - 2, 2, " *") == 0) {
        ptr = true;
        s.resize(s.size() - 2);
    }
    std::string base;
    if (s == "void") {
        base = "void";
    } else if (s == "int8_t" || s == "uint8_t" || s == "int16_t" ||
               s == "uint16_t" || s == "int32_t" || s == "uint32_t" ||
               s == "int64_t" || s == "uint64_t") {
        base = s;
    } else if (s == "char" || s == "signed char") {
        base = "int8_t";
    } else if (s == "unsigned char") {
        base = "uint8_t";
    } else if (s == "bool") {
        base = "uint8_t";  // same degradation DWARF applies to _Bool
    } else {
        return {};
    }
    if (!ptr) return base;
    return canonPtr(base);
}

std::string baseNameOf(const std::string& path) {
    const size_t slash = path.find_last_of("/\\");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::string dirNameOf(const std::string& path) {
    const size_t slash = path.find_last_of("/\\");
    if (slash == std::string::npos) return {};
    return path.substr(0, slash);
}

std::string joinPath(const std::string& dir, const std::string& base) {
    if (dir.empty()) return base;
    if (dir.back() == '/' || dir.back() == '\\') return dir + base;
    return dir + "/" + base;
}

std::string stemOf(const std::string& base) {
    const size_t dot = base.find_last_of('.');
    // Keep a leading-dot name intact (".foo" -> stem ".foo"? treat like
    // no extension when the dot is the first char).
    if (dot == std::string::npos || dot == 0) return base;
    return base.substr(0, dot);
}

void pushCandidate(std::vector<std::string>& out, const std::string& p) {
    if (p.empty()) return;
    if (std::find(out.begin(), out.end(), p) == out.end()) out.push_back(p);
}

// Directories from a _NT_SYMBOL_PATH-style env var: ';' separated,
// srv*cache*url entries skipped (store/symbol-server syntax unsupported).
std::vector<std::string> symbolPathDirs(const char* var) {
    std::vector<std::string> dirs;
    std::string all;
#ifdef _MSC_VER
    {
        char* buf = nullptr;
        size_t len = 0;
        if (_dupenv_s(&buf, &len, var) == 0 && buf) {
            all.assign(buf);
        }
        std::free(buf);
    }
    if (all.empty()) return dirs;
#else
    const char* env = std::getenv(var);
    if (!env) return dirs;
    all.assign(env);
#endif
    size_t start = 0;
    while (start <= all.size()) {
        const size_t semi = all.find(';', start);
        std::string d = all.substr(
            start, semi == std::string::npos ? std::string::npos
                                             : semi - start);
        // trim whitespace
        const size_t b = d.find_first_not_of(" \t");
        const size_t e = d.find_last_not_of(" \t");
        d = (b == std::string::npos) ? "" : d.substr(b, e - b + 1);
        while (!d.empty() && (d.back() == '/' || d.back() == '\\'))
            d.pop_back();
        if (!d.empty() && d.find('*') == std::string::npos)
            dirs.push_back(d);
        if (semi == std::string::npos) break;
        start = semi + 1;
    }
    return dirs;
}

bool fileExists(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return static_cast<bool>(in);
}

}  // namespace

std::string PdbFile::identName(const std::string& raw) {
    // Trim surrounding whitespace.
    size_t b = 0, e = raw.size();
    while (b < e && std::isspace(static_cast<unsigned char>(raw[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(raw[e - 1]))) --e;
    if (b >= e) return {};
    const std::string s = raw.substr(b, e - b);
    if (s[0] != '?') return s;  // undecorated name: keep as-is
    const std::string body = s.substr(1);
    if (body.empty() || body[0] == '?') return {};  // ??_ special names
    // ?name@scope@@<type>: the identifier is the segment before the
    // first '@'. Templates/operators degrade to whatever identifier
    // prefix survives — still a usable, collision-checked name.
    const size_t at = body.find('@');
    const std::string base =
        at == std::string::npos ? body : body.substr(0, at);
    std::string id;
    for (char c : base) {
        const auto u = static_cast<unsigned char>(c);
        if (std::isalnum(u) || c == '_' || c == '~' || c == '$') {
            id += c;
        } else {
            break;
        }
    }
    return id;
}

std::string PdbFile::canonType(uint32_t ti, int depth) const {
    if (ti == 0) return "void";
    if (depth > 16) return {};
    if (typeIndexBegin_ != 0 && ti >= typeIndexBegin_) {
        const PdbType* t = typeByIndex(ti);
        if (!t) return {};
        switch (t->kind) {
        case PdbTypeKind::Void:
            return "void";
        case PdbTypeKind::Simple:
            return canonSimple(ti);
        case PdbTypeKind::Pointer:
            return canonPtr(canonType(t->referent, depth + 1));
        case PdbTypeKind::Modifier:
            return canonType(t->referent, depth + 1);
        case PdbTypeKind::Array:
            // Array parameters decay to pointers (same as DWARF).
            return canonPtr(canonType(t->referent, depth + 1));
        case PdbTypeKind::Struct:
        case PdbTypeKind::Union:
        case PdbTypeKind::Enum:
            // The canonical vocabulary has no aggregate names; an
            // aggregate viewed through the emitter degrades to int32_t
            // element access — identical policy to DWARF resolveType().
            return "int32_t";
        default:
            return {};  // functions, arglists, field/method lists, etc.
        }
    }
    return canonSimple(ti);
}

std::optional<PdbSignature> PdbFile::signatureOf(const PdbSymbol& sym) const {
    if (sym.typeIndex == 0) return std::nullopt;
    const PdbType* t = typeByIndex(sym.typeIndex);
    if (!t || (t->kind != PdbTypeKind::Function &&
               t->kind != PdbTypeKind::MemberFunction)) {
        return std::nullopt;
    }
    PdbSignature sig;
    const std::string ret = canonType(t->returnType);
    if (ret == "void") {
        sig.returnsVoid = true;
    } else if (!ret.empty()) {
        sig.hasRetType = true;
        sig.retType = ret;
    }
    // params are complete only when the declared count matches the
    // resolved arglist AND every parameter type spells canonically.
    sig.paramsComplete = (t->paramCount == t->params.size());
    if (sig.paramsComplete) {
        for (uint32_t pti : t->params) {
            const std::string pt = canonType(pti);
            if (pt.empty()) {
                sig.paramsComplete = false;
                sig.params.clear();
                break;
            }
            sig.params.push_back(pt);
        }
    }
    return sig;
}

void PdbFile::collectImageFunctions(
    uint64_t imageBase,
    std::unordered_map<uint64_t, std::string>& names,
    std::unordered_map<uint64_t, PdbSignature>& sigs) const {
    const auto vaOf = [&](const PdbSymbol& s) -> std::optional<uint64_t> {
        const std::optional<uint64_t> rva = rvaOf(s.section, s.offset);
        if (!rva) return std::nullopt;
        return imageBase + *rva;
    };
    const auto visit = [&](const PdbSymbol& s, bool isProc) {
        const std::optional<uint64_t> va = vaOf(s);
        if (!va) return;
        const std::string ident = identName(s.name);
        if (!ident.empty()) names.try_emplace(*va, ident);
        if (isProc && sigs.find(*va) == sigs.end()) {
            if (std::optional<PdbSignature> sig = signatureOf(s)) {
                sigs.emplace(*va, std::move(*sig));
            }
        }
    };
    // Procedures first: they carry the authoritative function names and
    // signatures; publics only fill VAs the procedure stream missed.
    for (const PdbSymbol& s : functions_) visit(s, true);
    for (const PdbSymbol& s : publics_) visit(s, false);
}

// ------------------------------------------------- source files ----

uint32_t PdbFile::moduleFileBegin(uint32_t moduleIndex) const {
    return moduleIndex < moduleFileBegin_.size()
               ? moduleFileBegin_[moduleIndex]
               : 0;
}

uint32_t PdbFile::moduleFileCount(uint32_t moduleIndex) const {
    return moduleIndex < moduleFileCount_.size()
               ? moduleFileCount_[moduleIndex]
               : 0;
}

std::span<const std::string> PdbFile::moduleSourceFiles(
    uint32_t moduleIndex) const {
    if (moduleIndex >= moduleFileBegin_.size()) return {};
    const uint32_t b = moduleFileBegin_[moduleIndex];
    uint32_t c = moduleFileCount_[moduleIndex];
    if (b >= sourceFiles_.size()) return {};
    const size_t remaining = sourceFiles_.size() - b;
    if (c > remaining) c = static_cast<uint32_t>(remaining);
    return {sourceFiles_.data() + b, c};
}

// ------------------------------------------------------- line info ----

namespace {

// C13 debug-subsection kinds (DEBUG_S_*).
constexpr uint32_t kDbgSubLines = 0xf2;         // line-number programs
constexpr uint32_t kDbgSubFileChksums = 0xf4;   // file name/checksum table
constexpr uint16_t kCvLinesHaveColumns = 0x1;   // flags bit in 0xf2 header

// Line-number entry flag bits (CV C13):
//   bits  0..23  start line
//   bits 24..30  delta to end line (low 7 bits; high bits from start)
//   bit  31      fStatement (1 = statement, 0 = expression range)
// Compiler-generated debugger hints occupy the whole start-line field.
constexpr uint32_t kLineMarkerNoStepOnto = 0xfeefee;
constexpr uint32_t kLineMarkerNoStepInto = 0xf00f00;
constexpr uint32_t kLineStatementFlag = 0x80000000u;
constexpr uint32_t kLineStartMask = 0x00ffffffu;

// "/names" string-table stream header: magic, hash version, names size;
// NUL-terminated names follow the 12-byte header.
constexpr uint32_t kNamesMagic1 = 0xEFEFEFFEu;
constexpr uint32_t kNamesMagic2 = 0xEFFEEFFEu;
constexpr size_t kNamesHeaderSize = 12;

}  // namespace

std::string PdbFile::nameTableString(uint32_t nameOffset) const {
    if (namesStreamIndex_ == 0xffffffffu ||
        namesStreamIndex_ >= streams_.size()) {
        return {};
    }
    std::span<const uint8_t> st = streamData(namesStreamIndex_);
    if (st.size() < kNamesHeaderSize + 4) return {};
    const uint32_t magic = rd32(st.data());
    if (magic != kNamesMagic1 && magic != kNamesMagic2) return {};
    const uint32_t namesSize = rd32(st.data() + 8);
    if (nameOffset >= namesSize ||
        kNamesHeaderSize + namesSize > st.size()) {
        return {};
    }
    return cstrAt(st.subspan(kNamesHeaderSize, namesSize), nameOffset);
}

// Decode the C13 line program of `moduleIndex` into `out`. Layout of a
// module "modi" stream (ModDiStream):
//   u32 signature (4 = C13)
//   u8  symbols[SymBytes - 4]        (local symbol records; SymBytes
//                                     includes the signature)
//   u8  c11[C11Bytes]
//   u8  c13[C13Bytes]                (debug subsections)
//   u32 globalRefsSize + global refs
void PdbFile::decodeModuleLines(uint32_t moduleIndex,
                                PdbModuleLines& out) const {
    if (moduleIndex >= modules_.size()) return;
    const PdbModule& m = modules_[moduleIndex];
    out.hasC13 = (m.c13Bytes != 0);
    if (m.c13Bytes == 0 || m.debugStream == kInvalidStream ||
        m.debugStream >= streams_.size()) {
        return;
    }
    std::span<const uint8_t> s = streamData(m.debugStream);
    if (s.size() < 8) return;
    // The symbol region ends at SymBytes (signature included); the C13
    // block follows the C11 block. SymBytes < 4 means no usable header —
    // assume the signature still occupies 4 bytes.
    const uint64_t symEnd = m.symbolBytes >= 4 ? m.symbolBytes : 4;
    const uint64_t c13off = symEnd + m.c11Bytes;
    const uint64_t c13end = c13off + m.c13Bytes;
    if (c13off >= s.size() || c13end > s.size()) return;
    const std::span<const uint8_t> c13 =
        s.subspan(static_cast<size_t>(c13off),
                  static_cast<size_t>(m.c13Bytes));

    // Pass 1: walk debug subsections {u32 kind, u32 len, payload}.
    std::span<const uint8_t> chk;  // 0xf4 FileChecksums payload
    std::vector<std::span<const uint8_t>> lineSubs;
    size_t pos = 0;
    while (pos + 8 <= c13.size() && lineSubs.size() < 0x10000) {
        const uint32_t kind = rd32(c13.data() + pos);
        const uint32_t len = rd32(c13.data() + pos + 4);
        const size_t p0 = pos + 8;
        if (p0 + len > c13.size()) break;
        if (kind == kDbgSubFileChksums) {
            if (chk.empty()) chk = c13.subspan(p0, len);
        } else if (kind == kDbgSubLines) {
            lineSubs.push_back(c13.subspan(p0, len));
        }
        pos = p0 + len;
    }
    if (chk.empty() && lineSubs.empty()) return;

    // Pass 2: FileChecksums entries {u32 nameOffset, u8 checksumSize,
    // u8 checksumKind, checksum bytes} padded to a 4-byte boundary.
    // nameOffset is a StringRef into the "/names" stream; entries are
    // located by their byte offset inside this subsection.
    std::unordered_map<uint32_t, int32_t> posToFile;
    if (!chk.empty()) {
        size_t fp = 0;
        while (fp + 6 <= chk.size() && out.files.size() < 0x100000) {
            const uint32_t nameOff = rd32(chk.data() + fp);
            const uint8_t csize = chk[fp + 4];
            const uint8_t ckind = chk[fp + 5];
            const size_t e = fp + 6;
            if (e + csize > chk.size()) break;
            PdbLineFile f;
            f.filePos = static_cast<uint32_t>(fp);
            f.nameOffset = nameOff;
            f.checksumKind = ckind;
            f.checksum.assign(chk.begin() + e, chk.begin() + e + csize);
            f.name = nameTableString(nameOff);
            posToFile[static_cast<uint32_t>(fp)] =
                static_cast<int32_t>(out.files.size());
            out.files.push_back(std::move(f));
            fp = align4(e + csize);
        }
    }

    // Pass 3: Lines subsections. Each has a 12-byte header
    // {u32 offset, u16 section, u16 flags, u32 codeSize} followed by
    // blocks {u32 filePos, u32 numLines, u32 blockSize} each holding
    // numLines 8-byte line entries {u32 offsetDelta, u32 lineFlags},
    // then optional 4-byte column entries when CV_LINES_HAVE_COLUMNS.
    for (const std::span<const uint8_t>& pl : lineSubs) {
        if (pl.size() < 12) continue;
        const uint32_t baseOff = rd32(pl.data());
        const uint16_t baseSect = rd16(pl.data() + 4);
        // pl[6..7] are CV_LINES_HAVE_COLUMNS flags; blockSize already
        // accounts for any trailing column entries, so they are skipped.
        const uint32_t codeSize = rd32(pl.data() + 8);
        const uint64_t contribEnd =
            std::min<uint64_t>(static_cast<uint64_t>(baseOff) + codeSize,
                               0xffffffffull);
        const size_t subBegin = out.lines.size();
        size_t bp = 12;
        while (bp + 12 <= pl.size() &&
               out.lines.size() < 0x400000) {
            const uint32_t filePos = rd32(pl.data() + bp);
            const uint32_t numLines = rd32(pl.data() + bp + 4);
            const uint32_t blockSize = rd32(pl.data() + bp + 8);
            const size_t blockStart = bp;
            bp += 12;
            if (blockSize < 12 || blockStart + blockSize > pl.size() ||
                numLines > 0x100000 ||
                bp + static_cast<size_t>(numLines) * 8 > pl.size()) {
                break;
            }
            auto fit = posToFile.find(filePos);
            const int32_t fileIdx =
                fit != posToFile.end() ? fit->second : -1;
            for (uint32_t i = 0; i < numLines; ++i, bp += 8) {
                const uint32_t doff = rd32(pl.data() + bp);
                const uint32_t lflags = rd32(pl.data() + bp + 4);
                const uint32_t startLine = lflags & kLineStartMask;
                if (startLine == kLineMarkerNoStepOnto ||
                    startLine == kLineMarkerNoStepInto) {
                    continue;  // debugger hint, not a source line
                }
                const uint32_t deltaEnd = (lflags >> 24) & 0x7f;
                const uint32_t highStart = startLine & ~0x7fu;
                uint32_t endLine = highStart | deltaEnd;
                if (endLine < startLine) endLine += 1u << 7;
                PdbLineEntry e;
                e.section = baseSect;
                e.offset = baseOff + doff;
                e.file = fileIdx;
                e.startLine = startLine;
                e.endLine = endLine;
                e.statement = (lflags & kLineStatementFlag) != 0;
                out.lines.push_back(e);
            }
            bp = blockStart + blockSize;
        }
        // Entries of this contribution: sort by offset and give each a
        // range end (next entry's offset, or the contribution end).
        std::sort(out.lines.begin() + static_cast<ptrdiff_t>(subBegin),
                  out.lines.end(),
                  [](const PdbLineEntry& a, const PdbLineEntry& b) {
                      return a.offset < b.offset;
                  });
        for (size_t i = subBegin; i < out.lines.size(); ++i) {
            out.lines[i].endOffset =
                (i + 1 < out.lines.size())
                    ? out.lines[i + 1].offset
                    : static_cast<uint32_t>(contribEnd);
        }
    }

    std::sort(out.lines.begin(), out.lines.end(),
              [](const PdbLineEntry& a, const PdbLineEntry& b) {
                  return a.section != b.section
                             ? a.section < b.section
                             : a.offset < b.offset;
              });
}

const PdbModuleLines* PdbFile::moduleLines(uint32_t moduleIndex) const {
    if (moduleIndex >= modules_.size()) return nullptr;
    const PdbModule& m = modules_[moduleIndex];
    if (m.c13Bytes == 0 || m.debugStream == kInvalidStream ||
        m.debugStream >= streams_.size()) {
        return nullptr;
    }
    auto it = lineCache_.find(moduleIndex);
    if (it != lineCache_.end()) return &it->second;
    PdbModuleLines info;
    decodeModuleLines(moduleIndex, info);
    return &lineCache_.emplace(moduleIndex, std::move(info))
                .first->second;
}

const PdbLineEntry* PdbFile::lineForOffset(uint32_t moduleIndex,
                                           uint16_t section,
                                           uint32_t offset) const {
    const PdbModuleLines* li = moduleLines(moduleIndex);
    if (!li) return nullptr;
    const std::vector<PdbLineEntry>& v = li->lines;
    // Last entry with (section, offset) <= target.
    size_t lo = 0, hi = v.size();
    while (lo < hi) {
        const size_t mid = (lo + hi) / 2;
        const PdbLineEntry& e = v[mid];
        const bool before = e.section < section ||
                            (e.section == section && e.offset <= offset);
        if (before) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) return nullptr;
    const PdbLineEntry& e = v[lo - 1];
    if (e.section != section || offset >= e.endOffset) return nullptr;
    return &e;
}

Result<PdbFile> loadPdbForPe(const std::string& pePath,
                             const PdbPeHint& hint,
                             const std::vector<PdbSection>& peSections) {
    std::vector<std::string> cands;
    const std::string peDir = dirNameOf(pePath);
    const std::string embeddedBase = baseNameOf(hint.pdbPath);
    const std::string peBase = baseNameOf(pePath);
    const std::string guess = stemOf(peBase) + ".pdb";
    const std::string preferred = embeddedBase.empty() ? guess : embeddedBase;

    if (!hint.pdbPath.empty()) {
        pushCandidate(cands, hint.pdbPath);  // as recorded (abs or rel)
        if (!embeddedBase.empty() && embeddedBase != hint.pdbPath) {
            pushCandidate(cands, joinPath(peDir, embeddedBase));
        }
    }
    pushCandidate(cands, joinPath(peDir, guess));
    for (const char* var : {"_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH"}) {
        for (const std::string& dir : symbolPathDirs(var)) {
            pushCandidate(cands, joinPath(dir, preferred));
            if (preferred != guess) {
                pushCandidate(cands, joinPath(dir, guess));
            }
        }
    }

    // Parse existing candidates; a GUID+age match with the RSDS hint
    // wins immediately, otherwise keep the first parseable PDB.
    constexpr int kMaxParseAttempts = 16;
    int attempts = 0;
    std::optional<PdbFile> fallback;
    for (const std::string& path : cands) {
        if (attempts >= kMaxParseAttempts) break;
        if (!fileExists(path)) continue;
        ++attempts;
        auto res = PdbFile::load(path);
        if (!res) continue;
        PdbFile f = std::move(res.value);
        if (!hint.guid.empty() && f.info().guid == hint.guid &&
            f.info().age == hint.age) {
            if (!peSections.empty()) f.setPeSections(peSections);
            return Result<PdbFile>::success(std::move(f));
        }
        if (!fallback) fallback = std::move(f);
    }
    if (fallback) {
        if (!peSections.empty()) fallback->setPeSections(peSections);
        return Result<PdbFile>::success(std::move(*fallback));
    }
    return Result<PdbFile>::failure("no PDB found for '" + pePath + "'");
}

}  // namespace dc
