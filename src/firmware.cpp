// Firmware & raw format loaders for BinaryImage (BUILD_PLAN Phase 1,
// Workstream 1).
//
// This is a SEPARATE parser from src/elf.cpp/src/elf64.cpp, matching the
// elf64.cpp pattern: standalone format parsers that feed BinaryImage
// directly for the db/disasm layers. Covered formats:
//
//   - Intel HEX (loadIntelHex): ':' records. Types 00 data, 01 EOF,
//     02 extended segment address (addr bits 4-19), 03 start segment
//     address (CS:IP entry), 04 extended linear address (addr bits
//     16-31), 05 start linear address (32-bit entry). Per-record checksum
//     verified (sum of all record bytes incl. checksum == 0 mod 256).
//   - Motorola S-Record (loadSRecord): 'S' records. Types S0 header,
//     S1/S2/S3 data (16/24/32-bit absolute addresses), S4/S6 symbol
//     records (skipped), S5 record count, S7/S8/S9 entry points. Every
//     record's checksum is verified.
//   - Raw binary (loadRawImage): whole file -> one R+X Ram segment at
//     opts.base, entry = opts.entry or base — a superset of
//     ElfFile::loadRaw's flat-image convention at the BinaryImage layer.
//
// Sparse-placement policy (see image.hpp): data records are collected as
// (addr, bytes) chunks, sorted by address, and merged into runs of
// touching/overlapping bytes. Each run becomes ONE Ram segment covering
// [runStart, runEnd); because every chunk in a run touches the previous
// coverage, no interior byte is ever invented — gaps of even one byte
// start a new segment instead of a giant zero-filled span. Materialized
// bytes are capped at kMaxImageBytes (64 MiB) for firmware sanity.
//
// These formats carry no permission metadata: segments get
// Perm::Read|Perm::Exec, the executable-flash assumption mirroring
// ElfFile::loadRaw's ALLOC|EXECINSTR .text. arch() is RV32 (these are RV
// firmware formats). entryPoints[] is populated only when the format
// provides an entry record; otherwise entry() reports 0.
//
// Robustness: malformed lines and checksum failures produce a Result
// error carrying the 1-based line number; empty inputs, unknown record
// types, truncated hex, and oversized images all fail cleanly.

#include "dc/image.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace dc {
namespace {

// Hostile-input caps. Text firmware is orders of magnitude smaller than
// ELF images; 64 MiB of materialized segment bytes is generous for real
// firmware while bounding a crafted sparse record set.
constexpr uint64_t kMaxImageBytes = 64ull << 20;   // 64 MiB segments
constexpr uint64_t kMaxFileBytes = 64ull << 20;    // 64 MiB input file
// Text formats are inherently 32-bit addressed (IHex ext-linear is
// 32-bit, S3 is 32-bit); a record ending past the 4 GiB line is rejected.
constexpr uint64_t kMaxTextAddr = 0x100000000ull;

int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool isSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '\v' || c == '\f';
}

// Reads a whole file as bytes. Shared by the raw loader (binary) and the
// text loaders (the bytes ARE the text).
Result<std::vector<uint8_t>> readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return Result<std::vector<uint8_t>>::failure(
            "cannot open '" + path + "'");
    }
    in.seekg(0, std::ios::end);
    const auto end = in.tellg();
    if (end <= 0) {
        return Result<std::vector<uint8_t>>::failure(
            "empty or unreadable file");
    }
    if (static_cast<uint64_t>(end) > kMaxFileBytes) {
        return Result<std::vector<uint8_t>>::failure(
            "file exceeds the " + std::to_string(kMaxFileBytes) +
            " byte input limit");
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(end));
    if (!in.read(reinterpret_cast<char*>(data.data()), end)) {
        return Result<std::vector<uint8_t>>::failure("failed to read file");
    }
    return Result<std::vector<uint8_t>>::success(std::move(data));
}

// Splits file bytes into trimmed lines. Whitespace-only lines yield
// empty strings which parsers skip. Line numbers reported to users are
// 1-based over the raw file (blank lines count).
std::vector<std::string> splitLines(const std::vector<uint8_t>& data) {
    std::vector<std::string> lines;
    std::string cur;
    cur.reserve(256);
    for (uint8_t b : data) {
        if (b == '\n') {
            lines.push_back(std::move(cur));
            cur.clear();
        } else {
            cur.push_back(static_cast<char>(b));
        }
    }
    if (!cur.empty()) lines.push_back(std::move(cur));
    for (auto& l : lines) {
        // Trim trailing whitespace (CR from CRLF files, stray spaces).
        while (!l.empty() && isSpace(l.back())) l.pop_back();
    }
    return lines;
}

// Removes ALL whitespace from a line and hex-decodes it into bytes.
// Some producers space-pad hex pairs; both formats tolerate it. Fails
// on odd digit counts and non-hex characters.
Result<std::vector<uint8_t>> decodeHexLine(const std::string& line) {
    std::string hex;
    hex.reserve(line.size());
    for (char c : line) {
        if (isSpace(c)) continue;
        if (hexVal(c) < 0) {
            return Result<std::vector<uint8_t>>::failure(
                "non-hex character in record");
        }
        hex.push_back(c);
    }
    if (hex.size() % 2 != 0) {
        return Result<std::vector<uint8_t>>::failure(
            "odd number of hex digits");
    }
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>(
            (hexVal(hex[i * 2]) << 4) | hexVal(hex[i * 2 + 1]));
    }
    return Result<std::vector<uint8_t>>::success(std::move(out));
}

// u16/u32 big-endian readers over decoded record bytes (already
// bounds-checked by callers).
uint16_t be16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
uint32_t be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

// One collected data chunk: bytes to place at `addr`.
struct DataChunk {
    uint64_t addr = 0;
    std::vector<uint8_t> bytes;
};

// Sorts chunks by address (stable: equal addresses keep file order so a
// later record wins on overlap) and materializes each run of
// touching/overlapping chunks as one segment. Returns failure when the
// total materialized span exceeds kMaxImageBytes or an address range
// escapes the 32-bit text-format space.
Result<std::vector<std::pair<uint64_t, std::vector<uint8_t>>>>
materializeRuns(std::vector<DataChunk>& chunks) {
    std::stable_sort(chunks.begin(), chunks.end(),
                     [](const DataChunk& a, const DataChunk& b) {
                         return a.addr < b.addr;
                     });
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> runs;
    uint64_t runStart = 0, runEnd = 0;
    std::vector<uint8_t> runBytes;
    bool open = false;

    const auto flush = [&]() {
        if (!open) return;
        runs.emplace_back(runStart, std::move(runBytes));
        runBytes.clear();
        open = false;
    };

    for (const auto& c : chunks) {
        if (c.bytes.empty()) continue;
        const uint64_t end = c.addr + c.bytes.size();
        if (end > kMaxTextAddr) {
            return Result<std::vector<std::pair<uint64_t, std::vector<uint8_t>>>>::
                failure("record address range exceeds the 32-bit address space");
        }
        if (!open || c.addr > runEnd) {
            // Gap (or first chunk): close the current run, start a new one.
            flush();
            runStart = c.addr;
            runEnd = end;
            runBytes.assign(c.bytes.begin(), c.bytes.end());
            open = true;
        } else {
            // Touching/overlapping: extend coverage. Chunks are sorted by
            // start, so c.addr >= runStart always holds here.
            if (end > runEnd) {
                runBytes.resize(static_cast<size_t>(end - runStart), 0);
                runEnd = end;
            }
            const size_t off = static_cast<size_t>(c.addr - runStart);
            std::memcpy(runBytes.data() + off, c.bytes.data(),
                        c.bytes.size());
        }
    }
    flush();
    // Cap check: total materialized bytes across all runs.
    uint64_t totalBytes = 0;
    for (const auto& r : runs) {
        if (r.second.size() > kMaxImageBytes ||
            totalBytes > kMaxImageBytes - r.second.size()) {
            return Result<std::vector<std::pair<uint64_t, std::vector<uint8_t>>>>::
                failure("firmware image exceeds the " +
                        std::to_string(kMaxImageBytes) +
                        " byte segment limit");
        }
        totalBytes += r.second.size();
    }
    return Result<std::vector<std::pair<uint64_t, std::vector<uint8_t>>>>::
        success(std::move(runs));
}

// Builds segments/sections/imageBase from materialized runs. Shared by
// the IHex and S-Record loaders. `entry` is pushed only when nonzero.
void buildFirmwareImage(BinaryImage& img,
                        std::vector<std::pair<uint64_t, std::vector<uint8_t>>>&
                            runs,
                        uint64_t entry) {
    img.setArch(ArchId::RV32);
    uint64_t imageBase = 0;
    bool haveBase = false;
    const Perm segPerms = Perm::Read | Perm::Exec;
    for (size_t i = 0; i < runs.size(); ++i) {
        const auto& run = runs[i];
        ImageSegment seg;
        seg.vaddr = run.first;
        seg.memsz = run.second.size();
        seg.filesz = run.second.size();
        seg.perms = segPerms;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg, std::move(run.second));
        if (!haveBase || seg.vaddr < imageBase) {
            imageBase = seg.vaddr;
            haveBase = true;
        }
        ImageSection is;
        is.name = i == 0 ? ".text" : ".data" + std::to_string(i);
        is.addr = seg.vaddr;
        is.size = seg.memsz;
        is.perms = segPerms;
        is.fileBacked = true;
        is.fileOffset = 0;
        img.sections.push_back(std::move(is));
    }
    img.setImageBase(imageBase);
    if (entry != 0) img.entryPoints.push_back(entry);
}

Result<BinaryImage> parseIntelHex(const std::vector<uint8_t>& data) {
    const auto lines = splitLines(data);
    std::vector<DataChunk> chunks;
    uint64_t entry = 0;
    uint32_t upperBase = 0;   // IHex "upper" address: ext-seg<<4 or ext-lin<<16
    bool sawData = false;
    bool sawEof = false;

    for (size_t li = 0; li < lines.size(); ++li) {
        std::string line = lines[li];
        if (line.empty()) continue;
        const size_t lineNo = li + 1;
        auto fail = [&](const std::string& msg) {
            return Result<BinaryImage>::failure(
                "line " + std::to_string(lineNo) + ": " + msg);
        };
        // The Intel HEX spec ignores any characters preceding the ':'
        // on a record line (early paper-tape lead-in, vendor extensions).
        const size_t colon = line.find(':');
        if (colon == std::string::npos) {
            return fail("expected ':' record start");
        }
        auto recRes = decodeHexLine(line.substr(colon + 1));
        if (!recRes) return fail(recRes.error);
        const std::vector<uint8_t>& rec = recRes.value;
        // Layout: count(1) addr(2) type(1) data[count] checksum(1).
        if (rec.size() < 5) {
            return fail("record too short");
        }
        const size_t count = rec[0];
        if (rec.size() != count + 5) {
            return fail("byte count does not match record length");
        }
        // Checksum: sum of ALL bytes (count..checksum) == 0 mod 256.
        uint32_t sum = 0;
        for (uint8_t b : rec) sum += b;
        if ((sum & 0xff) != 0) {
            return fail("checksum mismatch");
        }
        const uint16_t addr = be16(rec.data() + 1);
        const uint8_t type = rec[3];
        const uint8_t* payload = rec.data() + 4;

        switch (type) {
            case 0x00: {  // data
                const uint64_t a =
                    static_cast<uint64_t>(upperBase) + addr;
                if (a + count > kMaxTextAddr) {
                    return fail("data address exceeds the 32-bit "
                                "address space");
                }
                if (count > 0) {
                    chunks.push_back(
                        {a, std::vector<uint8_t>(payload,
                                                 payload + count)});
                    sawData = true;
                }
                break;
            }
            case 0x01:  // EOF
                sawEof = true;
                break;
            case 0x02:  // extended segment address: bits 4-19
                if (count != 2) return fail("type 02 record needs 2 bytes");
                upperBase = static_cast<uint32_t>(be16(payload)) << 4;
                break;
            case 0x03: {  // start segment address (CS:IP)
                if (count != 4) return fail("type 03 record needs 4 bytes");
                // Payload: IP (2 bytes) then CS (2 bytes); entry =
                // (CS << 4) + IP on the 8086 segmentation model.
                const uint16_t ip = be16(payload);
                const uint16_t cs = be16(payload + 2);
                entry = (static_cast<uint64_t>(cs & 0x0fff) << 4) |
                        (ip & 0xffff);
                break;
            }
            case 0x04:  // extended linear address: bits 16-31
                if (count != 2) return fail("type 04 record needs 2 bytes");
                upperBase = static_cast<uint32_t>(be16(payload)) << 16;
                break;
            case 0x05:  // start linear address (32-bit)
                if (count != 4) return fail("type 05 record needs 4 bytes");
                entry = be32(payload);
                break;
            default:
                return fail("unsupported record type 0x" +
                            std::to_string(type));
        }
    }
    if (!sawData) {
        return Result<BinaryImage>::failure(
            "Intel HEX file contains no data records");
    }
    (void)sawEof;  // EOF is conventional but not required by all writers.

    auto runsRes = materializeRuns(chunks);
    if (!runsRes) return Result<BinaryImage>::failure(runsRes.error);
    BinaryImage img;
    buildFirmwareImage(img, runsRes.value, entry);
    return Result<BinaryImage>::success(std::move(img));
}

Result<BinaryImage> parseSRecord(const std::vector<uint8_t>& data) {
    const auto lines = splitLines(data);
    std::vector<DataChunk> chunks;
    uint64_t entry = 0;
    bool sawData = false;

    for (size_t li = 0; li < lines.size(); ++li) {
        std::string line = lines[li];
        size_t start = 0;
        while (start < line.size() && isSpace(line[start])) ++start;
        line = line.substr(start);
        if (line.empty()) continue;
        const size_t lineNo = li + 1;
        auto fail = [&](const std::string& msg) {
            return Result<BinaryImage>::failure(
                "line " + std::to_string(lineNo) + ": " + msg);
        };
        if (line.size() < 2 || line[0] != 'S' ||
            hexVal(line[1]) < 0) {
            return fail("expected 'S' record start");
        }
        const char typeCh = line[1];
        // Strip the 'S'+type prefix, hex-decode the rest.
        auto recRes = decodeHexLine(line.substr(2));
        if (!recRes) return fail(recRes.error);
        const std::vector<uint8_t>& rec = recRes.value;
        // Layout: count(1) then `count` bytes = addr + data + checksum.
        // (Motorola count excludes the count byte itself but includes the
        // checksum byte.)
        if (rec.empty()) return fail("record too short");
        const size_t count = rec[0];
        if (count == 0) return fail("empty record (count 0)");
        if (rec.size() != count + 1) {
            return fail("byte count does not match record length");
        }
        // Checksum: sum of count + addr + data + checksum == 0 mod 256.
        uint32_t sum = 0;
        for (uint8_t b : rec) sum += b;
        if ((sum & 0xff) != 0) {
            return fail("checksum mismatch");
        }
        // rec[1..count] = addr + data + checksum; last is the checksum.
        const size_t payloadLen = count - 1;  // addr + data bytes
        const uint8_t* payload = rec.data() + 1;

        auto readAddr = [&](size_t nbytes) -> uint64_t {
            uint64_t a = 0;
            for (size_t i = 0; i < nbytes; ++i)
                a = (a << 8) | payload[i];
            return a;
        };

        switch (typeCh) {
            case '0':  // header: 2-byte addr field, contents ignored
            case '4':  // symbol record: ignored
            case '5':  // record count: contents ignored
            case '6':  // symbol record: ignored
                break;
            case '1':  // data, 16-bit address
            case '2':  // data, 24-bit address
            case '3': {  // data, 32-bit address
                const size_t addrLen =
                    typeCh == '1' ? 2 : typeCh == '2' ? 3 : 4;
                if (payloadLen < addrLen) {
                    return fail("data record shorter than its address");
                }
                const uint64_t a = readAddr(addrLen);
                const size_t dataLen = payloadLen - addrLen;
                const uint8_t* bytes = payload + addrLen;
                if (dataLen > 0) {
                    if (a + dataLen > kMaxTextAddr) {
                        return fail("data address exceeds the 32-bit "
                                    "address space");
                    }
                    chunks.push_back({a, std::vector<uint8_t>(
                                             bytes, bytes + dataLen)});
                    sawData = true;
                }
                break;
            }
            case '7':  // entry point
            case '8': {  // entry point
                // S7/S8 carry a bare address (3 or 4 bytes observed in the
                // wild for S7; S8 is 4). Accept either width.
                if (payloadLen != 3 && payloadLen != 4) {
                    return fail("entry record has unexpected length");
                }
                entry = readAddr(payloadLen);
                break;
            }
            case '9': {  // entry point + record count
                // Standard S9: 4-byte entry + 2-byte count. Accept a bare
                // 4-byte address too (lenient producers).
                if (payloadLen != 4 && payloadLen != 6) {
                    return fail("S9 record has unexpected length");
                }
                entry = readAddr(4);
                break;
            }
            default:
                return fail(std::string("unsupported record type 'S") +
                            typeCh + "'");
        }
    }
    if (!sawData) {
        return Result<BinaryImage>::failure(
            "S-Record file contains no data records");
    }

    auto runsRes = materializeRuns(chunks);
    if (!runsRes) return Result<BinaryImage>::failure(runsRes.error);
    BinaryImage img;
    buildFirmwareImage(img, runsRes.value, entry);
    return Result<BinaryImage>::success(std::move(img));
}

}  // namespace

Result<BinaryImage> BinaryImage::loadIntelHex(const std::string& path) {
    auto dataRes = readFile(path);
    if (!dataRes) {
        return Result<BinaryImage>::failure(dataRes.error);
    }
    try {
        auto res = parseIntelHex(dataRes.value);
        if (res) {
            res->setSourceFormat("ihex");
            res->setSourceBytes(std::move(dataRes.value));
        }
        return res;
    } catch (const std::bad_alloc&) {
        return Result<BinaryImage>::failure(
            "out of memory while loading Intel HEX image");
    } catch (...) {
        return Result<BinaryImage>::failure(
            "internal error while parsing Intel HEX image");
    }
}

Result<BinaryImage> BinaryImage::loadSRecord(const std::string& path) {
    auto dataRes = readFile(path);
    if (!dataRes) {
        return Result<BinaryImage>::failure(dataRes.error);
    }
    try {
        auto res = parseSRecord(dataRes.value);
        if (res) {
            res->setSourceFormat("srec");
            res->setSourceBytes(std::move(dataRes.value));
        }
        return res;
    } catch (const std::bad_alloc&) {
        return Result<BinaryImage>::failure(
            "out of memory while loading S-Record image");
    } catch (...) {
        return Result<BinaryImage>::failure(
            "internal error while parsing S-Record image");
    }
}

Result<BinaryImage> BinaryImage::loadRawImage(
    const std::string& path, const RawImageOptions& opts) {
    auto dataRes = readFile(path);
    if (!dataRes) {
        return Result<BinaryImage>::failure(dataRes.error);
    }
    std::vector<uint8_t> bytes = std::move(dataRes.value);
    const uint64_t size = bytes.size();

    // Big-endian option: reverse each aligned 32-bit word so the stored
    // image reads as little-endian words via view()/readU32. A trailing
    // partial word (1-3 bytes) is copied verbatim — it cannot form a
    // 32-bit word.
    if (opts.endian == ImageEndian::Big) {
        const size_t words = bytes.size() / 4;
        for (size_t i = 0; i < words; ++i) {
            uint8_t* p = bytes.data() + i * 4;
            std::swap(p[0], p[3]);
            std::swap(p[1], p[2]);
        }
    }

    // Overflow-safe extent check: base + size must not wrap u64, and the
    // materialized span must fit the segment model.
    if (size > kMaxImageBytes ||
        opts.base > std::numeric_limits<uint64_t>::max() - size) {
        return Result<BinaryImage>::failure(
            "raw image exceeds addressable/segment limits");
    }

    BinaryImage img;
    img.setArch(opts.arch);
    img.setImageBase(opts.base);
    img.entryPoints.push_back(opts.entry.value_or(opts.base));
    img.setSourceFormat("raw");
    img.setSourceBytes(bytes);  // copy: `bytes` moves into the segment

    ImageSegment seg;
    seg.vaddr = opts.base;
    seg.memsz = size;
    seg.filesz = size;
    // R+X mirrors ElfFile::loadRaw's .text (ALLOC|EXECINSTR -> Read|Exec).
    seg.perms = Perm::Read | Perm::Exec;
    seg.space = AddrSpace::Ram;
    img.addSegment(seg, std::move(bytes));

    ImageSection is;
    is.name = ".text";
    is.addr = opts.base;
    is.size = size;
    is.perms = seg.perms;
    is.fileBacked = true;
    is.fileOffset = 0;
    img.sections.push_back(std::move(is));

    return Result<BinaryImage>::success(std::move(img));
}

}  // namespace dc
