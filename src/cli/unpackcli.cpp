// --unpack CLI: bounded emulation of a caller-chosen entry under the
// instruction engines (dc/unpack.hpp). Prints a stderr report; the
// optional --unpack-dump region snapshot goes to --unpack-out as raw
// bytes or, absent that, a capped hex dump on stderr. stdout stays
// clean for --json/--output consumers.

#include "cli_internal.hpp"

#include "dc/unpack.hpp"

#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

namespace dc {
namespace clidetail {
namespace {

const char* stopName(UnpackStop s) {
    switch (s) {
        case UnpackStop::Returned: return "returned";
        case UnpackStop::FuelExhausted: return "fuel-exhausted";
        case UnpackStop::UnmappedMemory: return "unmapped-memory";
        case UnpackStop::DecodeError: return "decode-error";
        case UnpackStop::UnsupportedInsn: return "unsupported-insn";
        case UnpackStop::Syscall: return "syscall";
        case UnpackStop::UnsupportedArch: return "unsupported-arch";
        case UnpackStop::NoEntry: return "no-entry";
    }
    return "?";
}

// Parse "0x<hex>" or decimal; returns false on junk/overflow.
bool parseAddr(const std::string& s, Addr& out) {
    if (s.empty()) return false;
    errno = 0;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(s.c_str(), &end, 0);
    if (errno != 0 || end == s.c_str() || *end != '\0') return false;
    out = static_cast<Addr>(v);
    return true;
}

// Parse "ADDR:SIZE" (both hex/dec via strtoull base 0). SIZE may carry
// a K/M suffix? Keep it simple: plain integer only.
bool parseAddrSize(const std::string& s, Addr& addr, size_t& size) {
    const size_t colon = s.find(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= s.size())
        return false;
    Addr a = 0;
    if (!parseAddr(s.substr(0, colon), a)) return false;
    errno = 0;
    char* end = nullptr;
    const unsigned long long n =
        std::strtoull(s.c_str() + colon + 1, &end, 0);
    if (errno != 0 || end == s.c_str() + colon + 1 || *end != '\0' ||
        n == 0 || n > (64ull << 20))
        return false;
    addr = a;
    size = static_cast<size_t>(n);
    return true;
}

std::string hexByte(uint8_t b) {
    char buf[4];
    std::snprintf(buf, sizeof(buf), "%02x", b);
    return buf;
}

}  // namespace

int runUnpackCli(const CliOptions& opt, const ProgramView& view) {
    Addr entry = 0;
    if (!parseAddr(opt.unpackEntry, entry)) {
        std::cerr << "error: --unpack expects an address (0x<hex> or dec), "
                  << "got '" << opt.unpackEntry << "'\n";
        return 1;
    }

    UnpackOptions uopt;
    uopt.entry = entry;
    if (!opt.unpackMaxSteps.empty()) {
        errno = 0;
        char* end = nullptr;
        const unsigned long long n =
            std::strtoull(opt.unpackMaxSteps.c_str(), &end, 0);
        if (errno != 0 || end == opt.unpackMaxSteps.c_str() ||
            *end != '\0' || n == 0) {
            std::cerr << "error: --unpack-max-steps expects a positive "
                      << "integer\n";
            return 1;
        }
        uopt.maxSteps = n;
    }
    if (!opt.unpackDump.empty()) {
        if (!parseAddrSize(opt.unpackDump, uopt.dumpAddr, uopt.dumpSize)) {
            std::cerr << "error: --unpack-dump expects ADDR:SIZE "
                      << "(e.g. 0x8000:0x1000)\n";
            return 1;
        }
        uopt.hasDumpRegion = true;
    }

    const UnpackResult r = unpackEmulate(view, uopt);
    if (!r.ok && r.stop == UnpackStop::UnsupportedArch) {
        std::cerr << "unpack: arch " << archTag(view.arch())
                  << " has no emulation backend\n";
        return 1;
    }
    if (!r.ok && r.stop == UnpackStop::NoEntry) {
        std::cerr << "unpack: no entry resolved\n";
        return 1;
    }

    char pcbuf[24];
    std::snprintf(pcbuf, sizeof(pcbuf), "0x%llx",
                  static_cast<unsigned long long>(r.pc));
    std::fprintf(stderr,
                 "unpack: entry=0x%llx arch=%s stop=%s steps=%" PRIu64
                 " pc=%s secs=%zu/%zu stack=%s\n",
                 static_cast<unsigned long long>(entry),
                 archTag(view.arch()).c_str(), stopName(r.stop), r.steps,
                 pcbuf,
                 r.sectionsMapped, r.sectionsMapped + r.sectionsSkipped,
                 r.stackMapped ? "yes" : "no");
    if (!r.detail.empty())
        std::fprintf(stderr, "unpack: detail: %s\n", r.detail.c_str());
    std::fprintf(stderr, "unpack: writes: %zu interval(s), %" PRIu64
                 " bytes covered", r.writes.size(),
                 r.writeBytesCovered);
    if (r.writesTruncated || r.writesDropped)
        std::fprintf(stderr, " (truncated, %" PRIu64 " dropped)",
                     r.writesDropped);
    std::fprintf(stderr, "\n");

    if (uopt.hasDumpRegion) {
        if (!opt.unpackOut.empty()) {
            std::ofstream f(opt.unpackOut,
                            std::ios::binary | std::ios::trunc);
            if (!f) {
                std::cerr << "error: cannot write " << opt.unpackOut << "\n";
                return 1;
            }
            f.write(reinterpret_cast<const char*>(r.dump.data()),
                    static_cast<std::streamsize>(r.dump.size()));
            if (!f) {
                std::cerr << "error: write failed: " << opt.unpackOut
                          << "\n";
                return 1;
            }
            std::fprintf(stderr, "unpack: dump 0x%llx+%zu -> %s (%zu bytes)\n",
                         static_cast<unsigned long long>(uopt.dumpAddr),
                         uopt.dumpSize, opt.unpackOut.c_str(),
                         r.dumpBytes);
        } else {
            // Capped hex dump on stderr: first 256 bytes, 16/line.
            const size_t shown = r.dump.size() < 256 ? r.dump.size() : 256;
            std::fprintf(stderr, "unpack: dump 0x%llx (%zu bytes)%s:\n",
                         static_cast<unsigned long long>(uopt.dumpAddr),
                         r.dumpBytes,
                         r.dump.size() > shown ? " (first 256 shown)" : "");
            for (size_t i = 0; i < shown; i += 16) {
                std::fprintf(stderr, "  %04zx  ", i);
                for (size_t j = i; j < i + 16 && j < shown; ++j)
                    std::fprintf(stderr, "%s ",
                                 hexByte(r.dump[j]).c_str());
                std::fprintf(stderr, "\n");
            }
        }
    }
    return r.ok ? 0 : 1;
}

}  // namespace clidetail
}  // namespace dc
