#include "cli/cli_internal.hpp"

#include "dc/arm64_interp.hpp"
#include "dc/gdbtcp.hpp"
#include "dc/image.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/x64_interp.hpp"


namespace dc {
namespace clidetail {

namespace {

// Maps every materialized segment of `img` into `emu` (Arm64Emu/X64Emu
// share the map(base, data, size) shape). Mirrors imagepipe.cpp's
// mapImageSegmentsForEmu — duplicated here because that helper lives in
// imagepipe.cpp's anonymous namespace; the caps match
// Emulator::create's (64 MiB/region, 512 MiB total).
template <typename Emu>
bool gdbMapImageSegments(const dc::BinaryImage& img, Emu& emu) {
    uint64_t totalBytes = 0;
    constexpr uint64_t kMaxRegionBytes = 64ull << 20;
    constexpr uint64_t kMaxTotalBytes = 512ull << 20;
    for (const auto& seg : img.segments) {
        if (seg.memsz == 0) continue;
        if (seg.memsz > kMaxRegionBytes ||
            totalBytes + seg.memsz > kMaxTotalBytes)
            continue;
        auto bytes = img.view(seg.vaddr, static_cast<size_t>(seg.memsz));
        if (!bytes) return false;
        if (!emu.map(seg.vaddr, bytes->data(), bytes->size())) return false;
        totalBytes += seg.memsz;
    }
    return true;
}

// Maps a private 1 MiB stack (mirrors imagepipe.cpp's
// mapEmuStackRegion): mapStack() rejects overlaps, so walk candidate
// bases high-to-low until one sticks.
template <typename Emu>
bool gdbMapEmuStack(Emu& emu) {
    static constexpr dc::Addr kBases[] = {
        0x7f000000, 0x60000000, 0x50000000, 0x40000000, 0x30000000,
        0x20000000, 0x10000000, 0x08000000};
    for (const dc::Addr base : kBases) {
        if (emu.mapStack(base, 0x100000)) return true;
    }
    return false;
}

}  // namespace

// --gdb PORT mode: prime a GdbEmu-backed engine at the resolved target,
// then serve GDB RSP over a loopback TCP socket until the client
// detaches or dies. Two input paths:
//
//   * ELF32 (default): the normal context builder (--raw/--load/
//     --rename/stripped discovery behave exactly like --emulate), an
//     RV32 dc::Emulator, Rv32GdbEmu.
//   * --image: the generic BinaryImage loader; arch dispatch picks
//     Arm64Emu+Arm64GdbEmu (AArch64), X64Emu+X64GdbEmu (x86-64),
//     Rv64Emu+Rv64GdbEmu (RV64), or a side ElfFile->Emulator for RV32
//     ELF/raw inputs (same as runImageEmulate). Other arches have no
//     engine and fail cleanly.
//
// Target resolution: a numeric --emulate/--func operand is used
// verbatim; on the ELF32 path a name goes through resolveFunction,
// on --image only numeric operands or the image entry point are
// supported (name resolution needs the full ProgramView pipeline).
// With neither flag the entry point is used. Runs in place of
// runCliParsed — decompile-only flags are ignored.
int runGdbCli(CliOptions& opt, uint32_t port) {
    if (opt.path.empty()) {
        std::cerr << "error: --gdb requires an input file\n";
        return 2;
    }

    // Target: --emulate's operand wins (it also owns emuArgs via
    // collectEmuArgs), then --func, then the image entry point.
    const std::string target =
        !opt.emulateWanted.empty() ? opt.emulateWanted
        : opt.funcSet && !opt.wanted.empty() ? opt.wanted
                                             : std::string();

    // Engines + adapter owned for the session; exactly one branch
    // below fills them. gdbEmu borrows the engine.
    std::unique_ptr<dc::Emulator> rvEmu;
    std::unique_ptr<dc::Arm64Emu> a64Emu;
    std::unique_ptr<dc::X64Emu> x64Emu;
    std::unique_ptr<dc::Rv64Emu> rv64Emu;
    std::unique_ptr<dc::GdbEmu> gdbEmu;
    dc::Addr entry = 0;

    if (shouldUseImageEmuPath(opt)) {
        // ---- --image (or auto-detected ELF64 / non-RV32 --raw --arch):
        // generic BinaryImage load (same chain as runImagePipeline's load
        // step) ----
        dc::Result<dc::BinaryImage> imgRes;
        if (opt.rawBase) {
            dc::RawImageOptions rawOpts;
            rawOpts.base = *opt.rawBase;
            if (opt.archHint) rawOpts.arch = *opt.archHint;
            imgRes = dc::BinaryImage::loadRawImage(opt.path, rawOpts);
        } else {
            imgRes = dc::BinaryImage::load(opt.path);
        }
        if (!imgRes) {
            std::cerr << "error: " << imgRes.error << "\n";
            return 1;
        }
        dc::BinaryImage img = std::move(imgRes.value);

        if (!target.empty()) {
            if (dc::Addr numeric = 0; parseAddress(target, numeric)) {
                entry = numeric;
            } else {
                std::cerr << "error: --gdb --image: only numeric targets "
                             "(or the image entry point) are supported\n";
                return 2;
            }
        } else {
            entry = img.entry();
        }

        switch (img.arch()) {
        case dc::ArchId::AARCH64: {
            a64Emu = std::make_unique<dc::Arm64Emu>();
            if (!gdbMapImageSegments(img, *a64Emu) ||
                !gdbMapEmuStack(*a64Emu)) {
                std::cerr << "error: --gdb: failed to map image memory\n";
                return 1;
            }
            gdbEmu = std::make_unique<dc::Arm64GdbEmu>(*a64Emu);
            break;
        }
        case dc::ArchId::X64: {
            x64Emu = std::make_unique<dc::X64Emu>();
            if (!gdbMapImageSegments(img, *x64Emu) ||
                !gdbMapEmuStack(*x64Emu)) {
                std::cerr << "error: --gdb: failed to map image memory\n";
                return 1;
            }
            gdbEmu = std::make_unique<dc::X64GdbEmu>(*x64Emu);
            break;
        }
        case dc::ArchId::RV64: {
            rv64Emu = std::make_unique<dc::Rv64Emu>();
            if (!gdbMapImageSegments(img, *rv64Emu) ||
                !gdbMapEmuStack(*rv64Emu)) {
                std::cerr << "error: --gdb: failed to map image memory\n";
                return 1;
            }
            gdbEmu = std::make_unique<dc::Rv64GdbEmu>(*rv64Emu);
            break;
        }
        case dc::ArchId::RV32: {
            // RV32 --image: the GDB stub's RV32 engine is the ELF32
            // Emulator, so reload through ElfFile exactly like
            // runImageEmulate does (ELF32 via --image, or --raw flat
            // binaries; IHex/S-Record report RV32 too but fail to load).
            dc::Result<dc::ElfFile> elfRes =
                opt.rawBase ? dc::ElfFile::loadRaw(opt.path, *opt.rawBase)
                            : dc::ElfFile::load(opt.path);
            if (!elfRes) {
                std::cerr << "error: --gdb: " << elfRes.error << "\n";
                return 1;
            }
            auto emu = dc::Emulator::create(elfRes.value);
            if (!emu) {
                std::cerr << "error: " << emu.error << "\n";
                return 1;
            }
            rvEmu = std::make_unique<dc::Emulator>(std::move(emu.value));
            gdbEmu = std::make_unique<dc::Rv32GdbEmu>(*rvEmu);
            break;
        }
        default:
            std::cerr << "error: --gdb --image: no GDB stub support for "
                         "arch "
                      << static_cast<int>(img.arch()) << " (AArch64, "
                         "x86-64, RV64, and RV32 are supported)\n";
            return 2;
        }
    } else {
        // ---- ELF32 path: unchanged RV32 flow ----
        PipelineContext ctx;
        const int rc = buildContext(opt, ctx);
        if (rc != 0) return rc;
        if (!ctx.elf) {
            std::cerr << "error: --gdb: failed to load '" << opt.path
                      << "'\n";
            return 1;
        }

        if (!target.empty()) {
            if (dc::Addr numeric = 0; parseAddress(target, numeric)) {
                entry = numeric;
            } else {
                int code = 0;
                const dc::ElfSymbol* sym =
                    resolveFunction(ctx.functions, *ctx.elf, target, code);
                if (!sym) return code;
                entry = sym->value;
            }
        } else {
            entry = ctx.elf->entry();
        }

        auto emu = dc::Emulator::create(*ctx.elf);
        if (!emu) {
            std::cerr << "error: " << emu.error << "\n";
            return 1;
        }
        rvEmu = std::make_unique<dc::Emulator>(std::move(emu.value));
        gdbEmu = std::make_unique<dc::Rv32GdbEmu>(*rvEmu);
    }

    dc::GdbTcpListener listener;
    std::string err;
    if (!listener.listen(static_cast<uint16_t>(port), err)) {
        std::cerr << "error: gdb: " << err << "\n";
        return 1;
    }
    std::fprintf(stderr, "gdb: listening on 127.0.0.1:%u\n",
                 static_cast<unsigned>(listener.port()));

    auto conn = listener.accept(err);
    if (!conn) {
        std::cerr << "error: gdb: " << err << "\n";
        return 1;
    }
    dc::GdbRspServer server(*conn, *gdbEmu);
    // Third arg: the input path is served to GDB over
    // qXfer:exec-file:read so `info files`/solib bookkeeping see a real
    // exec-file instead of an anonymous stub target. emuArgs are
    // full-width Addr values — the adapters prime the arch's argument
    // registers (a0..a7 / x0..x7 / SysV rdi..) from them.
    return server.serve(entry, opt.emuArgs, opt.path);
}

}  // namespace clidetail
}  // namespace dc

using namespace dc::clidetail;

int main(int argc, char** argv) {
    // --gdb PORT is peeled off here rather than inside parseCliArgs:
    // CliOptions (cli_internal.hpp) has no gdb field and runCliParsed
    // (pipeline.cpp) owns the decompile dispatch, so the flag is
    // stripped from argv up front and handled by runGdbCli below.
    // Supports "--gdb PORT" and "--gdb=PORT".
    uint32_t gdbPort = 0;
    bool gdbMode = false;
    {
        std::vector<std::string> kept;
        kept.reserve(static_cast<size_t>(argc));
        kept.emplace_back(argv[0]);
        for (int i = 1; i < argc; ++i) {
            const std::string a = argv[i];
            std::string portText;
            bool isGdb = false;
            if (a == "--gdb") {
                if (i + 1 >= argc) {
                    std::cerr << "error: --gdb requires a port\n";
                    return 2;
                }
                portText = argv[++i];
                isGdb = true;
            } else if (a.rfind("--gdb=", 0) == 0) {
                portText = a.substr(6);
                isGdb = true;
            }
            if (isGdb) {
                if (gdbMode) {
                    std::cerr << "error: --gdb given more than once\n";
                    return 2;
                }
                dc::Addr p = 0;
                if (portText.empty() || !parseAddress(portText, p) ||
                    p > 65535) {
                    std::cerr << "error: --gdb requires a port (0-65535)\n";
                    return 2;
                }
                gdbPort = static_cast<uint32_t>(p);
                gdbMode = true;
                continue;
            }
            kept.push_back(a);
        }
        if (gdbMode) {
            std::vector<char*> pargv;
            pargv.reserve(kept.size());
            for (std::string& s : kept) pargv.push_back(s.data());
            CliOptions opt;
            int parseCode = 0;
            if (!parseCliArgs(static_cast<int>(pargv.size()), pargv.data(),
                              opt, parseCode))
                return parseCode;
            if (opt.mcpMode || opt.rpcMode || !opt.sarifPath.empty() ||
                !opt.sarifInOps.empty() || !opt.sarifOutOps.empty()) {
                std::cerr << "error: --gdb cannot be combined with "
                             "--mcp/--rpc/--sarif/--sarif-in/--sarif-out\n";
                return 2;
            }
            return runGdbCli(opt, gdbPort);
        }
    }

    CliOptions opt;
    int parseCode = 0;
    if (!parseCliArgs(argc, argv, opt, parseCode)) return parseCode;

    // --mcp: JSON-RPC 2.0 server on stdin/stdout. Takes over before any
    // pipeline work; the positional path (optional), --raw base, --image,
    // --arch/--arch-id, and the image backend-selection flags become the
    // default tool-call target. Other decompile flags are ignored.
    // Tool calls run in-process through runCliInProcess, which reuses a
    // cached PipelineContext across calls; it falls back to spawning a
    // child CLI whenever in-process execution is unavailable.
    if (opt.mcpMode) {
        auto cache = std::make_shared<CliSessionCache>();
        dc::McpTargetDefaults targetDefaults;
        targetDefaults.image = opt.imageMode;
        targetDefaults.arch = opt.archHint;
        const auto appendImageArg = [&targetDefaults](
                const char* flag, const std::string& value) {
            targetDefaults.imageArgs.push_back(flag);
            targetDefaults.imageArgs.push_back(value);
        };
        if (!opt.sleighPath.empty()) appendImageArg("--sleigh", opt.sleighPath);
        if (!opt.sleighCspecPath.empty())
            appendImageArg("--sleigh-cspec", opt.sleighCspecPath);
        if (!opt.sleighVariant.empty())
            appendImageArg("--sleigh-variant", opt.sleighVariant);
        for (const std::string& plugin : opt.pluginPaths)
            appendImageArg("--plugin", plugin);
        return dc::runMcpServer(
            dc::currentExePath(), argv[0], opt.path, opt.rawBase,
            [cache](const std::vector<std::string>& a) {
                return runCliInProcess(*cache, a);
            }, targetDefaults);
    }

    // --rpc: VS Code extension daemon — newline-delimited JSON on
    // stdin/stdout. Takes over before any pipeline work; the optional
    // positional path becomes the default binary for calls that omit
    // params.elf, and --raw applies to every session.
    if (opt.rpcMode) {
        return runRpcServer(opt);
    }

    return runCliParsed(opt, nullptr);
}
