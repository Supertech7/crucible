// GDB Remote Serial Protocol (RSP) server — see include/dc/gdbrsp.hpp
// for the protocol scope, register-width assumptions, and documented
// limitations. Single-threaded, all-stop mode over an abstract
// GdbTransport byte stream.
//
// Packet framing recap (implemented in readPacket/sendPacket):
//   host->stub : $<payload>#<2 hex csum>   stub->host : same, plus
//   '+'/'-' ack/nak flow control in both directions, bare '?' (status
//   request), '!' (extended mode -> OK), Ctrl-C 0x03 (interrupt ->
//   stop reply). Payloads may use `*c n` run-length encoding and `}`
//   (0x7d) escapes — both are decoded after checksum verification.
//   Our replies are always sent uncompressed; generated payloads never
//   contain '$', '#', '}', or '*'.

#include "dc/gdbrsp.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <deque>
#include <condition_variable>
#include <memory>
#include <mutex>

namespace dc {
namespace {

// ---- small helpers ---------------------------------------------------------

bool isHex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}
int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
std::string hexLower(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%llx",
                  static_cast<unsigned long long>(v));
    return buf;
}
// Parses a hex number starting at pos; advances `end` past it.
bool parseHex(const std::string& s, size_t pos, size_t& end,
              uint64_t& out, size_t maxDigits = 16) {
    size_t i = pos;
    uint64_t v = 0;
    size_t n = 0;
    while (i < s.size() && n < maxDigits && isHex(s[i])) {
        v = (v << 4) | static_cast<uint64_t>(hexVal(s[i]));
        ++i;
        ++n;
    }
    if (n == 0) return false;
    out = v;
    end = i;
    return true;
}
// "addr,len" with addr/len in hex, both fields required, nothing after.
bool parseAddrLen(const std::string& s, Addr& addr, uint64_t& len) {
    size_t end = 0;
    if (!parseHex(s, 0, end, addr)) return false;
    if (end >= s.size() || s[end] != ',') return false;
    size_t end2 = end + 1;
    if (!parseHex(s, end + 1, end2, len)) return false;
    return end2 == s.size();
}

// ---- target description -----------------------------------------------------

// Minimal RV32 target description served over qXfer:features:read.
// The org.gnu.gdb.riscv.cpu feature is the required one (GDB manual,
// "RISC-V Features"): registers x0..x31 + pc in the g/G/p/P wire order
// (ABI names; position n < 32 is xN, pc is regnum 32). No FPU/CSR/
// vector features — the emulator does not expose them.
const char kTargetXml[] =
    "<?xml version=\"1.0\"?>"
    "<!DOCTYPE target SYSTEM \"gdb-target.dtd\">"
    "<target version=\"1.0\">"
    "<architecture>riscv:rv32</architecture>"
    "<feature name=\"org.gnu.gdb.riscv.cpu\">"
    "<reg name=\"zero\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"ra\" bitsize=\"32\" type=\"code_ptr\"/>"
    "<reg name=\"sp\" bitsize=\"32\" type=\"data_ptr\"/>"
    "<reg name=\"gp\" bitsize=\"32\" type=\"data_ptr\"/>"
    "<reg name=\"tp\" bitsize=\"32\" type=\"data_ptr\"/>"
    "<reg name=\"t0\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"t1\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"t2\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"fp\" bitsize=\"32\" type=\"data_ptr\"/>"
    "<reg name=\"s1\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"a0\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"a1\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"a2\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"a3\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"a4\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"a5\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"a6\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"a7\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s2\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s3\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s4\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s5\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s6\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s7\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s8\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s9\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s10\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"s11\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"t3\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"t4\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"t5\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"t6\" bitsize=\"32\" type=\"int\"/>"
    "<reg name=\"pc\" bitsize=\"32\" type=\"code_ptr\"/>"
    "</feature></target>";

// Single-threaded thread list for qXfer:threads:read.
const char kThreadsXml[] =
    "<threads><thread id=\"1\"/></threads>";

// ---- in-memory pipe transport ----------------------------------------------

struct PipeState {
    std::mutex mu;
    std::condition_variable cv[2];
    std::deque<uint8_t> buf[2];
    bool closed[2] = {false, false};
};

class PipeEnd : public GdbTransport {
public:
    PipeEnd(std::shared_ptr<PipeState> st, int idx)
        : st_(std::move(st)), idx_(idx) {}
    bool read(uint8_t* buf, size_t n) override {
        std::unique_lock<std::mutex> lk(st_->mu);
        auto& q = st_->buf[idx_];
        // buf[idx_] is fed by the peer end (1-idx_); EOF is signaled by
        // the peer's closed flag.
        st_->cv[idx_].wait(lk, [&] {
            return !q.empty() || st_->closed[1 - idx_];
        });
        size_t got = 0;
        while (got < n && !q.empty()) {
            buf[got++] = q.front();
            q.pop_front();
        }
        if (got < n) return false;  // peer closed mid-read
        return true;
    }
    bool write(const uint8_t* buf, size_t n) override {
        {
            std::lock_guard<std::mutex> lk(st_->mu);
            if (st_->closed[1 - idx_]) return false;
            auto& q = st_->buf[1 - idx_];
            q.insert(q.end(), buf, buf + n);
        }
        st_->cv[1 - idx_].notify_all();
        return true;
    }
    ~PipeEnd() override {
        {
            std::lock_guard<std::mutex> lk(st_->mu);
            st_->closed[idx_] = true;
        }
        st_->cv[1 - idx_].notify_all();
    }
private:
    std::shared_ptr<PipeState> st_;
    int idx_;
};

}  // namespace

GdbPipe GdbPipe::create() {
    auto st = std::make_shared<PipeState>();
    return GdbPipe{std::make_unique<PipeEnd>(st, 0),
                   std::make_unique<PipeEnd>(st, 1)};
}

// ---------------------------------------------------------------------------
// GdbRspServer
// ---------------------------------------------------------------------------

GdbRspServer::GdbRspServer(GdbTransport& io, Emulator& emu)
    : io_(io), emu_(emu) {}

void GdbRspServer::reset(Addr entry, const std::vector<uint32_t>& args) {
    emu_.reset(entry, args);
    lastEntry_ = entry;
    lastArgs_ = args;
    started_ = true;
    lastStop_ = GdbStopReason::Entry;
    haveWatchHit_ = false;
    killed_ = false;
    detached_ = false;
    // Breakpoints and watchpoint specs intentionally survive reset —
    // they are host configuration, not machine state.
    if (reverseOn_) ensureTrace();  // reset() dropped the trace
}

bool GdbRspServer::hasBreakpoint(Addr addr) const {
    return std::find(breakpoints_.begin(), breakpoints_.end(), addr) !=
           breakpoints_.end();
}

bool GdbRspServer::bpHit(Addr pc) const { return hasBreakpoint(pc); }

void GdbRspServer::syncWatchpoints() {
    // Emulator has no per-watchpoint removal, so any change rebuilds
    // the whole set. Watch hits already recorded stay in the FIFO —
    // runTarget() clears it before each run anyway.
    emu_.clearWatchpoints();
    for (const auto& w : watchSpecs_)
        emu_.addWatchpoint(w.addr, w.size, w.kind);
}

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

uint8_t GdbRspServer::payloadChecksum(const std::string& raw) {
    uint32_t sum = 0;
    for (const unsigned char c : raw) sum += c;
    return static_cast<uint8_t>(sum & 0xff);
}

std::string GdbRspServer::decodePayload(const std::string& raw) {
    // Single pass: `}` escapes and `*` RLE markers are recognized only
    // in unescaped position, so an escaped '}' or '*' can't be
    // misinterpreted. RLE expands `*c n` to c repeated n+1 times.
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size();) {
        const char c = raw[i];
        if (c == '}' && i + 1 < raw.size()) {
            out += static_cast<char>(raw[i + 1] ^ 0x20);
            i += 2;
        } else if (c == '*' && i + 2 < raw.size()) {
            const char ch = raw[i + 1];
            const unsigned count = static_cast<unsigned char>(raw[i + 2]);
            out.append(count + 1, ch);
            i += 3;
        } else {
            out += c;
            ++i;
        }
    }
    return out;
}

void GdbRspServer::sendPacket(const std::string& payload) {
    // Replies are plain (no RLE): all binary fields are hex-encoded and
    // payloads never contain '$', '#', '}', or '*'.
    char sumBuf[3];
    const uint8_t sum = payloadChecksum(payload);
    sumBuf[0] = "0123456789abcdef"[sum >> 4];
    sumBuf[1] = "0123456789abcdef"[sum & 15];
    sumBuf[2] = '\0';

    std::string frame;
    frame.reserve(payload.size() + 5);
    frame += '$';
    frame += payload;
    frame += '#';
    frame += sumBuf;
    lastTx_ = payload;
    io_.write(reinterpret_cast<const uint8_t*>(frame.data()), frame.size());
}

// Reads until one complete, checksum-valid packet arrives. ACKs for
// our packets ('+'), NAKs ('-' -> resend lastTx_), bare '?'/'!'/Ctrl-C
// escapes, and noise bytes are all handled inline; only the decoded
// payload is returned. Returns false on transport EOF/fatal error.
bool GdbRspServer::readPacket(std::string& payload) {
    uint8_t b = 0;
    for (;;) {
        // ---- wait for a packet start (or an escape) ----
        bool gotDollar = false;
        for (;;) {
            if (!io_.read(&b, 1)) return false;
            switch (b) {
                case '+':
                    continue;  // ACK for a packet we sent
                case '-':
                    if (!lastTx_.empty()) sendPacket(lastTx_);
                    continue;
                case '?':
                    sendPacket(stopReply());
                    continue;
                case '!':
                    sendPacket("OK");  // extended mode
                    continue;
                case 0x03:
                    sendPacket(stopReply());  // Ctrl-C interrupt
                    continue;
                case '$':
                    gotDollar = true;
                    break;
                default:
                    continue;  // stray noise byte
            }
            if (gotDollar) break;
        }

        // ---- collect packet body until '#' ----
        std::string raw;
        raw.reserve(64);
        bool terminated = false;
        while (io_.read(&b, 1)) {
            if (b == '#') {
                terminated = true;
                break;
            }
            if (b == '$') {
                // Peer restarted mid-packet; drop what we have.
                raw.clear();
                continue;
            }
            if (raw.size() > (1u << 20)) return false;  // runaway packet
            raw += static_cast<char>(b);
        }
        if (!terminated) return false;

        uint8_t c0 = 0, c1 = 0;
        if (!io_.read(&c0, 1) || !io_.read(&c1, 1)) return false;
        const int hi = hexVal(static_cast<char>(c0));
        const int lo = hexVal(static_cast<char>(c1));
        if (hi < 0 || lo < 0 ||
            ((hi << 4) | lo) != payloadChecksum(raw)) {
            // Bad checksum (or non-hex digits): NAK and wait for the
            // peer's retransmission.
            const char nak = '-';
            io_.write(reinterpret_cast<const uint8_t*>(&nak), 1);
            continue;
        }

        // Valid packet: ACK unless the peer negotiated no-ack mode.
        if (!noAckMode_) {
            const char ack = '+';
            io_.write(reinterpret_cast<const uint8_t*>(&ack), 1);
        }
        payload = decodePayload(raw);
        return true;
    }
}

int GdbRspServer::serve(Addr entry, const std::vector<uint32_t>& args,
                        const std::string& execFile) {
    if (!execFile.empty()) execFile_ = execFile;
    reset(entry, args);
    std::string payload;
    for (;;) {
        if (!readPacket(payload)) return 1;  // EOF / transport error
        const std::string reply = dispatch(payload);
        sendPacket(reply);
        if (killed_ || detached_) return 0;
    }
}

// ---------------------------------------------------------------------------
// Stop replies
// ---------------------------------------------------------------------------

std::string GdbRspServer::stopReply() const {
    switch (lastStop_) {
        case GdbStopReason::Exit:
            return "W00";  // clean exit (pc reached kEmuHalt)
        case GdbStopReason::Fault:
            return "T0bthread:1;";  // SIGSEGV
        case GdbStopReason::Watchpoint:
            if (haveWatchHit_) {
                // Non-standard but informative fields; gdb ignores
                // unknown T-reply keys.
                return "T05watch:" + hexLower(lastWatchHit_.watchAddr) +
                       ":" + hexLower(lastWatchHit_.size) +
                       ";thread:1;";
            }
            return "T05thread:1;";
        case GdbStopReason::ReplayEnd:
            // Standard "start of replay log" stop (GDB manual, Stop
            // Reply Packets): reverse execution ran off the oldest
            // retained trace record.
            return "T05replaylog:begin;thread:1;";
        case GdbStopReason::None:
        case GdbStopReason::Entry:
        case GdbStopReason::Step:
        case GdbStopReason::Continue:
        case GdbStopReason::Breakpoint:
        case GdbStopReason::Syscall:
        case GdbStopReason::Budget:
        default:
            return "T05thread:1;";  // SIGTRAP
    }
}

// Runs the target until a stop condition. `singleStep` executes exactly
// one instruction (or one stepOver when stepOverMode_ is set); the
// continue path loops until breakpoint/watchpoint/halt/fault/budget.
// Returns the stop reply payload.
std::string GdbRspServer::runTarget(bool singleStep) {
    if (!started_) {
        // dispatch()-only use without reset(): start at pc 0 is almost
        // certainly a fault — report it rather than looping forever.
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    if (exited()) {
        // Already at kEmuHalt: further run commands report exit again.
        lastStop_ = GdbStopReason::Exit;
        return stopReply();
    }

    // Breakpoint-at-resume-pc handling: the target is already "stopped"
    // on that pc, so skip the bp check once (gdb's step-over-bp).
    const Addr resumePc = emu_.pc();
    bool firstIter = true;

    emu_.clearWatchHits();
    haveWatchHit_ = false;

    for (;;) {
        if (!(firstIter && emu_.pc() == resumePc) && bpHit(emu_.pc())) {
            lastStop_ = GdbStopReason::Breakpoint;
            return stopReply();
        }
        firstIter = false;

        const int rc =
            singleStep
                ? (stepOverMode_ ? emu_.stepOver() : emu_.step())
                : emu_.step();

        if (!emu_.watchHits().empty()) {
            lastWatchHit_ = emu_.watchHits().back();
            haveWatchHit_ = true;
            lastStop_ = GdbStopReason::Watchpoint;
            return stopReply();
        }
        if (rc == 0) {
            if (singleStep) {
                lastStop_ = GdbStopReason::Step;
                return stopReply();
            }
            continue;
        }
        if (rc == 1) {
            lastStop_ = GdbStopReason::Exit;
        } else if (rc == -1) {
            lastStop_ = GdbStopReason::Fault;
        } else if (rc == -3) {
            lastStop_ = GdbStopReason::Syscall;
        } else {  // -2 budget, or any unexpected code
            lastStop_ = GdbStopReason::Budget;
        }
        return stopReply();
    }
}

// ---------------------------------------------------------------------------
// Command handlers
// ---------------------------------------------------------------------------

std::string GdbRspServer::cmdStop() { return stopReply(); }

std::string GdbRspServer::cmdRegsRead() {
    // 33 little-endian 32-bit words: x0..x31 then pc (264 hex chars).
    std::string out;
    out.reserve(264);
    for (uint32_t i = 0; i < 32; ++i) {
        char buf[9];
        std::snprintf(buf, sizeof(buf), "%08x", emu_.reg(i));
        out += buf;
    }
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", static_cast<uint32_t>(emu_.pc()));
    out += buf;
    return out;
}

std::string GdbRspServer::cmdRegsWrite(const std::string& hex) {
    // Same layout as `g`: x0..x31 then pc. The trailing pc word is
    // honored via Emulator::setPc.
    if (hex.size() < 264) return "E01";
    for (uint32_t i = 0; i < 32; ++i) {
        uint64_t v = 0;
        size_t end = 0;
        if (!parseHex(hex, i * 8, end, v, 8) || end != i * 8 + 8)
            return "E01";
        emu_.setReg(i, static_cast<uint32_t>(v));
    }
    uint64_t pc = 0;
    size_t end = 0;
    if (!parseHex(hex, 256, end, pc, 8) || end != 264) return "E01";
    emu_.setPc(pc);
    return "OK";
}

std::string GdbRspServer::cmdRegRead(const std::string& arg) {
    uint64_t n = 0;
    size_t end = 0;
    if (!parseHex(arg, 0, end, n) || end != arg.size()) return "E01";
    uint32_t v;
    if (n < 32) {
        v = emu_.reg(static_cast<uint32_t>(n));
    } else if (n == 32) {
        v = static_cast<uint32_t>(emu_.pc());
    } else {
        return "E01";
    }
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", v);
    return buf;
}

std::string GdbRspServer::cmdRegWrite(const std::string& arg) {
    // P<regnum>=<hexvalue>
    const size_t eq = arg.find('=');
    if (eq == std::string::npos) return "E01";
    uint64_t n = 0;
    size_t end = 0;
    if (!parseHex(arg, 0, end, n) || end != eq) return "E01";
    if (n >= 33) return "E01";
    uint64_t v = 0;
    if (!parseHex(arg, eq + 1, end, v) || end != arg.size()) return "E01";
    if (n == 32) {  // pc
        emu_.setPc(v);
    } else {
        // n == 0 (x0): setReg masks it back to 0 — write is a no-op.
        emu_.setReg(static_cast<uint32_t>(n), static_cast<uint32_t>(v));
    }
    return "OK";
}

std::string GdbRspServer::cmdMemRead(const std::string& arg) {
    Addr addr = 0;
    uint64_t len = 0;
    if (!parseAddrLen(arg, addr, len)) return "E01";
    // Cap reply size: 2*len hex chars must stay reasonable.
    if (len == 0 || len > (1u << 20)) return "E01";
    static const char* k = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (uint64_t off = 0; off < len;) {
        const uint32_t n =
            static_cast<uint32_t>(std::min<uint64_t>(len - off, 8));
        uint64_t v = 0;
        if (!emu_.readMem(addr + off, n, v)) return "E01";
        for (uint32_t i = 0; i < n; ++i) {
            out += k[(v >> (8 * i + 4)) & 0xf];
            out += k[(v >> (8 * i)) & 0xf];
        }
        off += n;
    }
    return out;
}

std::string GdbRspServer::cmdMemWrite(const std::string& arg) {
    // M<addr>,<len>:<hexdata>
    Addr addr = 0;
    uint64_t len = 0;
    size_t colon = arg.find(':');
    if (colon == std::string::npos) return "E01";
    if (!parseAddrLen(arg.substr(0, colon), addr, len)) return "E01";
    if (len == 0 || len > (1u << 20)) return "E01";
    const std::string& hex = arg.substr(colon + 1);
    if (hex.size() != len * 2) return "E01";
    for (uint64_t i = 0; i < len; ++i) {
        const int hi = hexVal(hex[2 * i]);
        const int lo = hexVal(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return "E01";
        if (!emu_.writeMem(addr + i, 1,
                           static_cast<uint64_t>((hi << 4) | lo)))
            return "E01";
    }
    return "OK";
}

std::string GdbRspServer::cmdMemWriteBin(const std::string& arg) {
    // X<addr>,<len>:<binary> — `}` escapes and RLE were already decoded
    // by the packet layer.
    Addr addr = 0;
    uint64_t len = 0;
    size_t colon = arg.find(':');
    if (colon == std::string::npos) return "E01";
    if (!parseAddrLen(arg.substr(0, colon), addr, len)) return "E01";
    if (len == 0 || len > (1u << 20)) return "E01";
    const std::string data = arg.substr(colon + 1);
    if (data.size() != len) return "E01";
    for (uint64_t i = 0; i < len; ++i) {
        if (!emu_.writeMem(addr + i, 1,
                           static_cast<uint64_t>(
                               static_cast<uint8_t>(data[i]))))
            return "E01";
    }
    return "OK";
}

std::string GdbRspServer::resumeAt(Addr addr, bool step) {
    emu_.setPc(addr);
    return runTarget(step);
}

std::string GdbRspServer::cmdContinue(const std::string& arg, bool step) {
    // c / s with optional trailing hex address (address-qualified
    // resume: set pc, then run).
    if (!arg.empty()) {
        uint64_t addr = 0;
        size_t end = 0;
        if (!parseHex(arg, 0, end, addr) || end != arg.size())
            return "E01";
        return resumeAt(addr, step);
    }
    return runTarget(step);
}

std::string GdbRspServer::cmdContinueSig(const std::string& arg,
                                         bool step) {
    // C<sig>[;addr] / S<sig>[;addr]: resume delivering a signal. The
    // emulator has no signal-injection path — the signal is accepted
    // and ignored; an optional ";<addr>" sets the resume pc.
    const size_t semi = arg.find(';');
    const std::string sigPart = arg.substr(0, semi);
    if (sigPart.empty()) return "E01";
    uint64_t sig = 0;
    size_t end = 0;
    if (!parseHex(sigPart, 0, end, sig) || end != sigPart.size())
        return "E01";
    (void)sig;
    if (semi == std::string::npos) return runTarget(step);
    uint64_t addr = 0;
    if (!parseHex(arg, semi + 1, end, addr) || end != arg.size())
        return "E01";
    return resumeAt(addr, step);
}

// Decodes a hex string to bytes (pairs of hex digits); returns false on
// odd length or non-hex input.
static bool hexDecode(const std::string& hex, std::string& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hexVal(hex[i]);
        const int lo = hexVal(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out += static_cast<char>((hi << 4) | lo);
    }
    return true;
}

std::string GdbRspServer::cmdSetArgs(const std::string& arg) {
    // A arglen,argnum,arg,... — repeating triples of hex fields:
    // arglen = size of the decoded arg in bytes (per the RSP spec; some
    // stubs report hex-char count — both are accepted leniently),
    // argnum = argv[] index (0 is the program name), arg = hex bytes.
    // Fields are comma-separated; the arg hex itself contains no commas.
    hostArgs_.clear();
    size_t pos = 0;
    while (pos < arg.size()) {
        const size_t c1 = arg.find(',', pos);
        if (c1 == std::string::npos) return "E01";
        const size_t c2 = arg.find(',', c1 + 1);
        if (c2 == std::string::npos) return "E01";
        const size_t c3 = arg.find(',', c2 + 1);
        const std::string lenS = arg.substr(pos, c1 - pos);
        const std::string numS = arg.substr(c1 + 1, c2 - c1 - 1);
        const std::string argS =
            c3 == std::string::npos ? arg.substr(c2 + 1)
                                    : arg.substr(c2 + 1, c3 - c2 - 1);
        uint64_t argLen = 0, argNum = 0;
        size_t end = 0;
        if (!parseHex(lenS, 0, end, argLen) || end != lenS.size())
            return "E01";
        if (!parseHex(numS, 0, end, argNum) || end != numS.size())
            return "E01";
        if (argNum > 0xffff || argLen > (1u << 20)) return "E01";
        std::string decoded;
        if (!hexDecode(argS, decoded)) return "E01";
        // arglen sanity: accept it as byte count or hex-char count.
        if (argLen != decoded.size() && argLen != argS.size())
            return "E01";
        if (static_cast<size_t>(argNum) >= hostArgs_.size())
            hostArgs_.resize(static_cast<size_t>(argNum) + 1);
        hostArgs_[static_cast<size_t>(argNum)] = decoded;
        if (c3 == std::string::npos) break;
        pos = c3 + 1;
    }
    return "OK";
}

std::string GdbRspServer::cmdVRun(const std::string& arg) {
    // vRun;<filename>[;<argument>]... — `arg` is everything after
    // "vRun;": hex-encoded fields separated by ';'. The stub cannot
    // load a different ELF: an empty filename means "re-run the
    // current program" (reset to the last entry/args, stopped at
    // entry); a filename matching execFile_ is treated the same. Any
    // other filename -> unsupported (empty reply). Trailing arguments
    // are accepted but not applied (see header notes).
    const size_t firstSep = arg.find(';');
    const std::string fileHex =
        firstSep == std::string::npos ? arg : arg.substr(0, firstSep);
    std::string file;
    if (!fileHex.empty() && !hexDecode(fileHex, file)) return "E01";
    if (!file.empty() && file != execFile_) return "";
    if (!started_) {
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    reset(lastEntry_, lastArgs_);
    return stopReply();
}

std::string GdbRspServer::cmdVCont(const std::string& arg) {
    if (arg == "vCont?") return "vCont;c;C;s;S;t;r";
    if (arg == "vMustReplyEmpty") return "";
    if (arg.rfind("vCont;", 0) != 0) return "E01";
    // Actions are ';'-separated: c, C<sig>, s, S<sig>, t, r<start>,<end>.
    // Single-threaded stub: only the first action is meaningful; extras
    // (including thread ids) are ignored.
    const std::string rest = arg.substr(6);
    const size_t semi = rest.find(';');
    const std::string action = rest.substr(0, semi);
    char op = action.empty() ? '\0' : action[0];
    const std::string tail = action.size() > 1 ? action.substr(1) : "";

    // Validate the optional argument: `c:addr`/`s:addr` are
    // address-qualified resumes (set pc, then run);
    // `C<sig>[:addr]`/`S<sig>[:addr]` carry a signal number we accept
    // and ignore, plus an optional resume address; bare `c`/`s` take
    // nothing.
    if (op == 'c' || op == 'C' || op == 's' || op == 'S') {
        const bool isStep = (op == 's' || op == 'S');
        if (op == 'c' || op == 's') {
            if (tail.empty()) return runTarget(isStep);
            if (tail[0] != ':') return "E01";
            uint64_t addr = 0;
            size_t e = 0;
            if (!parseHex(tail, 1, e, addr) || e != tail.size())
                return "E01";
            return resumeAt(addr, isStep);
        }
        // C/S: <sig> or <sig>:<addr>
        if (tail.empty()) return "E01";
        const size_t colon = tail.find(':');
        uint64_t sig = 0;
        size_t end = 0;
        const std::string sigPart = tail.substr(0, colon);
        if (!parseHex(sigPart, 0, end, sig) || end != sigPart.size())
            return "E01";
        (void)sig;
        if (colon == std::string::npos) return runTarget(isStep);
        uint64_t addr = 0;
        size_t e2 = colon + 1;
        if (!parseHex(tail, colon + 1, e2, addr) || e2 != tail.size())
            return "E01";
        return resumeAt(addr, isStep);
    }
    if (op == 't') {
        // "Stop" action — all-stop mode: the target is already stopped,
        // so this is just a stop-reply request.
        return tail.empty() ? stopReply() : "E01";
    }
    if (op == 'r') {
        // Range step: r<start>,<end> (hex). Empty range == single step.
        uint64_t start = 0, end = 0;
        if (!parseAddrLen(tail, start, end)) return "E01";
        return cmdVContRange(start, end);
    }
    return "E01";
}

// vCont;r<start>,<end> — range stepping (GDB uses it for nexti-style
// stepping). Step once, then keep stepping while the pc stays inside
// [start, end); a stop reply is sent when the pc leaves the range or
// any other stop condition (breakpoint, watchpoint, halt, fault,
// budget) fires. start == end degenerates to a single step.
std::string GdbRspServer::cmdVContRange(uint64_t start, uint64_t end) {
    if (!started_) {
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    if (exited()) {
        lastStop_ = GdbStopReason::Exit;
        return stopReply();
    }
    const Addr resumePc = emu_.pc();
    bool firstIter = true;
    emu_.clearWatchHits();
    haveWatchHit_ = false;
    for (;;) {
        const Addr pc = emu_.pc();
        if (!(firstIter && pc == resumePc) && bpHit(pc)) {
            lastStop_ = GdbStopReason::Breakpoint;
            return stopReply();
        }
        firstIter = false;
        const int rc = emu_.step();
        if (!emu_.watchHits().empty()) {
            lastWatchHit_ = emu_.watchHits().back();
            haveWatchHit_ = true;
            lastStop_ = GdbStopReason::Watchpoint;
            return stopReply();
        }
        if (rc == 1) {
            lastStop_ = GdbStopReason::Exit;
        } else if (rc == -1) {
            lastStop_ = GdbStopReason::Fault;
        } else if (rc == -3) {
            lastStop_ = GdbStopReason::Syscall;
        } else if (rc == -2) {
            lastStop_ = GdbStopReason::Budget;
        } else if (rc == 0) {
            const Addr npc = emu_.pc();
            if (npc < start || npc >= end) {
                lastStop_ = GdbStopReason::Continue;
                return stopReply();
            }
            continue;
        } else {
            lastStop_ = GdbStopReason::Budget;
        }
        return stopReply();
    }
}

// qXfer:<annex>:read:<obj>:<off>,<len> — object transfer reads.
// Supported annexes: features (target description XML), threads
// (single-thread XML), libraries (empty list). exec-file and anything
// else returns an empty reply (annex unsupported). Replies are
// chunked: 'm' + data when more remains, 'l' + data on the last chunk.
std::string GdbRspServer::cmdQXferRead(const std::string& p) {
    // p starts with "qXfer:" (or "QXfer:" — treat both the same).
    const size_t annexStart = 6;
    const size_t readPos = p.find(":read:", annexStart);
    if (readPos == std::string::npos) return "";
    const std::string annex = p.substr(annexStart, readPos - annexStart);
    const std::string spec = p.substr(readPos + 6);
    const size_t colon = spec.rfind(':');
    if (colon == std::string::npos) return "E01";
    const std::string range = spec.substr(colon + 1);
    const size_t comma = range.find(',');
    if (comma == std::string::npos) return "E01";
    uint64_t off = 0, len = 0;
    size_t end = 0;
    if (!parseHex(range, 0, end, off) || end != comma) return "E01";
    size_t end2 = comma + 1;
    if (!parseHex(range, comma + 1, end2, len) || end2 != range.size())
        return "E01";

    const char* data = nullptr;
    size_t dlen = 0;
    const std::string obj = spec.substr(0, colon);
    if (annex == "features") {
        // Any object name is accepted (gdb asks for "target.xml"); the
        // stub has exactly one target description.
        data = kTargetXml;
        dlen = sizeof(kTargetXml) - 1;
    } else if (annex == "threads" && obj == "read") {
        data = kThreadsXml;
        dlen = sizeof(kThreadsXml) - 1;
    } else if (annex == "libraries" && obj == "read") {
        // No shared libraries: empty final chunk.
        return "l";
    } else if (annex == "exec-file") {
        // qXfer:exec-file:read — the ELF path as a plain (unescaped)
        // string. Empty execFile_ -> annex unsupported.
        if (execFile_.empty()) return "";
        data = execFile_.data();
        dlen = execFile_.size();
    } else {
        return "";  // unsupported annex/object
    }

    if (off >= dlen) return "l";  // offset past end: empty last chunk
    const size_t avail = dlen - static_cast<size_t>(off);
    const size_t n =
        len == 0 ? avail : std::min<size_t>(avail, static_cast<size_t>(len));
    const bool last = (off + n) >= dlen;
    std::string r;
    r.reserve(n + 1);
    r += last ? 'l' : 'm';
    r.append(data + off, n);
    return r;
}

// ---------------------------------------------------------------------------
// Reverse execution (bs/bc over the Emulator trace)
// ---------------------------------------------------------------------------

void GdbRspServer::ensureTrace() {
    reverseOn_ = true;
    if (traceCap_ == 0) return;
    // Keep an existing rewind-capable trace (it may already hold
    // history); only (re)start when tracing is off or in PcOnly mode.
    if (emu_.tracing() && emu_.traceMode() != TraceMode::PcOnly &&
        emu_.traceCapacity() == traceCap_)
        return;
    emu_.startTrace(TraceMode::WritesOnly, traceCap_);
}

// Rewinds exactly one traced instruction and synthesizes write-
// watchpoint hits from the undone record's stores: Emulator::rewind
// restores memory via patchMem, which bypasses noteAccess, so the
// server checks the popped record's writes against the configured
// watchpoint specs itself. The reported hit value is the RESTORED
// oldValue (what the watched bytes held before the undone store).
bool GdbRspServer::reverseStepOnce() {
    if (!emu_.tracing() || emu_.traceMode() == TraceMode::PcOnly)
        return false;
    const auto& tr = emu_.trace();
    if (tr.empty()) return false;
    const TraceRecord undone = tr.back();  // copy: rewind() pops it
    if (!emu_.rewind(1)) return false;
    haveWatchHit_ = false;
    for (const auto& w : undone.writes) {
        const uint64_t wb = w.addr;
        const uint64_t we = wb + w.size;
        for (const auto& spec : watchSpecs_) {
            if (spec.kind == WatchKind::Read) continue;  // no undo data
            const uint64_t sb = spec.addr;
            const uint64_t se = sb + spec.size;
            if (wb < se && we > sb) {
                lastWatchHit_ = WatchHit{spec.addr, undone.pc, true,
                                         w.addr, w.size, w.oldValue};
                haveWatchHit_ = true;
            }
        }
    }
    return true;
}

std::string GdbRspServer::cmdReverseStep() {
    // bs — backward single step (RSP "bs" packet, no parameters).
    if (!started_) {
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    ensureTrace();
    emu_.clearWatchHits();
    haveWatchHit_ = false;
    if (!reverseStepOnce()) {
        lastStop_ = GdbStopReason::ReplayEnd;
        return stopReply();
    }
    lastStop_ = haveWatchHit_ ? GdbStopReason::Watchpoint
                              : GdbStopReason::Step;
    return stopReply();
}

std::string GdbRspServer::cmdReverseContinue() {
    // bc — backward continue: rewind until a breakpoint/watchpoint or
    // the trace base. Deliberately NOT guarded by exited(): rewinding
    // from kEmuHalt is the primary time-travel use case.
    if (!started_) {
        lastStop_ = GdbStopReason::Fault;
        return stopReply();
    }
    ensureTrace();
    emu_.clearWatchHits();
    haveWatchHit_ = false;
    for (;;) {
        if (!reverseStepOnce()) {
            lastStop_ = GdbStopReason::ReplayEnd;
            return stopReply();
        }
        if (haveWatchHit_) {
            lastStop_ = GdbStopReason::Watchpoint;
            return stopReply();
        }
        if (bpHit(emu_.pc())) {
            lastStop_ = GdbStopReason::Breakpoint;
            return stopReply();
        }
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

std::string GdbRspServer::dispatch(const std::string& p) {
    if (p.empty()) return "";  // empty packet -> empty reply
    const char c = p[0];
    const std::string arg = p.size() > 1 ? p.substr(1) : "";

    switch (c) {
        case '?': return cmdStop();
        case 'g': return arg.empty() ? cmdRegsRead() : "E01";
        case 'G': return cmdRegsWrite(arg);
        case 'p': return cmdRegRead(arg);
        case 'P': return cmdRegWrite(arg);
        case 'm': return cmdMemRead(arg);
        case 'M': return cmdMemWrite(arg);
        case 'X': return cmdMemWriteBin(arg);
        case 'c': return cmdContinue(arg, false);
        case 's': return cmdContinue(arg, true);
        case 'C': return cmdContinueSig(arg, false);
        case 'S': return cmdContinueSig(arg, true);
        case 'A': return cmdSetArgs(arg);
        case 'k':
            killed_ = true;
            return "OK";
        case 'D':
            detached_ = true;
            return "OK";
        case 'H':  // Hg/Hc thread selection — single-threaded no-op
            return "OK";
        case 'T':  // stop-reply packet from host — ignore
            return "";
        case 'q':
        case 'Q': {
            const std::string q = p;  // keep full payload for matching
            if (q == "qSupported" || q.rfind("qSupported:", 0) == 0) {
                std::string r =
                    "PacketSize=1024;QStartNoAckMode+;swbreak+;"
                    "hwbreak+;vContSupported+;QPassSignals+";
                if (traceCap_ != 0) {
                    // ReverseStep/ReverseContinue are the standard
                    // qSupported features for RSP reverse debugging;
                    // GDB then drives us with bs/bc packets.
                    r += ";ReverseStep+;ReverseContinue+";
                    ensureTrace();
                }
                return r;
            }
            if (q == "QStartNoAckMode") {
                noAckMode_ = true;
                return "OK";
            }
            if (q.rfind("QPassSignals", 0) == 0) {
                // Signal-passing filter: the stub never injects
                // signals, so any list is accepted and ignored.
                return "OK";
            }
            if (q == "qFatalSignals") {
                // Signals our stop replies can report as fatal:
                // SIGTRAP (T05) and SIGSEGV (T0b), comma-separated hex.
                return "05,0b";
            }
            if (q == "qAttached") return "1";
            if (q == "qC") return "QC1";
            if (q == "qfThreadInfo") return "m1";
            if (q == "qsThreadInfo") return "l";
            if (q == "qOffsets") return "Text=0;Data=0;Bss=0";
            if (q == "qSymbol::") return "OK";
            if (q.rfind("qXfer:", 0) == 0 ||
                q.rfind("QXfer:", 0) == 0)
                return cmdQXferRead(p);
            if (q.rfind("qThreadExtraInfo,", 0) == 0) return "OK";
            return "";  // unknown query -> empty reply (unsupported)
        }
        case 'v':
            if (p.rfind("vCont", 0) == 0 || p == "vMustReplyEmpty")
                return cmdVCont(p);
            if (p.rfind("vRun;", 0) == 0) return cmdVRun(p.substr(5));
            if (p == "vCtrlC") return cmdStop();  // interrupt -> stop reply
            if (p.rfind("vKill", 0) == 0) {
                killed_ = true;
                return "OK";
            }
            return "";  // other v* packets -> unsupported
        case 'b':  // bs/bc — backward step/continue (reverse debugging)
            if (p == "bs") return cmdReverseStep();
            if (p == "bc") return cmdReverseContinue();
            return "";
        case 'Z':
        case 'z': {
            // Z<type>,<addr>,<aux>: type 0/1 = breakpoints (aux is the
            // bp kind — ignored, both map to the pc-match set),
            // type 2/3/4 = write/read/access watchpoints where aux is
            // the watched region length in bytes.
            const char typeCh = p.size() > 1 ? p[1] : '\0';
            const std::string rest = p.size() > 2 ? p.substr(2) : "";
            Addr addr = 0;
            uint64_t aux = 0;
            const size_t comma = rest.find(',');
            if (comma == std::string::npos) return "E01";
            size_t end = 0;
            if (!parseHex(rest, 0, end, addr) || end != comma) return "E01";
            size_t end2 = comma + 1;
            if (!parseHex(rest, comma + 1, end2, aux) ||
                end2 != rest.size())
                return "E01";
            const bool isSet = (c == 'Z');
            if (typeCh == '0' || typeCh == '1') {
                if (isSet) {
                    if (!hasBreakpoint(addr)) breakpoints_.push_back(addr);
                } else {
                    auto it = std::find(breakpoints_.begin(),
                                        breakpoints_.end(), addr);
                    if (it != breakpoints_.end()) breakpoints_.erase(it);
                }
                return "OK";
            }
            if (typeCh == '2' || typeCh == '3' || typeCh == '4') {
                if (aux == 0 || aux > 0x10000) return "E01";
                WatchKind wk = WatchKind::ReadWrite;
                if (typeCh == '2') wk = WatchKind::Write;
                if (typeCh == '3') wk = WatchKind::Read;
                auto match = [&](const WatchSpec& w) {
                    return w.addr == addr &&
                           w.size == static_cast<uint32_t>(aux) &&
                           w.kind == wk;
                };
                if (isSet) {
                    if (std::none_of(watchSpecs_.begin(), watchSpecs_.end(),
                                     match))
                        watchSpecs_.push_back(
                            WatchSpec{addr, static_cast<uint32_t>(aux), wk});
                } else {
                    auto it = std::find_if(
                        watchSpecs_.begin(), watchSpecs_.end(), match);
                    if (it != watchSpecs_.end()) watchSpecs_.erase(it);
                }
                syncWatchpoints();
                return "OK";
            }
            return "E01";  // unsupported bp type
        }
        default:
            return "";  // unknown command -> empty reply (unsupported)
    }
}

}  // namespace dc
