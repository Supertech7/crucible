// GuiBridge implementation — see GuiBridge.hpp for the protocol and
// threading contract. Ops dispatch onto WorkspaceController's
// synchronous query/mutation API; every op is a real controller call,
// never a stub.

#include "GuiBridge.hpp"

#include "WorkspaceController.hpp"

#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QReadLocker>
#include <QTcpServer>
#include <QTcpSocket>
#include <QThread>
#include <QVector>

#include <algorithm>
#include <optional>

namespace {

// Max bytes per protocol line (request envelope included) — same cap
// as the collab server (kCollabMaxLineBytes).
constexpr qint64 kMaxLineBytes = 1024 * 1024;
// Max simultaneous clients (collab server convention: small pool).
constexpr int kMaxClients = 8;
// Result-row caps for unbounded inventories (strings/comments can be
// very large on big images); the response marks truncation honestly.
constexpr int kMaxStrings = 20000;
constexpr int kMaxComments = 5000;
constexpr int kMaxSearchHits = 500;

QString addrHex(dc::Addr a) {
    return QStringLiteral("0x%1").arg(a, 0, 16);
}

// ---- request arg helpers -------------------------------------------------

// Address argument: JSON string ("0x.." hex or decimal — QString's
// base-0 parse) or JSON number. Fails on missing/invalid.
bool argAddr(const QJsonObject& args, const QString& key, dc::Addr& out,
             QString& err) {
    const QJsonValue v = args.value(key);
    if (v.isUndefined() || v.isNull()) return false;
    if (v.isString()) {
        bool ok = false;
        const qulonglong n = v.toString().toULongLong(&ok, 0);
        if (!ok) {
            err = QStringLiteral("invalid %1: %2").arg(key, v.toString());
            return true;  // present but bad — report, not "missing"
        }
        out = static_cast<dc::Addr>(n);
        return true;
    }
    if (v.isDouble()) {
        out = static_cast<dc::Addr>(v.toDouble());
        return true;
    }
    err = QStringLiteral("invalid %1 (want string or number)").arg(key);
    return true;
}

QString argStr(const QJsonObject& args, const QString& key,
               const QString& fallback = QString()) {
    const QJsonValue v = args.value(key);
    return v.isString() ? v.toString() : fallback;
}

double argNum(const QJsonObject& args, const QString& key,
              double fallback = -1.0) {
    const QJsonValue v = args.value(key);
    return v.isDouble() ? v.toDouble() : fallback;
}

// ---- target resolution ----------------------------------------------------
//
// Function-scoped ops accept either {"address": "0x.."|num} (interior
// addresses resolve to the function entry via functionEntryFor) or
// {"function": "name"} (functionEntryForName — exact, unique substring,
// or sub_<hex> spelling). Returns the function ENTRY address plus the
// inventory display name.

struct Target {
    dc::Addr entry = 0;
    QString name;
};

// Looks up the display name for an entry address in the current
// functions() inventory (session overrides already applied).
QString nameForEntry(WorkspaceController* ctl, dc::Addr entry) {
    for (const auto& f : ctl->functions()) {
        if (f.addr == entry) return f.name;
    }
    return addrHex(entry);
}

bool resolveTarget(WorkspaceController* ctl, const QJsonObject& args,
                   Target& t, QString& err) {
    const QString func = argStr(args, QStringLiteral("function"));
    if (!func.isEmpty()) {
        t.entry = ctl->functionEntryForName(func);
        if (t.entry == 0) {
            err = QStringLiteral("no function matches '%1'").arg(func);
            return false;
        }
    } else {
        dc::Addr addr = 0;
        QString aerr;
        if (!argAddr(args, QStringLiteral("address"), addr, aerr)) {
            err = aerr.isEmpty()
                      ? QStringLiteral("requires \"address\" or \"function\"")
                      : aerr;
            return false;
        }
        t.entry = ctl->functionEntryFor(addr);
        if (t.entry == 0) {
            err = QStringLiteral("0x%1 is not a function")
                      .arg(addr, 0, 16);
            return false;
        }
    }
    t.name = nameForEntry(ctl, t.entry);
    return true;
}

// ---- JSON builders ---------------------------------------------------------

QJsonObject objOf(std::initializer_list<std::pair<QString, QJsonValue>> kv) {
    QJsonObject o;
    for (const auto& [k, v] : kv) o.insert(k, v);
    return o;
}

QJsonValue addrVal(dc::Addr a) { return QJsonValue(addrHex(a)); }

// ---- op implementations ----------------------------------------------------
//
// Each returns true and fills `result` on success, or false + `err`.
// `readLocked` ops are invoked under the queryLock_ read side by the
// dispatcher; the self-locking ops (rename, add_comment) must NOT be —
// see WorkspaceController::queryLock() docs.

bool opStatus(WorkspaceController* ctl, const QJsonObject&,
              QJsonValue& result, QString& err) {
    (void)err;
    const auto funcs = ctl->functions();
    const auto strs = ctl->strings();
    const auto objs = ctl->objects();
    result = QJsonValue(objOf({
        {QStringLiteral("protocol"), QStringLiteral("gui-bridge/1")},
        {QStringLiteral("image"), ctl->imagePath()},
        {QStringLiteral("hasImage"), ctl->hasImage()},
        {QStringLiteral("entryPoint"), addrHex(ctl->entryPoint())},
        {QStringLiteral("functionCount"),
         static_cast<double>(funcs.size())},
        {QStringLiteral("stringCount"),
         static_cast<double>(strs.size())},
        {QStringLiteral("objectCount"),
         static_cast<double>(objs.size())},
        {QStringLiteral("analysisReady"), ctl->analysisReady()},
        {QStringLiteral("analysisRunning"), ctl->analysisRunning()},
        {QStringLiteral("mutableSymbols"), ctl->hasMutableSymbols()},
    }));
    return true;
}

bool opInventory(WorkspaceController* ctl, const QJsonObject&,
                 const char* which, QJsonValue& result, QString&) {
    QJsonArray arr;
    if (which == std::string("functions")) {
        for (const auto& f : ctl->functions()) {
            arr.append(objOf({
                {QStringLiteral("addr"), addrVal(f.addr)},
                {QStringLiteral("name"), f.name},
                {QStringLiteral("size"), static_cast<double>(f.size)},
            }));
        }
    } else if (which == std::string("objects")) {
        for (const auto& f : ctl->objects()) {
            arr.append(objOf({
                {QStringLiteral("addr"), addrVal(f.addr)},
                {QStringLiteral("name"), f.name},
                {QStringLiteral("size"), static_cast<double>(f.size)},
            }));
        }
    } else {  // strings
        int n = 0;
        for (const auto& [a, text] : ctl->strings()) {
            if (n++ >= kMaxStrings) break;
            arr.append(objOf({
                {QStringLiteral("addr"), addrVal(a)},
                {QStringLiteral("text"), text},
            }));
        }
    }
    result = QJsonValue(arr);
    return true;
}

bool opEntropy(WorkspaceController* ctl, const QJsonObject&,
               QJsonValue& result, QString&) {
    QJsonArray arr;
    for (const auto& r : ctl->entropyRegions()) {
        arr.append(objOf({
            {QStringLiteral("start"), addrVal(r.start)},
            {QStringLiteral("end"), addrVal(r.end)},
            {QStringLiteral("section"), r.section},
            {QStringLiteral("meanEntropy"), r.meanEntropy},
            {QStringLiteral("peakEntropy"), r.peakEntropy},
            {QStringLiteral("size"), static_cast<double>(r.size)},
            {QStringLiteral("executable"), r.executable},
        }));
    }
    result = QJsonValue(arr);
    return true;
}

bool opDecompile(WorkspaceController* ctl, const QJsonObject& args,
                 QJsonValue& result, QString& err) {
    Target t;
    if (!resolveTarget(ctl, args, t, err)) return false;
    QString derr;
    auto doc = ctl->decompileFunction(t.entry, &derr);
    if (!doc) {
        err = derr.isEmpty() ? QStringLiteral("decompile failed") : derr;
        return false;
    }
    result = QJsonValue(objOf({
        {QStringLiteral("address"), addrVal(t.entry)},
        {QStringLiteral("name"), t.name},
        {QStringLiteral("text"),
         QString::fromUtf8(doc->text.data(),
                           static_cast<qsizetype>(doc->text.size()))},
    }));
    return true;
}

bool opDisasm(WorkspaceController* ctl, const QJsonObject& args,
              QJsonValue& result, QString& err) {
    QVector<WorkspaceController::DisasmLine> lines;
    dc::Addr base = 0;
    const double maxArg = argNum(args, QStringLiteral("max_lines"), -1);
    const size_t maxLines =
        maxArg > 0 ? static_cast<size_t>(maxArg) : 200000;
    const double startArg = argNum(args, QStringLiteral("start"), -1);
    const double endArg = argNum(args, QStringLiteral("end"), -1);
    if (startArg >= 0 && endArg > startArg) {
        base = static_cast<dc::Addr>(startArg);
        lines = ctl->disassembleRange(static_cast<dc::Addr>(startArg),
                                      static_cast<dc::Addr>(endArg),
                                      maxLines);
    } else {
        Target t;
        if (!resolveTarget(ctl, args, t, err)) return false;
        base = t.entry;
        lines = ctl->disassembleFunction(t.entry);
    }
    QJsonArray arr;
    for (const auto& l : lines) {
        arr.append(objOf({
            {QStringLiteral("addr"), addrVal(l.addr)},
            {QStringLiteral("bytes"), l.bytes},
            {QStringLiteral("text"), l.text},
        }));
    }
    result = QJsonValue(objOf({
        {QStringLiteral("address"), addrVal(base)},
        {QStringLiteral("lines"), arr},
    }));
    return true;
}

bool opCfg(WorkspaceController* ctl, const QJsonObject& args,
           QJsonValue& result, QString& err) {
    Target t;
    if (!resolveTarget(ctl, args, t, err)) return false;
    const auto g = ctl->cfgForFunction(t.entry);
    QJsonArray blocks, edges;
    for (const auto& b : g.blocks) {
        blocks.append(objOf({
            {QStringLiteral("start"), addrVal(b.start)},
            {QStringLiteral("end"), addrVal(b.end)},
            {QStringLiteral("insnCount"), static_cast<double>(b.insnCount)},
            {QStringLiteral("external"), b.external},
            {QStringLiteral("term"), b.term},
        }));
    }
    for (const auto& e : g.edges) {
        edges.append(objOf({
            {QStringLiteral("from"), static_cast<double>(e.from)},
            {QStringLiteral("to"), static_cast<double>(e.to)},
            {QStringLiteral("kind"), e.kind},
            {QStringLiteral("label"), e.label},
        }));
    }
    result = QJsonValue(objOf({
        {QStringLiteral("name"), g.name},
        {QStringLiteral("entry"), addrVal(g.entry)},
        {QStringLiteral("ok"), g.ok},
        {QStringLiteral("error"), g.error},
        {QStringLiteral("blocks"), blocks},
        {QStringLiteral("edges"), edges},
    }));
    // A failed CFG build is data (ok=false + error text), not an op
    // failure — the client sees the same shape the CFG view gets.
    return true;
}

bool opXrefs(WorkspaceController* ctl, const QJsonObject& args,
             QJsonValue& result, QString& err) {
    Target t;
    if (!resolveTarget(ctl, args, t, err)) return false;
    QJsonArray rows;
    for (const auto& x : ctl->xrefsFor(t.entry)) {
        rows.append(objOf({
            {QStringLiteral("direction"), x.direction},
            {QStringLiteral("kind"), x.kind},
            {QStringLiteral("from"), addrVal(x.from)},
            {QStringLiteral("to"), addrVal(x.to)},
            {QStringLiteral("fromText"), x.fromText},
            {QStringLiteral("toText"), x.toText},
            {QStringLiteral("jumpTo"), addrVal(x.jumpTo)},
        }));
    }
    result = QJsonValue(objOf({
        {QStringLiteral("address"), addrVal(t.entry)},
        {QStringLiteral("name"), t.name},
        {QStringLiteral("rows"), rows},
    }));
    return true;
}

bool opReadBytes(WorkspaceController* ctl, const QJsonObject& args,
                 QJsonValue& result, QString& err) {
    dc::Addr addr = 0;
    QString aerr;
    if (!argAddr(args, QStringLiteral("address"), addr, aerr)) {
        err = aerr.isEmpty() ? QStringLiteral("requires \"address\"") : aerr;
        return false;
    }
    const double sz = argNum(args, QStringLiteral("size"), 256);
    if (sz < 1 || sz > 1048576) {
        err = QStringLiteral("\"size\" must be 1..1048576");
        return false;
    }
    const QByteArray bytes = ctl->readBytes(addr, static_cast<quint64>(sz));
    result = QJsonValue(objOf({
        {QStringLiteral("address"), addrVal(addr)},
        {QStringLiteral("size"), static_cast<double>(bytes.size())},
        {QStringLiteral("hex"), QString::fromLatin1(bytes.toHex())},
    }));
    return true;
}

bool opRename(WorkspaceController* ctl, const QJsonObject& args,
              QJsonValue& result, QString& err) {
    // SELF-LOCKING op: renameFunction takes the queryLock_ write side
    // internally — must be invoked WITHOUT the bridge's read hold.
    const QString name = argStr(args, QStringLiteral("name"));
    if (name.trimmed().isEmpty()) {
        err = QStringLiteral("requires \"name\"");
        return false;
    }
    // Resolve like resolveTarget but interior addresses are fine —
    // renameFunction resolves to the entry itself.
    dc::Addr addr = 0;
    QString aerr;
    const QString func = argStr(args, QStringLiteral("function"));
    if (!func.isEmpty()) {
        addr = ctl->functionEntryForName(func);
        if (addr == 0) {
            err = QStringLiteral("no function matches '%1'").arg(func);
            return false;
        }
    } else if (argAddr(args, QStringLiteral("address"), addr, aerr)) {
        if (addr == 0 && !aerr.isEmpty()) {
            err = aerr;
            return false;
        }
    } else {
        err = QStringLiteral("requires \"address\" or \"function\"");
        return false;
    }
    QString rerr;
    if (!ctl->renameFunction(addr, name, &rerr)) {
        err = rerr.isEmpty() ? QStringLiteral("rename failed") : rerr;
        return false;
    }
    const dc::Addr entry = ctl->functionEntryFor(addr);
    result = QJsonValue(objOf({
        {QStringLiteral("address"), addrVal(entry != 0 ? entry : addr)},
        {QStringLiteral("name"), name.trimmed()},
        {QStringLiteral("mutableSymbols"), ctl->hasMutableSymbols()},
    }));
    return true;
}

bool opTypeOverride(WorkspaceController* ctl, const QJsonObject& args,
                    QJsonValue& result, QString& err) {
    // Read-locked op: setSignatureOverride mutates only the session
    // namesLock_ map (write inside) and reads view_ — the bridge's
    // queryLock_ read hold covers the view_ access; lock order
    // queryLock_ -> namesLock_ matches renameFunction's.
    Target t;
    if (!resolveTarget(ctl, args, t, err)) return false;
    const QString spec = argStr(args, QStringLiteral("signature"));
    QString serr;
    if (!ctl->setSignatureOverride(t.entry, spec, &serr)) {
        err = serr.isEmpty() ? QStringLiteral("type override failed")
                             : serr;
        return false;
    }
    result = QJsonValue(objOf({
        {QStringLiteral("address"), addrVal(t.entry)},
        {QStringLiteral("name"), t.name},
        {QStringLiteral("signature"),
         ctl->signatureOverrideFor(t.entry)},
        {QStringLiteral("hasOverride"),
         ctl->hasSignatureOverride(t.entry)},
    }));
    return true;
}

bool opSignature(WorkspaceController* ctl, const QJsonObject& args,
                 QJsonValue& result, QString& err) {
    Target t;
    if (!resolveTarget(ctl, args, t, err)) return false;
    result = QJsonValue(objOf({
        {QStringLiteral("address"), addrVal(t.entry)},
        {QStringLiteral("name"), t.name},
        {QStringLiteral("signature"),
         ctl->signatureOverrideFor(t.entry)},
        {QStringLiteral("hasOverride"),
         ctl->hasSignatureOverride(t.entry)},
    }));
    return true;
}

bool opAddComment(WorkspaceController* ctl, const QJsonObject& args,
                  QJsonValue& result, QString& err) {
    // SELF-LOCKING op: addComment takes the queryLock_ write side
    // internally (db_ mutation).
    dc::Addr addr = 0;
    QString aerr;
    if (!argAddr(args, QStringLiteral("address"), addr, aerr) ||
        (addr == 0 && !aerr.isEmpty())) {
        err = aerr.isEmpty() ? QStringLiteral("requires \"address\"")
                             : aerr;
        return false;
    }
    const QString text = argStr(args, QStringLiteral("text"));
    const QString kind = argStr(args, QStringLiteral("kind"));
    QString cerr;
    if (!ctl->addComment(addr, kind, text, &cerr)) {
        err = cerr.isEmpty() ? QStringLiteral("add_comment failed")
                             : cerr;
        return false;
    }
    result = QJsonValue(objOf({
        {QStringLiteral("address"), addrVal(addr)},
        {QStringLiteral("kind"), kind.trimmed().isEmpty()
                                    ? QStringLiteral("eol")
                                    : kind.trimmed().toLower()},
        {QStringLiteral("text"), text},
    }));
    return true;
}

bool opComments(WorkspaceController* ctl, const QJsonObject& args,
                QJsonValue& result, QString&) {
    // Read-locked op (plain controller methods; the caller holds the
    // queryLock_ read side).
    QJsonArray arr;
    dc::Addr addr = 0;
    QString aerr;
    const bool haveAddr =
        argAddr(args, QStringLiteral("address"), addr, aerr) && aerr.isEmpty();
    const auto rows =
        haveAddr ? ctl->commentsAt(addr) : ctl->allComments(kMaxComments);
    for (const auto& c : rows) {
        arr.append(objOf({
            {QStringLiteral("id"), static_cast<double>(c.id)},
            {QStringLiteral("addr"), addrVal(c.addr)},
            {QStringLiteral("kind"), c.kind},
            {QStringLiteral("text"), c.text},
        }));
    }
    result = QJsonValue(objOf({
        {QStringLiteral("comments"), arr},
        {QStringLiteral("count"), static_cast<double>(arr.size())},
        {QStringLiteral("truncated"),
         !haveAddr && rows.size() >= kMaxComments},
    }));
    return true;
}

bool opFindings(WorkspaceController* ctl, const QJsonObject& args,
                QJsonValue& result, QString& err) {
    // Read-locked op (sarifFindings opens its own ReprojDb file; the
    // read hold still covers its functions() inventory fallback).
    QString dbPath = argStr(args, QStringLiteral("db"));
    if (dbPath.isEmpty()) {
        // Same sibling-probe convention as MainWindow::onImageLoaded:
        // "<image>.reproj" then "<base>.reproj".
        const QString imgPath = ctl->imagePath();
        const QString baseReproj =
            QFileInfo(imgPath).absoluteDir().filePath(
                QFileInfo(imgPath).completeBaseName() +
                QStringLiteral(".reproj"));
        for (const QString& cand :
             {imgPath + QStringLiteral(".reproj"), baseReproj}) {
            if (QFileInfo::exists(cand)) {
                dbPath = cand;
                break;
            }
        }
    }
    if (dbPath.isEmpty()) {
        err = QStringLiteral(
            "no findings database: pass \"db\" or place a sibling "
            ".reproj next to the image");
        return false;
    }
    QString ferr;
    const auto rows = ctl->sarifFindings(dbPath, &ferr);
    if (!ferr.isEmpty() && rows.isEmpty()) {
        err = ferr;
        return false;
    }
    QJsonArray arr;
    for (const auto& f : rows) {
        arr.append(objOf({
            {QStringLiteral("ruleId"), f.ruleId},
            {QStringLiteral("level"), f.level},
            {QStringLiteral("message"), f.message},
            {QStringLiteral("addr"), addrVal(f.addr)},
            {QStringLiteral("function"), f.function},
            {QStringLiteral("kind"), f.kind},
            {QStringLiteral("uri"), f.uri},
            {QStringLiteral("props"), f.props},
            {QStringLiteral("src"), f.src},
        }));
    }
    result = QJsonValue(objOf({
        {QStringLiteral("db"), dbPath},
        {QStringLiteral("findings"), arr},
        {QStringLiteral("count"), static_cast<double>(arr.size())},
    }));
    return true;
}

bool opSearch(WorkspaceController* ctl, const QJsonObject& args,
              QJsonValue& result, QString& err) {
    // Read-locked op. Case-insensitive substring match over function
    // names, object names, and string contents — the same inventory
    // the GUI's Functions/Strings panels show. `in` selects the
    // corpus: all (default) | functions | objects | strings.
    const QString pattern = argStr(args, QStringLiteral("pattern"));
    if (pattern.isEmpty()) {
        err = QStringLiteral("requires \"pattern\"");
        return false;
    }
    QString scope = argStr(args, QStringLiteral("in"),
                           QStringLiteral("all")).toLower();
    if (scope != QLatin1String("all") && scope != QLatin1String("functions") &&
        scope != QLatin1String("objects") &&
        scope != QLatin1String("strings")) {
        err = QStringLiteral(
            "\"in\" must be all|functions|objects|strings");
        return false;
    }
    const QString needle = pattern;  // QString::contains is CI below
    QJsonArray hits;
    int total = 0;
    bool truncated = false;
    auto addHit = [&](const QString& kind, dc::Addr addr,
                      const QString& name, const QString& text) {
        if (total >= kMaxSearchHits) {
            truncated = true;
            return;
        }
        ++total;
        hits.append(objOf({
            {QStringLiteral("kind"), kind},
            {QStringLiteral("addr"), addrVal(addr)},
            {QStringLiteral("name"), name},
            {QStringLiteral("text"), text},
        }));
    };
    if (scope == QLatin1String("all") ||
        scope == QLatin1String("functions")) {
        for (const auto& f : ctl->functions()) {
            if (f.name.contains(needle, Qt::CaseInsensitive))
                addHit(QStringLiteral("function"), f.addr, f.name, QString());
        }
    }
    if (scope == QLatin1String("all") ||
        scope == QLatin1String("objects")) {
        for (const auto& f : ctl->objects()) {
            if (f.name.contains(needle, Qt::CaseInsensitive))
                addHit(QStringLiteral("object"), f.addr, f.name, QString());
        }
    }
    if (scope == QLatin1String("all") ||
        scope == QLatin1String("strings")) {
        for (const auto& [a, text] : ctl->strings()) {
            if (text.contains(needle, Qt::CaseInsensitive))
                addHit(QStringLiteral("string"), a, QString(), text);
        }
    }
    result = QJsonValue(objOf({
        {QStringLiteral("pattern"), pattern},
        {QStringLiteral("hits"), hits},
        {QStringLiteral("count"), static_cast<double>(total)},
        {QStringLiteral("truncated"), truncated},
    }));
    return true;
}

// Ops that take the queryLock_ WRITE side inside the controller
// (renameFunction, WorkspaceController::addComment) or self-lock their
// own read side (commentsAt/allComments callers hold the read lock —
// see below). Everything else runs under the bridge's read hold.
//
// readLocked == true  -> dispatcher wraps the call in QReadLocker.
// readLocked == false -> dispatcher calls bare (self-locking write).
struct OpEntry {
    const char* name;
    bool (*fn)(WorkspaceController*, const QJsonObject&, QJsonValue&,
               QString&);
    bool readLocked;
};

// Inventory ops share one handler parameterized by corpus.
bool opInventoryFunctions(WorkspaceController* c, const QJsonObject& a,
                          QJsonValue& r, QString& e) {
    return opInventory(c, a, "functions", r, e);
}
bool opInventoryObjects(WorkspaceController* c, const QJsonObject& a,
                        QJsonValue& r, QString& e) {
    return opInventory(c, a, "objects", r, e);
}
bool opInventoryStrings(WorkspaceController* c, const QJsonObject& a,
                        QJsonValue& r, QString& e) {
    return opInventory(c, a, "strings", r, e);
}

const OpEntry kOps[] = {
    {"ping", nullptr, true},  // handled specially in dispatch
    {"status", opStatus, true},
    {"functions", opInventoryFunctions, true},
    {"objects", opInventoryObjects, true},
    {"strings", opInventoryStrings, true},
    {"entropy", opEntropy, true},
    {"decompile", opDecompile, true},
    {"disasm", opDisasm, true},
    {"cfg", opCfg, true},
    {"xrefs", opXrefs, true},
    {"read_bytes", opReadBytes, true},
    {"rename", opRename, false},        // self-locking write
    {"type_override", opTypeOverride, true},
    {"signature", opSignature, true},
    {"add_comment", opAddComment, false},  // self-locking write
    {"comments", opComments, true},
    {"findings", opFindings, true},
    {"search", opSearch, true},
};

const OpEntry* findOp(const QString& name) {
    for (const OpEntry& e : kOps) {
        if (name == QLatin1String(e.name)) return &e;
    }
    return nullptr;
}

}  // namespace

// ---- GuiBridgeWorker --------------------------------------------------------

class GuiBridgeWorker : public QObject {
    Q_OBJECT

public:
    explicit GuiBridgeWorker(WorkspaceController* ctl) : ctl_(ctl) {}

    bool startServer(quint16 port, QString* error) {
        server_ = new QTcpServer(this);
        // Loopback ONLY: the bridge has no option to bind a wider
        // address. QHostAddress::LocalHost is 127.0.0.1.
        if (!server_->listen(QHostAddress(QHostAddress::LocalHost), port)) {
            if (error)
                *error = QStringLiteral("listen failed on 127.0.0.1:%1: %2")
                             .arg(port)
                             .arg(server_->errorString());
            return false;
        }
        port_ = server_->serverPort();
        connect(server_, &QTcpServer::newConnection, this,
                &GuiBridgeWorker::onNewConnection);
        return true;
    }

    void stopServer() {
        for (auto& c : clients_) {
            if (c.first) c.first->disconnect(this);
            if (c.first) c.first->deleteLater();
        }
        clients_.clear();
        if (server_) {
            server_->close();
            server_->deleteLater();
            server_ = nullptr;
        }
    }

    bool serverRunning() const { return server_ && server_->isListening(); }
    quint16 serverPort() const { return port_; }
    int clientCount() const { return static_cast<int>(clients_.size()); }

signals:
    // Forwarded to GuiBridge::localEditApplied (see its doc for the
    // kind/a/b encoding). Emitted from handleLine on the worker
    // thread; the queued delivery lands on the GUI thread.
    void localEditApplied(int kind, quint64 addr, const QString& a,
                          const QString& b);

private slots:
    void onNewConnection() {
        while (server_ && server_->hasPendingConnections()) {
            QTcpSocket* sock = server_->nextPendingConnection();
            if (clients_.size() >= kMaxClients) {
                // Small-pool convention (collab server): refuse extras.
                sock->write("{\"id\":null,\"ok\":false,\"error\":"
                            "\"server full\"}\n");
                sock->disconnectFromHost();
                sock->deleteLater();
                continue;
            }
            clients_.append({sock, QByteArray()});
            connect(sock, &QTcpSocket::readyRead, this,
                    [this, sock]() { onReadyRead(sock); });
            connect(sock, &QTcpSocket::disconnected, this,
                    [this, sock]() { onDisconnected(sock); });
        }
    }

    void onReadyRead(QTcpSocket* sock) {
        // Find the client entry (linear — max 8).
        QByteArray* buf = nullptr;
        for (auto& c : clients_) {
            if (c.first == sock) {
                buf = &c.second;
                break;
            }
        }
        if (!buf) return;
        buf->append(sock->readAll());
        for (;;) {
            const qsizetype nl = buf->indexOf('\n');
            if (nl < 0) break;
            QByteArray line = buf->left(nl);
            buf->remove(0, nl + 1);
            if (line.endsWith('\r')) line.chop(1);
            if (line.size() > kMaxLineBytes) {
                sock->write("{\"id\":null,\"ok\":false,\"error\":"
                            "\"request line too large\"}\n");
                sock->disconnectFromHost();
                return;
            }
            const QString resp = handleLine(
                QString::fromUtf8(line.constData(), line.size()));
            if (!resp.isEmpty()) {
                sock->write(resp.toUtf8());
                sock->putChar('\n');
                sock->flush();
            }
        }
        // Cap the pending buffer even without a newline (fuzz bound).
        if (buf->size() > kMaxLineBytes) {
            sock->write("{\"id\":null,\"ok\":false,\"error\":"
                        "\"request line too large\"}\n");
            sock->disconnectFromHost();
        }
    }

    void onDisconnected(QTcpSocket* sock) {
        for (auto it = clients_.begin(); it != clients_.end(); ++it) {
            if (it->first == sock) {
                clients_.erase(it);
                break;
            }
        }
        sock->deleteLater();
    }

private:
    // Parses one request line and returns the response line ("" only
    // for lines that produce no reply — currently never; every frame
    // gets a response so clients never hang).
    QString handleLine(const QString& line) {
        const QByteArray trimmed = line.trimmed().toUtf8();
        QJsonParseError perr{};
        const QJsonDocument doc =
            QJsonDocument::fromJson(trimmed, &perr);
        QJsonValue id;  // Null until the request's "id" is seen
        auto respond = [&](bool ok, const QString& err,
                           const QJsonValue& result) {
            QJsonObject o;
            o.insert(QStringLiteral("id"), id);
            o.insert(QStringLiteral("ok"), ok);
            if (ok) {
                o.insert(QStringLiteral("result"), result);
            } else {
                o.insert(QStringLiteral("error"), err);
            }
            return QString::fromUtf8(
                QJsonDocument(o).toJson(QJsonDocument::Compact));
        };
        if (perr.error != QJsonParseError::NoError || !doc.isObject()) {
            return respond(false, QStringLiteral("parse error: %1")
                                      .arg(perr.errorString()),
                           QJsonValue());
        }
        const QJsonObject req = doc.object();
        if (req.contains(QStringLiteral("id")))
            id = req.value(QStringLiteral("id"));
        const QString op =
            req.value(QStringLiteral("op")).toString();
        if (op.isEmpty()) {
            return respond(false, QStringLiteral("missing \"op\""),
                           QJsonValue());
        }
        QJsonObject args;
        const QJsonValue av = req.value(QStringLiteral("args"));
        if (av.isObject()) args = av.toObject();

        if (op == QLatin1String("ping")) {
            QJsonObject pong;
            pong.insert(QStringLiteral("pong"), true);
            pong.insert(QStringLiteral("protocol"),
                        QStringLiteral("gui-bridge/1"));
            return respond(true, QString(), QJsonValue(pong));
        }
        const OpEntry* e = findOp(op);
        if (!e) {
            return respond(false, QStringLiteral("unknown op: %1").arg(op),
                           QJsonValue());
        }
        QJsonValue result;
        QString err;
        bool ok;
        if (e->readLocked) {
            // Same hold the queryPool_ workers take: excludes
            // openImage's write side for the duration of the query.
            QReadLocker locker(&ctl_->queryLock());
            ok = e->fn(ctl_, args, result, err);
        } else {
            // Self-locking mutation (rename/add_comment take the
            // write side internally).
            ok = e->fn(ctl_, args, result, err);
        }
        if (ok) reportLocalEdit(op, result);
        return respond(ok, err, result);
    }

    // After a successful mutating op, derive the collab-streamable
    // edit from the op's result object (every mutation op already
    // reports address + payload there — no op-fn signature change).
    // type_override clears (hasOverride=false) stream as an empty
    // signature spec, which submitSetType maps onto OpKind::ClearType.
    void reportLocalEdit(const QString& op, const QJsonValue& result) {
        const QJsonObject r = result.toObject();
        const QString addrStr = r.value(QStringLiteral("address"))
                                    .toString();
        bool aok = false;
        const qulonglong addr = addrStr.toULongLong(&aok, 0);
        if (!aok || addr == 0) return;
        if (op == QLatin1String("rename")) {
            const QString name = r.value(QStringLiteral("name")).toString();
            if (!name.isEmpty())
                emit localEditApplied(0, addr, name, QString());
        } else if (op == QLatin1String("type_override")) {
            // hasOverride=false is a clear: emit an empty spec so the
            // collab stream submits OpKind::ClearType.
            const QString sig =
                r.value(QStringLiteral("hasOverride")).toBool(false)
                    ? r.value(QStringLiteral("signature")).toString()
                    : QString();
            emit localEditApplied(1, addr, sig, QString());
        } else if (op == QLatin1String("add_comment")) {
            const QString kind =
                r.value(QStringLiteral("kind")).toString();
            const QString text =
                r.value(QStringLiteral("text")).toString();
            if (!text.isEmpty())
                emit localEditApplied(2, addr, kind, text);
        }
    }

    WorkspaceController* ctl_;
    QTcpServer* server_ = nullptr;
    quint16 port_ = 0;
    // (socket, partial-line buffer) per client.
    QList<QPair<QTcpSocket*, QByteArray>> clients_;
};

// ---- GuiBridge (GUI-thread facade) ------------------------------------------

GuiBridge::GuiBridge(WorkspaceController* controller, QObject* parent)
    : QObject(parent), controller_(controller) {
    workerThread_ = new QThread(this);
    worker_ = new GuiBridgeWorker(controller_);
    worker_->moveToThread(workerThread_);
    workerThread_->start();
    // Bridge mutation edits -> host (MainWindow streams them into the
    // collab session). Queued: worker thread -> GUI thread.
    connect(worker_, &GuiBridgeWorker::localEditApplied, this,
            &GuiBridge::localEditApplied);
}

GuiBridge::~GuiBridge() {
    stop();
}

bool GuiBridge::start(quint16 port, QString* error) {
    if (running_) {
        if (error) *error = QStringLiteral("bridge already running");
        return false;
    }
    QString werr;
    // BlockingQueuedConnection: runs startServer on the worker thread
    // and waits — the bind is fast, and the caller gets a definitive
    // yes/no plus error text.
    QMetaObject::invokeMethod(
        worker_,
        [this, port, &werr]() {
            if (!worker_->startServer(port, &werr)) return;
        },
        Qt::BlockingQueuedConnection);
    if (!werr.isEmpty() || !worker_->serverRunning()) {
        if (error) {
            *error = werr.isEmpty()
                         ? QStringLiteral("bridge failed to start")
                         : werr;
        }
        return false;
    }
    port_ = worker_->serverPort();
    running_ = true;
    // clientCount is polled lazily — keep a queued refresh off the hot
    // path; the accessor below reads the worker via a blocking call.
    return true;
}

void GuiBridge::stop() {
    if (!workerThread_) return;
    if (workerThread_->isRunning()) {
        QMetaObject::invokeMethod(
            worker_, &GuiBridgeWorker::stopServer, Qt::BlockingQueuedConnection);
        workerThread_->quit();
        workerThread_->wait();
    }
    // The worker's thread has fully stopped, so a direct delete is
    // safe (deleteLater would never be delivered to a dead loop).
    delete worker_;
    worker_ = nullptr;
    running_ = false;
    port_ = 0;
}

int GuiBridge::clientCount() const {
    if (!worker_ || !workerThread_ || !workerThread_->isRunning()) return 0;
    int n = 0;
    QMetaObject::invokeMethod(
        worker_,
        [this, &n]() { n = worker_->clientCount(); },
        Qt::BlockingQueuedConnection);
    return n;
}

QString GuiBridge::roundTrip(quint16 port, const QString& request,
                             int timeoutMs, bool* ok) {
    if (ok) *ok = false;
    QTcpSocket sock;
    sock.connectToHost(QHostAddress(QHostAddress::LocalHost), port);
    if (!sock.waitForConnected(qMin(timeoutMs, 10000))) return {};
    sock.write(request.toUtf8());
    sock.putChar('\n');
    sock.flush();

    QByteArray data;
    QElapsedTimer timer;
    timer.start();
    while (!data.contains('\n')) {
        const int elapsed = static_cast<int>(timer.elapsed());
        const int remaining = timeoutMs - elapsed;
        if (remaining <= 0 || data.size() > kMaxLineBytes) break;
        if (!sock.waitForReadyRead(qMin(remaining, 1000))) {
            if (sock.state() == QAbstractSocket::UnconnectedState) break;
            continue;
        }
        data.append(sock.readAll());
    }
    sock.disconnectFromHost();
    if (!data.contains('\n')) return {};
    const qsizetype nl = data.indexOf('\n');
    QString line = QString::fromUtf8(data.left(nl).constData(),
                                     static_cast<qsizetype>(nl));
    if (line.endsWith(QLatin1Char('\r'))) line.chop(1);
    if (ok) *ok = true;
    return line;
}

#include "GuiBridge.moc"
