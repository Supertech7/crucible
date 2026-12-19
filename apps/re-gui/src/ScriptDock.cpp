#include "ScriptDock.hpp"

#include "dc/string_deobf.hpp"

#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFont>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWidget>

#include <cstring>
#include <vector>

namespace {

constexpr int kMaxListRows = 50;
constexpr int kMaxHistoryEntries = 200;
constexpr quint64 kMaxDeobfLen = 4096;

// Minimal read-only ProgramView exposing a single byte slice fetched from
// WorkspaceController::readBytes(), so cmdDeobf can call
// dc::deobfuscateStrings() directly without exposing internal view_.
class ByteSliceProgramView final : public dc::ProgramView {
public:
    ByteSliceProgramView(dc::Addr base, const QByteArray& data)
        : base_(base),
          bytes_(reinterpret_cast<const uint8_t*>(data.constData()),
                 reinterpret_cast<const uint8_t*>(data.constData()) + data.size()) {}

    std::optional<std::span<const uint8_t>> view(
        dc::Addr addr, size_t length) const override {
        if (length == 0) return std::span<const uint8_t>{};
        if (addr < base_) return std::nullopt;
        const dc::Addr off = addr - base_;
        if (off >= bytes_.size() || length > bytes_.size() - off)
            return std::nullopt;
        return std::span<const uint8_t>(bytes_.data() + off, length);
    }
    std::optional<uint32_t> readU32(dc::Addr addr) const override {
        auto sp = view(addr, 4);
        if (!sp) return std::nullopt;
        uint32_t v = 0;
        std::memcpy(&v, sp->data(), 4);
        return v;
    }
    std::optional<uint16_t> readU16(dc::Addr addr) const override {
        auto sp = view(addr, 2);
        if (!sp) return std::nullopt;
        uint16_t v = 0;
        std::memcpy(&v, sp->data(), 2);
        return v;
    }
    bool isExecutableAddress(dc::Addr) const override { return false; }
    dc::Addr sectionEnd(dc::Addr addr) const override {
        if (addr >= base_ && addr < base_ + bytes_.size())
            return base_ + static_cast<dc::Addr>(bytes_.size());
        return 0;
    }
    bool isReadOnlyData(dc::Addr addr, size_t length) const override {
        return view(addr, length).has_value();
    }
    dc::Addr entry() const override { return 0; }
    dc::ArchId arch() const override { return dc::ArchId::RV32; }
    uint64_t fingerprint() const override { return 0; }
    const std::vector<dc::ElfSymbol>& symbols() const override { return syms_; }
    std::vector<const dc::ElfSymbol*> functions() const override { return {}; }
    const dc::ElfSymbol* functionAt(dc::Addr) const override { return nullptr; }
    const std::vector<dc::ElfSymbol>& objects() const override { return syms_; }
    const dc::ElfSymbol* objectAt(dc::Addr) const override { return nullptr; }
    const std::vector<dc::ElfString>& strings() const override { return strs_; }
    const dc::ElfString* stringAt(dc::Addr) const override { return nullptr; }
    const std::vector<dc::ElfExternal>& externals() const override { return exts_; }
    const dc::ElfExternal* externAt(dc::Addr, int32_t*) const override { return nullptr; }
    const dc::ElfExternal* pltExternAt(dc::Addr) const override { return nullptr; }
    const std::vector<dc::ElfSymbol>& discoveredSymbols() const override { return syms_; }
    const std::vector<dc::ElfSection>& sections() const override { return secs_; }

private:
    dc::Addr base_ = 0;
    std::vector<uint8_t> bytes_;
    std::vector<dc::ElfSymbol> syms_;
    std::vector<dc::ElfString> strs_;
    std::vector<dc::ElfExternal> exts_;
    std::vector<dc::ElfSection> secs_;
};

bool parseLength(const QString& token, quint64* out) {
    const QString s = token.trimmed();
    if (s.isEmpty()) return false;
    bool ok = false;
    const qulonglong val = s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)
                               ? s.mid(2).toULongLong(&ok, 16)
                               : s.toULongLong(&ok, 10);
    if (!ok || val == 0) return false;
    if (out) *out = static_cast<quint64>(val);
    return true;
}

bool parseHexKeyBytes(const QString& token, std::vector<uint8_t>* outBytes,
                      uint64_t* outScalar) {
    QString s = token.trimmed();
    if (s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
        s = s.mid(2);
    if (s.isEmpty()) return false;
    if (s.size() % 2 == 1)
        s.prepend(QLatin1Char('0'));
    std::vector<uint8_t> bytes;
    bytes.reserve(static_cast<size_t>(s.size() / 2));
    for (qsizetype i = 0; i < s.size(); i += 2) {
        bool ok = false;
        const uint b = s.mid(i, 2).toUInt(&ok, 16);
        if (!ok) return false;
        bytes.push_back(static_cast<uint8_t>(b));
    }
    if (bytes.empty()) return false;
    if (outBytes) *outBytes = bytes;
    if (outScalar) {
        uint64_t val = 0;
        for (uint8_t b : bytes)
            val = (val << 8u) | static_cast<uint64_t>(b);
        *outScalar = val;
    }
    return true;
}

bool parseAddress(const QString& token, dc::Addr* out) {
    QString s = token.trimmed();
    if (s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
        s = s.mid(2);
    if (s.isEmpty()) return false;
    bool ok = false;
    const qulonglong val = s.toULongLong(&ok, 16);
    if (!ok) return false;
    if (out) *out = static_cast<dc::Addr>(val);
    return true;
}

bool splitFirstToken(const QString& input, QString* first, QString* rest) {
    const QString trimmed = input.trimmed();
    if (trimmed.isEmpty()) return false;
    int i = 0;
    while (i < trimmed.size() && !trimmed.at(i).isSpace()) ++i;
    *first = trimmed.left(i);
    *rest = trimmed.mid(i).trimmed();
    return true;
}

}  // namespace

ScriptDock::ScriptDock(QWidget* parent)
    : QDockWidget(QStringLiteral("Script Console"), parent) {
    setObjectName(QStringLiteral("ScriptDock"));
    buildUi();
    appendLine(QStringLiteral("Script Console ready — type 'help' for commands."));
}

void ScriptDock::setController(WorkspaceController* controller) {
    controller_ = controller;
}

void ScriptDock::buildUi() {
    auto* container = new QWidget(this);
    auto* layout = new QVBoxLayout(container);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);

    const QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);

    output_ = new QPlainTextEdit(container);
    output_->setObjectName(QStringLiteral("scriptOutput"));
    output_->setReadOnly(true);
    output_->setFont(mono);
    output_->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    layout->addWidget(output_, 1);

    auto* inputRow = new QHBoxLayout;
    inputRow->setContentsMargins(0, 0, 0, 0);
    inputRow->setSpacing(4);

    input_ = new QLineEdit(container);
    input_->setObjectName(QStringLiteral("scriptInput"));
    input_->setFont(mono);
    input_->setPlaceholderText(QStringLiteral("Type command (e.g. help, funcs main)…"));
    input_->installEventFilter(this);
    inputRow->addWidget(input_, 1);

    runBtn_ = new QPushButton(QStringLiteral("Run"), container);
    runBtn_->setObjectName(QStringLiteral("scriptRunBtn"));
    inputRow->addWidget(runBtn_);

    layout->addLayout(inputRow);

    scriptToggle_ = new QToolButton(container);
    scriptToggle_->setObjectName(QStringLiteral("scriptEditorToggle"));
    scriptToggle_->setText(QStringLiteral("Script Editor"));
    scriptToggle_->setCheckable(true);
    scriptToggle_->setAutoRaise(true);
    scriptToggle_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    scriptToggle_->setArrowType(Qt::RightArrow);
    layout->addWidget(scriptToggle_);

    scriptPanel_ = new QWidget(container);
    auto* scriptLayout = new QVBoxLayout(scriptPanel_);
    scriptLayout->setContentsMargins(0, 0, 0, 0);
    scriptLayout->setSpacing(4);

    scriptEdit_ = new QPlainTextEdit(scriptPanel_);
    scriptEdit_->setObjectName(QStringLiteral("scriptEditor"));
    scriptEdit_->setFont(mono);
    scriptEdit_->setPlaceholderText(
        QStringLiteral("# Batch commands (one per line)\nfuncs\nstrings"));
    scriptEdit_->setMinimumHeight(96);
    scriptLayout->addWidget(scriptEdit_, 1);

    auto* scriptBtnRow = new QHBoxLayout;
    scriptBtnRow->setContentsMargins(0, 0, 0, 0);
    loadScriptBtn_ = new QPushButton(QStringLiteral("Load Script…"), scriptPanel_);
    loadScriptBtn_->setObjectName(QStringLiteral("scriptLoadBtn"));
    saveScriptBtn_ = new QPushButton(QStringLiteral("Save Script…"), scriptPanel_);
    saveScriptBtn_->setObjectName(QStringLiteral("scriptSaveBtn"));
    scriptBtnRow->addWidget(loadScriptBtn_);
    scriptBtnRow->addWidget(saveScriptBtn_);
    scriptBtnRow->addStretch(1);
    runScriptBtn_ = new QPushButton(QStringLiteral("Run Script"), scriptPanel_);
    runScriptBtn_->setObjectName(QStringLiteral("scriptRunBatchBtn"));
    scriptBtnRow->addWidget(runScriptBtn_);
    scriptLayout->addLayout(scriptBtnRow);

    scriptPanel_->setVisible(false);
    layout->addWidget(scriptPanel_);

    setWidget(container);

    connect(input_, &QLineEdit::returnPressed, this, &ScriptDock::runInputLine);
    connect(runBtn_, &QPushButton::clicked, this, &ScriptDock::runInputLine);
    connect(loadScriptBtn_, &QPushButton::clicked, this, &ScriptDock::loadScriptDialog);
    connect(saveScriptBtn_, &QPushButton::clicked, this, &ScriptDock::saveScriptDialog);
    connect(runScriptBtn_, &QPushButton::clicked, this, &ScriptDock::runScriptEditor);
    connect(scriptToggle_, &QToolButton::toggled, this, [this](bool open) {
        scriptPanel_->setVisible(open);
        scriptToggle_->setArrowType(open ? Qt::DownArrow : Qt::RightArrow);
    });
}

bool ScriptDock::eventFilter(QObject* obj, QEvent* event) {
    if (obj == input_ && event->type() == QEvent::KeyPress) {
        auto* keyEvent = static_cast<QKeyEvent*>(event);
        if (keyEvent->key() == Qt::Key_Up) {
            if (!history_.isEmpty() && historyIndex_ > 0) {
                --historyIndex_;
                input_->setText(history_.at(historyIndex_));
            }
            return true;
        }
        if (keyEvent->key() == Qt::Key_Down) {
            if (!history_.isEmpty() && historyIndex_ < history_.size()) {
                ++historyIndex_;
                input_->setText(historyIndex_ < history_.size()
                                    ? history_.at(historyIndex_)
                                    : QString());
            }
            return true;
        }
    }
    return QDockWidget::eventFilter(obj, event);
}

void ScriptDock::runInputLine() {
    const QString line = input_->text().trimmed();
    input_->clear();
    if (line.isEmpty()) return;
    pushHistory(line);
    executeCommand(line);
}

void ScriptDock::runScriptEditor() {
    executeScript(scriptEdit_->toPlainText());
}

void ScriptDock::loadScriptDialog() {
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Load Script"), QString(),
        QStringLiteral("Scripts (*.res *.txt);;All files (*)"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        const QString msg = QStringLiteral("Failed to load script '%1': %2")
                                .arg(path, file.errorString());
        QMessageBox::warning(this, QStringLiteral("Load Script"), msg);
        emit statusMessage(msg);
        return;
    }
    scriptEdit_->setPlainText(QString::fromUtf8(file.readAll()));
    if (!scriptToggle_->isChecked()) scriptToggle_->setChecked(true);
    const QString msg = QStringLiteral("Loaded script: %1").arg(path);
    appendLine(msg);
    emit statusMessage(msg);
}

void ScriptDock::saveScriptDialog() {
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Save Script"), QString(),
        QStringLiteral("Scripts (*.res *.txt);;All files (*)"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        const QString msg = QStringLiteral("Failed to save script '%1': %2")
                                .arg(path, file.errorString());
        QMessageBox::warning(this, QStringLiteral("Save Script"), msg);
        emit statusMessage(msg);
        return;
    }
    const QByteArray bytes = scriptEdit_->toPlainText().toUtf8();
    if (file.write(bytes) != bytes.size()) {
        const QString msg = QStringLiteral("Failed to write script '%1': %2")
                                .arg(path, file.errorString());
        QMessageBox::warning(this, QStringLiteral("Save Script"), msg);
        emit statusMessage(msg);
        return;
    }
    const QString msg = QStringLiteral("Saved script: %1").arg(path);
    appendLine(msg);
    emit statusMessage(msg);
}

bool ScriptDock::runScriptFile(const QString& path, QString* error) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        const QString msg = QStringLiteral("Error: cannot open script '%1': %2")
                                .arg(path, file.errorString());
        if (error) *error = msg;
        appendLine(msg);
        emit statusMessage(msg);
        return false;
    }
    appendLine(QStringLiteral("# Running script: %1").arg(path));
    executeScript(QString::fromUtf8(file.readAll()));
    return true;
}

void ScriptDock::pushHistory(const QString& line) {
    if (history_.isEmpty() || history_.last() != line) {
        history_.append(line);
        while (history_.size() > kMaxHistoryEntries) history_.removeFirst();
    }
    historyIndex_ = static_cast<int>(history_.size());
}

void ScriptDock::appendLine(const QString& text) {
    output_->appendPlainText(text);
}

QString ScriptDock::transcriptText() const {
    return output_->toPlainText();
}

void ScriptDock::executeScript(const QString& script) {
    const QStringList lines = script.split(QRegularExpression(QStringLiteral("\\r?\\n")));
    int executed = 0;
    for (const QString& raw : lines) {
        const QString line = raw.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
        executeCommand(line);
        ++executed;
    }
    emit statusMessage(
        QStringLiteral("Script Console: executed %1 command(s)").arg(executed));
}

void ScriptDock::executeCommand(const QString& rawLine) {
    const QString line = rawLine.trimmed();
    if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) return;

    appendLine(QStringLiteral("> %1").arg(line));

    QString cmd;
    QString args;
    if (!splitFirstToken(line, &cmd, &args)) return;
    const QString lower = cmd.toLower();

    if (lower == QLatin1String("help")) {
        cmdHelp();
    } else if (lower == QLatin1String("clear")) {
        output_->clear();
    } else if (lower == QLatin1String("funcs")) {
        cmdFuncs(args);
    } else if (lower == QLatin1String("strings")) {
        cmdStrings(args);
    } else if (lower == QLatin1String("rename")) {
        cmdRename(args);
    } else if (lower == QLatin1String("comment")) {
        cmdComment(args);
    } else if (lower == QLatin1String("xrefs")) {
        cmdXrefs(args);
    } else if (lower == QLatin1String("sig")) {
        cmdSig(args);
    } else if (lower == QLatin1String("deobf")) {
        cmdDeobf(args);
    } else {
        appendLine(QStringLiteral("Unknown command '%1'. Type 'help' for usage.").arg(cmd));
    }
}

void ScriptDock::cmdHelp() {
    appendLine(QStringLiteral(
        "Commands:\n"
        "  help                      Show this command list\n"
        "  funcs [filter]            List functions (max 50 rows)\n"
        "  strings [filter]          List strings (max 50 rows)\n"
        "  rename <addr> <new_name>  Rename function at address\n"
        "  comment <addr> <text>     Set eol comment at address\n"
        "  xrefs <addr>              Show xrefs for function at address\n"
        "  sig <addr> <signature>    Set signature override (empty/auto clears)\n"
        "  deobf <addr> <len> <key> [xor|rolling|add|sub]\n"
        "                            Deobfuscate bytes at address\n"
        "  clear                     Clear console output\n"
        "Lines starting with '#' are comments."));
}

void ScriptDock::cmdFuncs(const QString& filter) {
    if (!controller_ || !controller_->hasImage()) {
        appendLine(QStringLiteral("Error: no image loaded."));
        return;
    }
    const auto funcs = controller_->functions();
    const QString needle = filter.trimmed();
    int matched = 0;
    int shown = 0;
    for (const auto& f : funcs) {
        const QString addrHex = QStringLiteral("0x%1").arg(f.addr, 0, 16);
        if (!needle.isEmpty() &&
            !f.name.contains(needle, Qt::CaseInsensitive) &&
            !addrHex.contains(needle, Qt::CaseInsensitive)) {
            continue;
        }
        ++matched;
        if (shown < kMaxListRows) {
            appendLine(QStringLiteral("  %1  %2 (%3 B)")
                           .arg(addrHex, f.name)
                           .arg(f.size));
            ++shown;
        }
    }
    if (matched == 0) {
        appendLine(QStringLiteral("No matching functions."));
    } else if (matched > shown) {
        appendLine(QStringLiteral("… showing %1 of %2 matching function(s).")
                       .arg(shown)
                       .arg(matched));
    } else {
        appendLine(QStringLiteral("%1 function(s).").arg(matched));
    }
}

void ScriptDock::cmdStrings(const QString& filter) {
    if (!controller_ || !controller_->hasImage()) {
        appendLine(QStringLiteral("Error: no image loaded."));
        return;
    }
    const auto strs = controller_->strings();
    const QString needle = filter.trimmed();
    int matched = 0;
    int shown = 0;
    for (const auto& pair : strs) {
        const QString addrHex = QStringLiteral("0x%1").arg(pair.first, 0, 16);
        if (!needle.isEmpty() &&
            !pair.second.contains(needle, Qt::CaseInsensitive) &&
            !addrHex.contains(needle, Qt::CaseInsensitive)) {
            continue;
        }
        ++matched;
        if (shown < kMaxListRows) {
            QString preview = pair.second;
            preview.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
            preview.replace(QLatin1Char('\r'), QStringLiteral("\\r"));
            appendLine(QStringLiteral("  %1  \"%2\"").arg(addrHex, preview));
            ++shown;
        }
    }
    if (matched == 0) {
        appendLine(QStringLiteral("No matching strings."));
    } else if (matched > shown) {
        appendLine(QStringLiteral("… showing %1 of %2 matching string(s).")
                       .arg(shown)
                       .arg(matched));
    } else {
        appendLine(QStringLiteral("%1 string(s).").arg(matched));
    }
}

void ScriptDock::cmdRename(const QString& args) {
    if (!controller_ || !controller_->hasImage()) {
        appendLine(QStringLiteral("Error: no image loaded."));
        return;
    }
    QString addrTok;
    QString newName;
    if (!splitFirstToken(args, &addrTok, &newName) || newName.isEmpty()) {
        appendLine(QStringLiteral("Usage: rename <addr> <new_name>"));
        return;
    }
    dc::Addr addr = 0;
    if (!parseAddress(addrTok, &addr)) {
        appendLine(QStringLiteral("Error: invalid address '%1'.").arg(addrTok));
        return;
    }
    QString err;
    if (!controller_->renameFunction(addr, newName, &err)) {
        appendLine(QStringLiteral("Error: rename failed: %1").arg(err));
        return;
    }
    const QString msg = QStringLiteral("Renamed 0x%1 -> %2").arg(addr, 0, 16).arg(newName);
    appendLine(msg);
    emit statusMessage(msg);
}
void ScriptDock::cmdComment(const QString& args) {
    if (!controller_ || !controller_->hasImage()) {
        appendLine(QStringLiteral("Error: no image loaded."));
        return;
    }
    QString addrTok;
    QString text;
    if (!splitFirstToken(args, &addrTok, &text) || text.isEmpty()) {
        appendLine(QStringLiteral("Usage: comment <addr> <text>"));
        return;
    }
    dc::Addr addr = 0;
    if (!parseAddress(addrTok, &addr)) {
        appendLine(QStringLiteral("Error: invalid address '%1'.").arg(addrTok));
        return;
    }
    QString err;
    if (!controller_->setCommentAt(addr, QStringLiteral("eol"), text, &err)) {
        appendLine(QStringLiteral("Error: comment failed: %1").arg(err));
        return;
    }
    const QString msg = QStringLiteral("Comment set at 0x%1").arg(addr, 0, 16);
    appendLine(msg);
    emit statusMessage(msg);
}
void ScriptDock::cmdXrefs(const QString& args) {
    if (!controller_ || !controller_->hasImage()) {
        appendLine(QStringLiteral("Error: no image loaded."));
        return;
    }
    QString addrTok;
    QString extra;
    if (!splitFirstToken(args, &addrTok, &extra) || !extra.isEmpty()) {
        appendLine(QStringLiteral("Usage: xrefs <addr>"));
        return;
    }
    dc::Addr addr = 0;
    if (!parseAddress(addrTok, &addr)) {
        appendLine(QStringLiteral("Error: invalid address '%1'.").arg(addrTok));
        return;
    }
    const auto rows = controller_->xrefsFor(addr);
    if (rows.isEmpty()) {
        appendLine(QStringLiteral("No xrefs for 0x%1.").arg(addr, 0, 16));
        return;
    }
    const int total = static_cast<int>(rows.size());
    const int limit = qMin(total, kMaxListRows);
    for (int i = 0; i < limit; ++i) {
        const auto& r = rows.at(i);
        appendLine(QStringLiteral("  [%1/%2] %3 -> %4")
                       .arg(r.direction, r.kind, r.fromText, r.toText));
    }
    if (total > limit) {
        appendLine(QStringLiteral("… showing %1 of %2 xref(s).")
                       .arg(limit)
                       .arg(total));
    } else {
        appendLine(QStringLiteral("%1 xref(s).").arg(total));
    }
}

void ScriptDock::cmdSig(const QString& args) {
    if (!controller_ || !controller_->hasImage()) {
        appendLine(QStringLiteral("Error: no image loaded."));
        return;
    }
    QString addrTok;
    QString spec;
    if (!splitFirstToken(args, &addrTok, &spec)) {
        appendLine(QStringLiteral("Usage: sig <addr> <signature>"));
        return;
    }
    dc::Addr addr = 0;
    if (!parseAddress(addrTok, &addr)) {
        appendLine(QStringLiteral("Error: invalid address '%1'.").arg(addrTok));
        return;
    }
    QString err;
    if (!controller_->setSignatureOverride(addr, spec, &err)) {
        appendLine(QStringLiteral("Error: signature rejected: %1").arg(err));
        return;
    }
    const QString s = spec.trimmed();
    const QString msg = (s.isEmpty() || s.compare(QLatin1String("auto"), Qt::CaseInsensitive) == 0)
                            ? QStringLiteral("Signature cleared at 0x%1").arg(addr, 0, 16)
                            : QStringLiteral("Signature set at 0x%1: %2").arg(addr, 0, 16).arg(s);
    appendLine(msg);
    emit statusMessage(msg);
}

void ScriptDock::cmdDeobf(const QString& args) {
    if (!controller_ || !controller_->hasImage()) {
        appendLine(QStringLiteral("Error: no image loaded."));
        return;
    }
    const QStringList parts =
        args.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
    if (parts.size() < 3 || parts.size() > 4) {
        appendLine(QStringLiteral(
            "Usage: deobf <addr> <len> <key> [xor|rolling|add|sub]"));
        return;
    }

    dc::Addr addr = 0;
    if (!parseAddress(parts.at(0), &addr)) {
        appendLine(QStringLiteral("Error: invalid address '%1'.").arg(parts.at(0)));
        return;
    }
    quint64 len = 0;
    if (!parseLength(parts.at(1), &len)) {
        appendLine(QStringLiteral("Error: invalid length '%1'.").arg(parts.at(1)));
        return;
    }
    len = qMin(len, kMaxDeobfLen);

    std::vector<uint8_t> keyBytes;
    uint64_t keyScalar = 0;
    if (!parseHexKeyBytes(parts.at(2), &keyBytes, &keyScalar)) {
        appendLine(QStringLiteral("Error: invalid hex key '%1'.").arg(parts.at(2)));
        return;
    }

    dc::StringDeobfMethod method = dc::StringDeobfMethod::Auto;
    if (parts.size() == 4) {
        const QString mode = parts.at(3).toLower();
        if (mode == QLatin1String("xor")) {
            method = dc::StringDeobfMethod::XorSingle;
        } else if (mode == QLatin1String("rolling")) {
            method = dc::StringDeobfMethod::XorRolling;
        } else if (mode == QLatin1String("add")) {
            method = dc::StringDeobfMethod::AddKey;
        } else if (mode == QLatin1String("sub")) {
            method = dc::StringDeobfMethod::SubKey;
        } else {
            appendLine(QStringLiteral(
                "Error: unknown mode '%1' (expected xor|rolling|add|sub).")
                           .arg(parts.at(3)));
            return;
        }
    }

    const QByteArray raw = controller_->readBytes(addr, len);
    if (raw.isEmpty()) {
        appendLine(QStringLiteral(
            "Error: unable to read bytes at 0x%1 (view unavailable or unmapped).")
                       .arg(addr, 0, 16));
        return;
    }

    ByteSliceProgramView sliceView(addr, raw);
    dc::DecryptorCallSite site;
    site.bufAddr = addr;
    site.length = static_cast<size_t>(raw.size());
    site.method = method;
    site.key = keyScalar;
    if (method == dc::StringDeobfMethod::XorRolling ||
        (method == dc::StringDeobfMethod::Auto && keyBytes.size() > 1)) {
        site.keyBytes = keyBytes;
    }

    dc::StringDeobfOptions opt;
    opt.tryEmulate = false;
    opt.maxStringLen = static_cast<size_t>(raw.size());
    opt.minStringLen = 1;
    opt.minConfidence = 0.70f;

    const auto recovered = dc::deobfuscateStrings(sliceView, {site}, opt);
    if (recovered.empty()) {
        appendLine(QStringLiteral(
            "No printable string recovered at 0x%1 (%2 B, mode=%3).")
                       .arg(addr, 0, 16)
                       .arg(raw.size())
                       .arg(QString::fromLatin1(dc::stringDeobfMethodName(method))));
        return;
    }
    for (const auto& ds : recovered) {
        QString preview = QString::fromUtf8(ds.text.data(),
                                            static_cast<qsizetype>(ds.text.size()));
        preview.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
        preview.replace(QLatin1Char('\r'), QStringLiteral("\\r"));
        preview.replace(QLatin1Char('\t'), QStringLiteral("\\t"));
        appendLine(QStringLiteral("  0x%1  [%2] (conf=%3) \"%4\"")
                       .arg(ds.targetAddr, 0, 16)
                       .arg(QString::fromStdString(ds.method))
                       .arg(ds.confidence, 0, 'f', 2)
                       .arg(preview));
    }
}
