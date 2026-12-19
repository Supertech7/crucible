#include "AiAssistDock.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QToolButton>
#include <QTextCursor>
#include <QVBoxLayout>
#include <QWidget>

namespace {

QString resolveModelWorkbookPath() {
    return qEnvironmentVariable("CRUCIBLE_MODEL_WORKBOOK").trimmed();
}

const char* workbookReaderScript() {
    static const char* kScript =
        "import sys, zipfile, xml.etree.ElementTree as ET\n"
        "ns = {'m': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}\n"
        "with zipfile.ZipFile(sys.argv[1]) as z:\n"
        "    ss = []\n"
        "    if 'xl/sharedStrings.xml' in z.namelist():\n"
        "        for si in ET.fromstring(z.read('xl/sharedStrings.xml')).findall('m:si', ns):\n"
        "            ss.append(''.join(t.text or '' for t in si.iter('{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t')))\n"
        "    wb = ET.fromstring(z.read('xl/workbook.xml'))\n"
        "    rels = {r.attrib['Id']: r.attrib['Target'] for r in ET.fromstring(z.read('xl/_rels/workbook.xml.rels'))}\n"
        "    sheets = []\n"
        "    for s in wb.findall('.//m:sheet', ns):\n"
        "        rel = rels[s.attrib['{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id']].lstrip('/')\n"
        "        target = rel if rel.startswith('xl/') else 'xl/' + rel\n"
        "        sheets.append((s.attrib['name'], target))\n"
        "    sheets.sort(key=lambda x: (0 if x[0] == 'Cyber Models' else 1))\n"
        "    seen = set()\n"
        "    for name, target in sheets:\n"
        "        if target not in z.namelist(): continue\n"
        "        col_id = None\n"
        "        for row in ET.fromstring(z.read(target)).findall('.//m:sheetData/m:row', ns):\n"
        "            cells = {}\n"
        "            for c in row.findall('m:c', ns):\n"
        "                ref = ''.join(ch for ch in c.attrib.get('r','') if ch.isalpha())\n"
        "                t = c.attrib.get('t')\n"
        "                v = c.find('m:v', ns)\n"
        "                if t == 's' and v is not None: val = ss[int(v.text)]\n"
        "                elif t == 'inlineStr': val = ''.join(x.text or '' for x in c.iter('{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t'))\n"
        "                elif v is not None and v.text is not None: val = v.text\n"
        "                else: val = ''\n"
        "                cells[ref] = val.strip()\n"
        "            if col_id is None:\n"
        "                for ref, val in cells.items():\n"
        "                    if val == 'Full Model ID': col_id = ref; break\n"
        "            elif col_id in cells and cells[col_id]:\n"
        "                m = cells[col_id]\n"
        "                if m not in seen:\n"
        "                    seen.add(m)\n"
        "                    print(m)\n";
    return kScript;
}

// Bounds on attached context: ~3k tokens of C, ~200 disasm lines.
// Oversized functions are truncated with a visible "[...]" marker.
constexpr int kMaxDecompileChars = 12000;
constexpr int kMaxDisasmLines = 200;
constexpr int kMaxDisasmChars = 8000;
// Conversation memory kept for subsequent requests (question/answer
// pairs; context is rebuilt fresh per send and not stored).
constexpr int kMaxHistoryPairs = 20;

}  // namespace

AiAssistDock::AiAssistDock(QWidget* parent)
    : QDockWidget(QStringLiteral("AI Assist"), parent),
      ai_(new AiAssist(this)) {
    setObjectName(QStringLiteral("AiAssistDock"));
    ai_->loadSettings();
    buildUi();
    loadConfigIntoUi();

    connect(ai_, &AiAssist::chatPartial, this,
            &AiAssistDock::onChatPartial);
    connect(ai_, &AiAssist::chatFinished, this,
            &AiAssistDock::onChatFinished);
    connect(ai_, &AiAssist::connectionTestFinished, this,
            &AiAssistDock::onTestFinished);
    connect(settingsToggle_, &QToolButton::toggled, this,
            [this](bool open) {
                settingsOpen_ = open;
                if (open && !workbookLoadedOnce_) {
                    workbookLoadedOnce_ = true;
                    loadWorkbookModels(false);
                }
                updateReadyState();
            });
    updateReadyState();
}

void AiAssistDock::setController(WorkspaceController* controller) {
    controller_ = controller;
}

void AiAssistDock::setCurrentFunction(dc::Addr addr) {
    currentAddr_ = addr;
    contextLabel_->setText(
        addr != 0
            ? QStringLiteral("context target: function 0x%1")
                  .arg(addr, 0, 16)
            : QStringLiteral("context target: none"));
    const bool hasTarget = addr != 0 && controller_ != nullptr;
    if (applyRenameBtn_) applyRenameBtn_->setEnabled(hasTarget);
    if (applyCommentBtn_) applyCommentBtn_->setEnabled(hasTarget);
}

void AiAssistDock::buildUi() {
    auto* box = new QWidget(this);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);

    stateLabel_ = new QLabel(box);
    stateLabel_->setWordWrap(true);
    layout->addWidget(stateLabel_);

    settingsToggle_ = new QToolButton(box);
    settingsToggle_->setText(QStringLiteral("Provider settings"));
    settingsToggle_->setCheckable(true);
    settingsToggle_->setAutoRaise(true);
    settingsToggle_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    layout->addWidget(settingsToggle_);

    settingsWidget_ = new QWidget(box);
    auto* grid = new QGridLayout(settingsWidget_);
    grid->setContentsMargins(0, 0, 0, 0);
    grid->setSpacing(4);
    int row = 0;

    enabledBox_ = new QCheckBox(QStringLiteral("Enable AI Assist"),
                                settingsWidget_);
    grid->addWidget(enabledBox_, row++, 0, 1, 2);

    grid->addWidget(new QLabel(QStringLiteral("Provider"),
                               settingsWidget_),
                    row, 0);
    providerBox_ = new QComboBox(settingsWidget_);
    providerBox_->addItem(QStringLiteral("OpenAI-compatible "
                                         "(/chat/completions)"));
    providerBox_->addItem(QStringLiteral("Anthropic (/v1/messages)"));
    providerBox_->addItem(QStringLiteral("OrcaRouter "
                                         "(https://api.orcarouter.ai/v1)"));
    grid->addWidget(providerBox_, row++, 1);

    grid->addWidget(new QLabel(QStringLiteral("Base URL"),
                               settingsWidget_),
                    row, 0);
    urlEdit_ = new QLineEdit(settingsWidget_);
    urlEdit_->setPlaceholderText(
        QStringLiteral("https://api.openai.com/v1  or  "
                       "http://localhost:11434/v1  or  "
                       "https://api.anthropic.com"));
    grid->addWidget(urlEdit_, row++, 1);

    grid->addWidget(new QLabel(QStringLiteral("Model"),
                               settingsWidget_),
                    row, 0);
    auto* modelRow = new QHBoxLayout;
    modelRow->setContentsMargins(0, 0, 0, 0);
    modelRow->setSpacing(4);
    modelBox_ = new QComboBox(settingsWidget_);
    modelBox_->setEditable(true);
    modelBox_->setInsertPolicy(QComboBox::NoInsert);
    modelBox_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    if (auto* le = modelBox_->lineEdit()) {
        le->setPlaceholderText(QStringLiteral("e.g. orcarouter/free, orca/orcacyber-ultra-1.0"));
    }
    reloadModelsBtn_ = new QToolButton(settingsWidget_);
    reloadModelsBtn_->setText(QStringLiteral("↻"));
    reloadModelsBtn_->setToolTip(
        QStringLiteral("Reload models from %1").arg(resolveModelWorkbookPath()));
    modelRow->addWidget(modelBox_, 1);
    modelRow->addWidget(reloadModelsBtn_);
    grid->addLayout(modelRow, row++, 1);

    grid->addWidget(new QLabel(QStringLiteral("API key"),
                               settingsWidget_),
                    row, 0);
    keyEdit_ = new QLineEdit(settingsWidget_);
    keyEdit_->setEchoMode(QLineEdit::Password);
    keyEdit_->setPlaceholderText(
        QStringLiteral("stored in QSettings only — sent as the auth "
                       "header, never in request bodies"));
    grid->addWidget(keyEdit_, row++, 1);

    grid->addWidget(new QLabel(QStringLiteral("System prompt"),
                               settingsWidget_),
                    row, 0);
    sysPromptEdit_ = new QLineEdit(settingsWidget_);
    sysPromptEdit_->setPlaceholderText(
        QStringLiteral("optional — e.g. 'You are a reverse-engineering "
                       "assistant.'"));
    grid->addWidget(sysPromptEdit_, row++, 1);

    streamBox_ = new QCheckBox(
        QStringLiteral("Stream responses (SSE)"), settingsWidget_);
    streamBox_->setToolTip(
        QStringLiteral("Show reply tokens as they arrive. Providers "
                       "that don't support streaming simply answer in "
                       "one piece — no configuration needed."));
    grid->addWidget(streamBox_, row++, 0, 1, 2);

    auto* btnRow = new QHBoxLayout;
    saveBtn_ = new QPushButton(QStringLiteral("Save"), settingsWidget_);
    testBtn_ = new QPushButton(QStringLiteral("Test connection"),
                               settingsWidget_);
    btnRow->addWidget(saveBtn_);
    btnRow->addWidget(testBtn_);
    btnRow->addStretch(1);
    grid->addLayout(btnRow, row++, 0, 1, 2);

    layout->addWidget(settingsWidget_);

    auto* attachRow = new QHBoxLayout;
    attachDecompBox_ = new QCheckBox(
        QStringLiteral("Attach decompiled C"), box);
    attachDecompBox_->setChecked(true);
    attachDisasmBox_ = new QCheckBox(QStringLiteral("Attach disassembly"),
                                     box);
    attachRow->addWidget(attachDecompBox_);
    attachRow->addWidget(attachDisasmBox_);
    attachRow->addStretch(1);
    layout->addLayout(attachRow);

    contextLabel_ = new QLabel(box);
    contextLabel_->setWordWrap(true);
    layout->addWidget(contextLabel_);

    chat_ = new QPlainTextEdit(box);
    chat_->setReadOnly(true);
    chat_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    chat_->setPlaceholderText(
        QStringLiteral("AI assistant transcript — appears here once a "
                       "provider is configured and you send a message."));
    layout->addWidget(chat_, 1);

    auto* inputRow = new QHBoxLayout;
    input_ = new QLineEdit(box);
    input_->setPlaceholderText(
        QStringLiteral("Ask about the current function…"));
    input_->setEnabled(false);
    sendBtn_ = new QPushButton(QStringLiteral("Send"), box);
    sendBtn_->setEnabled(false);
    stopBtn_ = new QPushButton(QStringLiteral("Stop"), box);
    stopBtn_->setEnabled(false);
    inputRow->addWidget(input_, 1);
    inputRow->addWidget(sendBtn_);
    inputRow->addWidget(stopBtn_);
    layout->addLayout(inputRow);

    auto* actionRow = new QHBoxLayout;
    applyRenameBtn_ = new QPushButton(QStringLiteral("Apply Rename…"), box);
    applyRenameBtn_->setToolTip(QStringLiteral(
        "Rename the active function using a suggested name (asks confirmation)"));
    applyRenameBtn_->setEnabled(false);
    applyCommentBtn_ = new QPushButton(QStringLiteral("Add Comment…"), box);
    applyCommentBtn_->setToolTip(QStringLiteral(
        "Save the selected AI text (or latest reply) as a comment on the active function"));
    applyCommentBtn_->setEnabled(false);
    actionRow->addWidget(applyRenameBtn_);
    actionRow->addWidget(applyCommentBtn_);
    actionRow->addStretch(1);
    layout->addLayout(actionRow);

    setWidget(box);

    connect(providerBox_,
            QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            [this](int idx) {
                if (idx == 2) {
                    const QString curUrl = urlEdit_->text().trimmed();
                    if (curUrl.isEmpty() ||
                        curUrl == QLatin1String("https://api.openai.com/v1") ||
                        curUrl == QLatin1String("https://api.anthropic.com")) {
                        urlEdit_->setText(
                            QString::fromLatin1(AiAssist::kOrcaRouterBaseUrl));
                    }
                    if (modelBox_->currentText().trimmed().isEmpty()) {
                        modelBox_->setCurrentText(QString::fromLatin1(
                            AiAssist::kOrcaRouterDefaultModel));
                    }
                    urlEdit_->setPlaceholderText(
                        QString::fromLatin1(AiAssist::kOrcaRouterBaseUrl));
                    if (auto* le = modelBox_->lineEdit()) {
                        le->setPlaceholderText(QStringLiteral(
                            "e.g. orcarouter/free, orcarouter/auto, "
                            "orca/orcacyber-ultra-1.0"));
                    }
                } else {
                    urlEdit_->setPlaceholderText(
                        QStringLiteral("https://api.openai.com/v1  or  "
                                       "http://localhost:11434/v1  or  "
                                       "https://api.anthropic.com"));
                    if (auto* le = modelBox_->lineEdit()) {
                        le->setPlaceholderText(
                            QStringLiteral("e.g. gpt-4o-mini"));
                    }
                }
            });
    connect(reloadModelsBtn_, &QToolButton::clicked, this,
            [this]() { loadWorkbookModels(true); });
    connect(input_, &QLineEdit::returnPressed, this,
            &AiAssistDock::sendMessage);
    connect(sendBtn_, &QPushButton::clicked, this,
            &AiAssistDock::sendMessage);
    connect(stopBtn_, &QPushButton::clicked, this, [this] {
        // Aborted replies complete with error "cancelled"; the
        // onChatFinished path logs it and re-enables the input row.
        ai_->cancelAll();
    });
    connect(applyRenameBtn_, &QPushButton::clicked, this,
            &AiAssistDock::applySuggestedRename);
    connect(applyCommentBtn_, &QPushButton::clicked, this,
            &AiAssistDock::applySuggestedComment);
    connect(saveBtn_, &QPushButton::clicked, this, [this] {
        saveConfigFromUi();
        emit statusMessage(QStringLiteral("AI Assist settings saved"));
    });
    connect(testBtn_, &QPushButton::clicked, this, [this] {
        saveConfigFromUi();
        if (!ai_->testConnection())
            appendTranscript(
                QStringLiteral("AI Assist"),
                QStringLiteral("[connection test skipped — provider "
                               "not ready]"));
    });
}

void AiAssistDock::loadWorkbookModels(bool notifyStatus) {
    const QString path = resolveModelWorkbookPath();
    if (path.isEmpty()) {
        reloadModelsBtn_->setToolTip(QStringLiteral(
            "Set CRUCIBLE_MODEL_WORKBOOK to load model IDs from an .xlsx workbook"));
        if (notifyStatus) {
            emit statusMessage(QStringLiteral(
                "AI Assist: CRUCIBLE_MODEL_WORKBOOK is not set"));
        }
        return;
    }
    if (!QFileInfo::exists(path)) {
        reloadModelsBtn_->setToolTip(
            QStringLiteral("Model workbook not found: %1").arg(path));
        if (notifyStatus) {
            emit statusMessage(
                QStringLiteral("AI Assist: workbook not found: %1").arg(path));
        }
        return;
    }
    if (modelLoaderProc_) {
        return;  // Load already in flight.
    }
    reloadModelsBtn_->setEnabled(false);
    reloadModelsBtn_->setToolTip(
        QStringLiteral("Loading models from %1...").arg(path));
    startWorkbookLoader(path,
                        {QStringLiteral("python"), QStringLiteral("python3")},
                        notifyStatus);
}

void AiAssistDock::startWorkbookLoader(const QString& workbookPath,
                                       const QStringList& candidates,
                                       bool notifyStatus) {
    if (candidates.isEmpty()) {
        applyWorkbookModels(workbookPath, {}, notifyStatus);
        return;
    }
    const QString py = candidates.first();
    const QStringList rest = candidates.mid(1);
    auto* proc = new QProcess(this);
    modelLoaderProc_ = proc;

    connect(proc, &QProcess::errorOccurred, this,
            [this, proc, workbookPath, rest, notifyStatus](
                QProcess::ProcessError err) {
                if (err != QProcess::FailedToStart || modelLoaderProc_ != proc)
                    return;
                modelLoaderProc_ = nullptr;
                proc->deleteLater();
                startWorkbookLoader(workbookPath, rest, notifyStatus);
            });

    connect(proc,
            qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this, proc, workbookPath, rest, notifyStatus](
                int exitCode, QProcess::ExitStatus exitStatus) {
                if (modelLoaderProc_ != proc) return;
                modelLoaderProc_ = nullptr;
                const QString stdoutText =
                    QString::fromUtf8(proc->readAllStandardOutput());
                proc->deleteLater();
                if (exitStatus != QProcess::NormalExit || exitCode != 0) {
                    startWorkbookLoader(workbookPath, rest, notifyStatus);
                    return;
                }
                QStringList out;
                for (const QString& line :
                     stdoutText.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                    const QString trimmed = line.trimmed();
                    if (!trimmed.isEmpty()) out << trimmed;
                }
                applyWorkbookModels(workbookPath, out, notifyStatus);
            });

    proc->start(py, {QStringLiteral("-c"),
                     QString::fromLatin1(workbookReaderScript()),
                     workbookPath});
}

void AiAssistDock::applyWorkbookModels(const QString& workbookPath,
                                       const QStringList& models,
                                       bool notifyStatus) {
    const QString current = modelBox_->currentText();
    modelBox_->blockSignals(true);
    modelBox_->clear();
    if (!models.isEmpty()) {
        modelBox_->addItems(models);
    }
    modelBox_->setCurrentText(current);
    modelBox_->blockSignals(false);
    reloadModelsBtn_->setEnabled(true);
    reloadModelsBtn_->setToolTip(
        models.isEmpty()
            ? QStringLiteral("Reload models from %1 (no models loaded)")
                  .arg(workbookPath)
            : QStringLiteral("Reload models from %1 (%2 loaded)")
                  .arg(workbookPath)
                  .arg(models.size()));
    if (notifyStatus) {
        emit statusMessage(
            models.isEmpty()
                ? QStringLiteral("AI Assist: no models found in %1")
                      .arg(workbookPath)
                : QStringLiteral("AI Assist: loaded %1 model(s) from %2")
                      .arg(models.size())
                      .arg(workbookPath));
    }
}

void AiAssistDock::loadConfigIntoUi() {
    const AiAssist::Config& c = ai_->config();
    enabledBox_->setChecked(c.enabled);
    const int idx = c.provider == AiAssist::Provider::Anthropic    ? 1
                    : c.provider == AiAssist::Provider::OrcaRouter ? 2
                                                                   : 0;
    providerBox_->setCurrentIndex(idx);
    urlEdit_->setText(c.baseUrl);
    modelBox_->setCurrentText(c.model);
    keyEdit_->setText(c.apiKey);
    sysPromptEdit_->setText(c.systemPrompt);
    streamBox_->setChecked(c.streaming);
}

void AiAssistDock::saveConfigFromUi() {
    AiAssist::Config c = ai_->config();
    c.enabled = enabledBox_->isChecked();
    const int idx = providerBox_->currentIndex();
    c.provider = idx == 1   ? AiAssist::Provider::Anthropic
                 : idx == 2 ? AiAssist::Provider::OrcaRouter
                            : AiAssist::Provider::OpenAiCompatible;
    c.baseUrl = urlEdit_->text().trimmed();
    c.model = modelBox_->currentText().trimmed();
    c.apiKey = keyEdit_->text();  // password field; stored via QSettings
    c.systemPrompt = sysPromptEdit_->text().trimmed();
    c.streaming = streamBox_->isChecked();
    ai_->setConfig(c);
    ai_->saveSettings();
    updateReadyState();
}

void AiAssistDock::updateReadyState() {
    const bool ready = ai_->isReady();
    const AiAssist::Config& c = ai_->config();
    if (ready) {
        const QString provLabel =
            c.provider == AiAssist::Provider::Anthropic
                ? QStringLiteral("anthropic")
                : c.provider == AiAssist::Provider::OrcaRouter
                      ? QStringLiteral("orcarouter")
                      : QStringLiteral("openai-compatible");
        stateLabel_->setText(
            QStringLiteral("Ready — %1 @ %2 (%3)")
                .arg(c.model, c.baseUrl, provLabel));
    } else {
        stateLabel_->setText(QStringLiteral(
            "AI Assist is disabled. Expand Provider settings, pick a "
            "provider, set base URL + model, tick Enable, then Save. "
            "Nothing is sent anywhere until you press Send."));
    }
    const bool busy = inFlight_ != 0;
    input_->setEnabled(ready && !busy);
    sendBtn_->setEnabled(ready && !busy);
    stopBtn_->setEnabled(busy);
    testBtn_->setEnabled(ready);
    saveBtn_->setEnabled(true);
    // Unconfigured panels show the settings block expanded — that is
    // the "configure provider" empty state.
    settingsWidget_->setVisible(settingsOpen_ || !ready);
}

QString AiAssistDock::buildContext(QString* note) const {
    QStringList parts;
    QString out;
    if (!controller_ || currentAddr_ == 0 ||
        !controller_->hasImage()) {
        *note = QStringLiteral("no function selected");
        return {};
    }

    QString name;
    for (const auto& f : controller_->functions()) {
        if (f.addr == currentAddr_) {
            name = f.name;
            break;
        }
    }

    if (attachDecompBox_->isChecked()) {
        QString err;
        const auto doc =
            controller_->decompileFunction(currentAddr_, &err);
        const QString cText =
            doc ? QString::fromUtf8(doc->text.data(),
                                   static_cast<qsizetype>(doc->text.size()))
                : QString();
        if (!cText.isEmpty()) {
            QString body = cText;
            const bool truncated = body.size() > kMaxDecompileChars;
            if (truncated) body = body.left(kMaxDecompileChars);
            parts << QStringLiteral("decompiled C: %1 chars%2")
                         .arg(body.size())
                         .arg(truncated
                                  ? QStringLiteral(" (truncated)")
                                  : QString());
            out += QStringLiteral("<decompiled_c>\n") + body;
            if (truncated)
                out += QStringLiteral("\n[… truncated to %1 chars …]")
                           .arg(kMaxDecompileChars);
            out += QStringLiteral("\n</decompiled_c>\n");
        } else {
            parts << QStringLiteral("decompile failed: %1")
                         .arg(err.isEmpty()
                                  ? QStringLiteral("unknown error")
                                  : err);
        }
    }

    if (attachDisasmBox_->isChecked()) {
        const auto lines =
            controller_->disassembleFunction(currentAddr_);
        QStringList rows;
        int chars = 0;
        bool truncated = false;
        for (const auto& l : lines) {
            if (rows.size() >= kMaxDisasmLines ||
                chars > kMaxDisasmChars) {
                truncated = true;
                break;
            }
            const QString row = QStringLiteral("0x%1  %2  %3")
                                    .arg(l.addr, 0, 16)
                                    .arg(l.bytes, -14)
                                    .arg(l.text);
            chars += row.size();
            rows << row;
        }
        if (!rows.isEmpty()) {
            parts << QStringLiteral("disassembly: %1 lines%2")
                         .arg(rows.size())
                         .arg(truncated
                                  ? QStringLiteral(" (truncated)")
                                  : QString());
            out += QStringLiteral("<disassembly>\n") +
                   rows.join(QLatin1Char('\n'));
            if (truncated) out += QStringLiteral("\n[… truncated …]");
            out += QStringLiteral("\n</disassembly>\n");
        }
    }

    if (out.isEmpty()) {
        *note = QStringLiteral("context checkboxes attached nothing");
        return {};
    }
    *note = parts.join(QStringLiteral(" + "));
    return QStringLiteral("<function_context name=\"%1\" "
                          "addr=\"0x%2\">\n%3</function_context>")
        .arg(name.isEmpty() ? QStringLiteral("?") : name)
        .arg(currentAddr_, 0, 16)
        .arg(out);
}

QString AiAssistDock::transcriptText() const {
    return chat_->toPlainText();
}

void AiAssistDock::appendTranscript(const QString& who,
                                    const QString& text) {
    chat_->appendPlainText(QStringLiteral("%1:\n%2\n")
                               .arg(who, text));
}

void AiAssistDock::onChatPartial(quint64 requestId,
                                 const QString& textSoFar) {
    if (requestId != inFlight_) return;  // stale/unknown id
    if (streamPos_ < 0) {
        // Open the assistant bubble once; every later partial rewrites
        // its content in place (the signal carries cumulative text).
        appendTranscript(QStringLiteral("Assistant (AI generated)"),
                         QString());
        QTextCursor cur = chat_->textCursor();
        cur.movePosition(QTextCursor::End);
        streamPos_ = cur.position();
    }
    setStreamText(textSoFar);
}

void AiAssistDock::setStreamText(const QString& text) {
    if (streamPos_ < 0) return;
    QTextCursor cur(chat_->document());
    cur.setPosition(streamPos_);
    cur.movePosition(QTextCursor::End, QTextCursor::KeepAnchor);
    cur.insertText(text);
    chat_->setTextCursor(cur);
    chat_->ensureCursorVisible();
}

void AiAssistDock::sendMessage() {
    if (!ai_->isReady() || inFlight_ != 0) return;
    const QString question = input_->text().trimmed();
    if (question.isEmpty()) return;

    QString note;
    const QString context = buildContext(&note);
    QString content = question;
    if (!context.isEmpty()) content = context + QLatin1Char('\n') +
                                          QLatin1Char('\n') + question;

    QList<AiAssist::ChatMessage> messages;
    messages.reserve(history_.size() + 1);
    for (const auto& h : history_)
        messages.append({h.first, h.second});
    messages.append({QStringLiteral("user"), content});

    const quint64 id = ai_->sendChat(messages);
    if (id == 0) {
        appendTranscript(QStringLiteral("AI Assist"),
                         QStringLiteral("[not sent — provider is not "
                                        "ready or input rejected]"));
        return;
    }
    inFlight_ = id;
    pendingQuestion_ = question;
    streamPos_ = -1;  // no stream bubble open for this request yet
    input_->clear();
    contextLabel_->setText(QStringLiteral("last send context: %1")
                               .arg(note));
    appendTranscript(QStringLiteral("You"), question);
    updateReadyState();
    emit statusMessage(QStringLiteral("AI Assist: waiting for %1…")
                           .arg(ai_->config().model));
}

void AiAssistDock::applySuggestedRename() {
    if (!controller_ || currentAddr_ == 0) {
        emit statusMessage(QStringLiteral("AI Assist: select a function first"));
        return;
    }
    QString suggestion;
    static const QRegularExpression kRenameRe(
        QStringLiteral(R"((?:rename(?:\s+to)?|name\s*[:=])\s*`?([A-Za-z_][A-Za-z0-9_]*)`?)"),
        QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch m = kRenameRe.match(lastReply_);
    if (m.hasMatch()) suggestion = m.captured(1);

    bool ok = false;
    const QString name = QInputDialog::getText(
        this, QStringLiteral("Apply AI Function Rename"),
        QStringLiteral("New name for function 0x%1:")
            .arg(currentAddr_, 0, 16),
        QLineEdit::Normal, suggestion, &ok);
    if (!ok || name.trimmed().isEmpty()) return;

    QString err;
    if (controller_->renameFunction(currentAddr_, name.trimmed(), &err)) {
        emit statusMessage(QStringLiteral("AI Assist: renamed 0x%1 → %2")
                               .arg(currentAddr_, 0, 16)
                               .arg(name.trimmed()));
    } else {
        emit statusMessage(QStringLiteral("AI Assist rename failed: %1").arg(err));
    }
}

void AiAssistDock::applySuggestedComment() {
    if (!controller_ || currentAddr_ == 0) {
        emit statusMessage(QStringLiteral("AI Assist: select a function first"));
        return;
    }
    QString seed = chat_->textCursor().selectedText().trimmed();
    seed.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    if (seed.isEmpty()) seed = lastReply_.trimmed();
    if (seed.size() > 500) seed = seed.left(500);

    bool ok = false;
    const QString text = QInputDialog::getMultiLineText(
        this, QStringLiteral("Add AI Comment"),
        QStringLiteral("Comment to attach at 0x%1:")
            .arg(currentAddr_, 0, 16),
        seed, &ok);
    if (!ok || text.trimmed().isEmpty()) return;

    QString err;
    if (controller_->addComment(currentAddr_, QStringLiteral("eol"),
                                text.trimmed(), &err)) {
        emit statusMessage(
            QStringLiteral("AI Assist: added comment at 0x%1")
                .arg(currentAddr_, 0, 16));
    } else {
        emit statusMessage(
            QStringLiteral("AI Assist comment failed: %1").arg(err));
    }
}

void AiAssistDock::onChatFinished(quint64 requestId, bool ok,
                                  const QString& reply,
                                  const QString& error) {
    if (requestId != inFlight_) return;  // stale/unknown id
    inFlight_ = 0;
    const QString question = pendingQuestion_;
    pendingQuestion_.clear();
    // A stream bubble (streamPos_ >= 0) already shows whatever text
    // arrived — including partial text on mid-stream errors. Only
    // non-streamed replies get appended as a fresh transcript block.
    const bool streamed = streamPos_ >= 0;
    streamPos_ = -1;
    updateReadyState();

    if (error == QLatin1String("cancelled")) {
        appendTranscript(QStringLiteral("AI Assist"),
                         QStringLiteral("[request cancelled]"));
        return;
    }
    if (!ok) {
        // On a streamed failure the bubble keeps the partial text and
        // this line records the error honestly underneath it.
        appendTranscript(QStringLiteral("AI Assist"),
                         QStringLiteral("[error] %1").arg(error));
        emit statusMessage(QStringLiteral("AI Assist error: %1")
                               .arg(error));
        return;
    }
    lastReply_ = reply;

    if (!streamed)
        appendTranscript(QStringLiteral("Assistant (AI generated)"),
                         reply);
    history_.append({QStringLiteral("user"), question});
    history_.append({QStringLiteral("assistant"), reply});
    while (history_.size() > 2 * kMaxHistoryPairs)
        history_.removeFirst();
}

void AiAssistDock::onTestFinished(bool ok, const QString& detail) {
    appendTranscript(
        QStringLiteral("AI Assist"),
        QStringLiteral("[connection test] %1: %2")
            .arg(ok ? QStringLiteral("ok")
                    : QStringLiteral("failed"),
                 detail));
    emit statusMessage(QStringLiteral("AI Assist connection test: %1")
                           .arg(detail));
}
