#pragma once

// AiAssistDock — Phase 7 chat panel for talking to an LLM about the
// active function's decompilation. Owns an AiAssist adapter (real
// HTTP only — OpenAI-compatible /chat/completions and Anthropic
// /v1/messages) and stays disabled until the user configures and
// enables a provider in the collapsible settings block.
//
// Nothing leaves the machine unless the user presses Send: context
// (decompiled C and/or linear disassembly of the current function) is
// attached per-message behind checkboxes, truncated to a bounded size
// with a visible note. Assistant replies are prefixed "Assistant (AI
// generated)" in the transcript and are never applied back to the
// database — suggestions are text only.
//
// History is capped at kMaxHistoryTurns question/answer pairs to keep
// request bodies bounded; each user turn stores only the typed
// question (context is rebuilt fresh per send).

#include "AiAssist.hpp"
#include "WorkspaceController.hpp"

#include <QDockWidget>
#include <QList>
#include <QPair>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProcess;
class QPushButton;
class QToolButton;

class AiAssistDock : public QDockWidget {
    Q_OBJECT

public:
    explicit AiAssistDock(QWidget* parent = nullptr);

    void setController(WorkspaceController* controller);
    // Function the "attach context" checkboxes describe; 0 = none.
    // Called by the host on every function activation.
    void setCurrentFunction(dc::Addr addr);

    // Adapter access for the --selftest-gui smoke path.
    AiAssist* assist() const { return ai_; }
    // Transcript contents for selftest assertions.
    QString transcriptText() const;

signals:
    // Forwarded to the host status bar (same pattern as DiffDock).
    void statusMessage(const QString& text);

private:
    void buildUi();
    void loadConfigIntoUi();
    void saveConfigFromUi();
    void loadWorkbookModels(bool notifyStatus = false);
    void startWorkbookLoader(const QString& workbookPath,
                             const QStringList& candidates,
                             bool notifyStatus);
    void applyWorkbookModels(const QString& workbookPath,
                             const QStringList& models,
                             bool notifyStatus);
    void updateReadyState();
    // Fresh context block for the current function, or empty.
    QString buildContext(QString* note) const;
    void appendTranscript(const QString& who, const QString& text);
    void sendMessage();
    void onChatPartial(quint64 requestId, const QString& textSoFar);
    // Replaces the in-progress assistant bubble's text (streaming).
    void setStreamText(const QString& text);
    void applySuggestedRename();
    void applySuggestedComment();
    void onChatFinished(quint64 requestId, bool ok,
                        const QString& reply, const QString& error);
    void onTestFinished(bool ok, const QString& detail);

    WorkspaceController* controller_ = nullptr;
    dc::Addr currentAddr_ = 0;

    AiAssist* ai_ = nullptr;
    QPlainTextEdit* chat_ = nullptr;
    QLineEdit* input_ = nullptr;
    QPushButton* sendBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QPushButton* applyRenameBtn_ = nullptr;
    QPushButton* applyCommentBtn_ = nullptr;
    QPushButton* testBtn_ = nullptr;
    QPushButton* saveBtn_ = nullptr;
    QToolButton* settingsToggle_ = nullptr;
    QWidget* settingsWidget_ = nullptr;
    QCheckBox* enabledBox_ = nullptr;
    QCheckBox* streamBox_ = nullptr;
    QComboBox* providerBox_ = nullptr;
    QLineEdit* urlEdit_ = nullptr;
    QComboBox* modelBox_ = nullptr;
    QToolButton* reloadModelsBtn_ = nullptr;
    QLineEdit* keyEdit_ = nullptr;
    QLineEdit* sysPromptEdit_ = nullptr;
    QCheckBox* attachDecompBox_ = nullptr;
    QCheckBox* attachDisasmBox_ = nullptr;
    QLabel* stateLabel_ = nullptr;
    QLabel* contextLabel_ = nullptr;

    QList<QPair<QString, QString>> history_;  // (role, text) pairs
    QString pendingQuestion_;                 // user text of in-flight send
    QString lastReply_;                       // most recent successful AI reply
    quint64 inFlight_ = 0;
    // Document position where the in-progress streamed assistant
    // reply begins; -1 when no stream bubble is open. The bubble is
    // rewritten in place on every chatPartial (cumulative text).
    int streamPos_ = -1;
    bool settingsOpen_ = false;
    bool workbookLoadedOnce_ = false;
    QProcess* modelLoaderProc_ = nullptr;
};
