#pragma once

// ScriptDock — lightweight embedded interactive scripting console dock
// backed directly by WorkspaceController* (no external Python runtime).
//
// Provides:
//   - Read-only monospace output transcript
//   - Single-line command input with Up/Down history and Run button
//   - Toggleable multi-line script editor ("Run Script", '#' comments)
//
// Built-in commands: help, funcs, strings, rename, comment, xrefs, sig, deobf, clear.

#include "WorkspaceController.hpp"

#include <QDockWidget>
#include <QStringList>

class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QToolButton;
class QWidget;

class ScriptDock : public QDockWidget {
    Q_OBJECT

public:
    explicit ScriptDock(QWidget* parent = nullptr);

    void setController(WorkspaceController* controller);

    // Executes a single command line (or '#' comment) and appends output.
    void executeCommand(const QString& line);
    // Executes a multi-line script line by line (blank and '#' lines skipped).
    void executeScript(const QString& script);
    // Loads and executes a script file from disk.
    bool runScriptFile(const QString& path, QString* error = nullptr);

    QString transcriptText() const;

signals:
    void statusMessage(const QString& text);

protected:
    bool eventFilter(QObject* obj, QEvent* event) override;

private:
    void buildUi();
    void runInputLine();
    void runScriptEditor();
    void loadScriptDialog();
    void saveScriptDialog();
    void appendLine(const QString& text);
    void pushHistory(const QString& line);

    void cmdHelp();
    void cmdFuncs(const QString& filter);
    void cmdStrings(const QString& filter);
    void cmdRename(const QString& args);
    void cmdComment(const QString& args);
    void cmdXrefs(const QString& args);
    void cmdSig(const QString& args);
    void cmdDeobf(const QString& args);

    WorkspaceController* controller_ = nullptr;

    QPlainTextEdit* output_ = nullptr;
    QLineEdit* input_ = nullptr;
    QPushButton* runBtn_ = nullptr;
    QToolButton* scriptToggle_ = nullptr;
    QWidget* scriptPanel_ = nullptr;
    QPlainTextEdit* scriptEdit_ = nullptr;
    QPushButton* loadScriptBtn_ = nullptr;
    QPushButton* saveScriptBtn_ = nullptr;
    QPushButton* runScriptBtn_ = nullptr;

    QStringList history_;
    int historyIndex_ = 0;
};
