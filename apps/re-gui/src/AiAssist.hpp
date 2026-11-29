#pragma once

// AiAssist — provider-agnostic LLM chat adapter behind the AI Assist
// dock (Phase 7). Two wire formats are supported: "openai"
// (OpenAI-compatible POST {base}/chat/completions — OpenAI, Azure-
// style gateways, LM Studio, Ollama /v1, OpenRouter, …) and
// "anthropic" (Messages API POST {base}/v1/messages). Adding a
// provider is a new Provider enum value plus a request-body/response
// mapper in the .cpp; the dock and async plumbing stay unchanged.
//
// All requests run on QNetworkAccessManager — the GUI thread never
// blocks. Completions arrive via chatFinished/connectionTestFinished
// tagged with a request id so the dock can drop stale replies.
//
// The API key lives only in the in-memory Config and in
// QSettings("dc","re-gui") group "aiAssist". It is sent solely as the
// provider's auth header (Authorization: Bearer / x-api-key) and is
// never written into request bodies, the chat transcript, or logs.

#include <QList>
#include <QObject>
#include <QPair>
#include <QSet>

class QNetworkAccessManager;
class QNetworkReply;
class QNetworkRequest;
class QSettings;

class AiAssist : public QObject {
    Q_OBJECT

public:
    enum class Provider { OpenAiCompatible, Anthropic };

    // One chat turn. `role` is "user" or "assistant" for OpenAI-style
    // payloads; "system" entries are folded into the Anthropic `system`
    // field (and passed through as a system message for OpenAI).
    struct ChatMessage {
        QString role;
        QString content;
    };

    struct Config {
        bool enabled = false;
        Provider provider = Provider::OpenAiCompatible;
        QString baseUrl;        // e.g. https://api.openai.com/v1
        QString model;          // e.g. gpt-4o-mini, claude-sonnet-4-5
        QString apiKey;         // auth header only — never in bodies/logs
        QString systemPrompt;   // optional; empty = provider default
        int timeoutMs = 120000;
        int maxTokens = 4096;   // Anthropic requires max_tokens
    };

    explicit AiAssist(QObject* parent = nullptr);

    const Config& config() const { return config_; }
    void setConfig(const Config& config);

    // Ready to send: enabled with a non-empty http(s) base URL and
    // model. The API key may be empty — local servers (LM Studio,
    // Ollama) typically accept unauthenticated requests.
    bool isReady() const;
    static bool isValidBaseUrl(const QString& url);

    // Async chat. `messages` is the full turn list, oldest first; the
    // last entry must be a non-empty "user" message. Returns a request
    // id (>0) or 0 when rejected (not ready / bad input) — rejected
    // calls emit nothing. Exactly one chatFinished is emitted per
    // accepted id, including "cancelled" after cancelAll().
    quint64 sendChat(const QList<ChatMessage>& messages);
    // Aborts every in-flight request; their completions are dropped
    // (each still emits chatFinished with error "cancelled").
    void cancelAll();

    // Async connectivity probe: GET <base>/models with the same auth
    // headers a chat request would carry. Always emits exactly one
    // connectionTestFinished; returns false only when not ready.
    bool testConnection();

    // Persistence under group "aiAssist". The default (nullptr) is
    // QSettings("dc","re-gui") — the same store MainWindow uses for
    // geometry. Passing a QSettings lets selftests round-trip through
    // a temp INI without touching real config.
    void loadSettings(QSettings* settings = nullptr);
    void saveSettings(QSettings* settings = nullptr);

signals:
    void chatFinished(quint64 requestId, bool ok,
                      const QString& reply, const QString& error);
    void connectionTestFinished(bool ok, const QString& detail);

private:
    QString endpointFor(const QString& leaf) const;
    void applyAuth(QNetworkRequest& request) const;
    QByteArray buildRequestBody(const QList<ChatMessage>& messages,
                                QString* error) const;
    void finishReply(QNetworkReply* reply, quint64 requestId);

    QNetworkAccessManager* net_;
    Config config_;
    quint64 nextId_ = 1;
    // In-flight chat POSTs tagged by request id, plus the single
    // in-flight connectivity probe (nullptr when idle).
    QList<QPair<quintptr, QNetworkReply*>> pending_;
    QNetworkReply* testReply_ = nullptr;
};
