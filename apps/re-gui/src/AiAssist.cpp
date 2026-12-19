#include "AiAssist.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSettings>
#include <QUrl>

namespace {

// Human-facing provider label used in error strings.
QString providerName(AiAssist::Provider p) {
    switch (p) {
    case AiAssist::Provider::Anthropic:
        return QStringLiteral("anthropic");
    case AiAssist::Provider::OrcaRouter:
        return QStringLiteral("orcarouter");
    case AiAssist::Provider::OpenAiCompatible:
    default:
        return QStringLiteral("openai-compatible");
    }
}

// Trims an HTTP error body down to something safe to show in the chat
// transcript (provider error payloads are small JSON blobs).
QString bodySnippet(const QByteArray& body) {
    QString s = QString::fromUtf8(body).simplified();
    if (s.size() > 400) s = s.left(400) + QStringLiteral("…");
    return s;
}

// Pulls the assistant text out of a 2xx response body. Returns true
// on success with `out` filled; on failure `error` gets a readable
// reason (malformed JSON, missing field, provider error object).
bool extractReplyText(const QByteArray& body, AiAssist::Provider p,
                      QString* out, QString* error) {
    QJsonParseError parseErr{};
    const QJsonDocument doc =
        QJsonDocument::fromJson(body, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        *error = QStringLiteral("malformed JSON response: %1")
                     .arg(parseErr.errorString());
        return false;
    }
    const QJsonObject root = doc.object();

    // Provider-level error objects sometimes ride on a 200 (rare but
    // seen with gateways); surface them before shape checks.
    if (root.contains(QStringLiteral("error"))) {
        const QJsonValue ev = root.value(QStringLiteral("error"));
        QString msg;
        if (ev.isObject())
            msg = ev.toObject()
                      .value(QStringLiteral("message"))
                      .toString();
        else if (ev.isString())
            msg = ev.toString();
        if (!msg.isEmpty()) {
            *error = QStringLiteral("provider error: %1").arg(msg);
            return false;
        }
    }

    if (p == AiAssist::Provider::Anthropic) {
        // {"content":[{"type":"text","text":"…"}, …]}
        const QJsonArray content =
            root.value(QStringLiteral("content")).toArray();
        QString text;
        for (const QJsonValue& v : content) {
            const QJsonObject block = v.toObject();
            if (block.value(QStringLiteral("type")).toString() ==
                QLatin1String("text"))
                text += block.value(QStringLiteral("text")).toString();
        }
        if (text.isEmpty()) {
            *error = QStringLiteral(
                "response contained no text content blocks");
            return false;
        }
        *out = text;
        return true;
    }

    // OpenAI-compatible: {"choices":[{"message":{"content":…}}]}
    const QJsonArray choices =
        root.value(QStringLiteral("choices")).toArray();
    if (choices.isEmpty()) {
        *error = QStringLiteral("response contained no choices");
        return false;
    }
    const QJsonObject message =
        choices.first().toObject()
            .value(QStringLiteral("message"))
            .toObject();
    const QJsonValue content = message.value(QStringLiteral("content"));
    if (content.isString()) {
        *out = content.toString();
        return true;
    }
    if (content.isArray()) {
        // Some compatible servers return content-part arrays.
        QString text;
        for (const QJsonValue& v : content.toArray()) {
            const QJsonObject part = v.toObject();
            if (part.contains(QStringLiteral("text")))
                text += part.value(QStringLiteral("text")).toString();
        }
        if (!text.isEmpty()) {
            *out = text;
            return true;
        }
    }
    *error = QStringLiteral(
        "response has no choices[0].message.content text");
    return false;
}

}  // namespace

AiAssist::AiAssist(QObject* parent)
    : QObject(parent), net_(new QNetworkAccessManager(this)) {}

void AiAssist::setConfig(const Config& config) { config_ = config; }

bool AiAssist::isValidBaseUrl(const QString& url) {
    return url.startsWith(QLatin1String("http://")) ||
           url.startsWith(QLatin1String("https://"));
}

bool AiAssist::isReady() const {
    return config_.enabled && isValidBaseUrl(config_.baseUrl) &&
           !config_.model.trimmed().isEmpty();
}

QString AiAssist::endpointFor(const QString& leaf) const {
    QString base = config_.baseUrl.trimmed();
    while (base.endsWith(QLatin1Char('/'))) base.chop(1);
    if ((config_.provider == Provider::Anthropic ||
         config_.provider == Provider::OrcaRouter) &&
        !base.endsWith(QLatin1String("/v1")))
        base += QStringLiteral("/v1");
    return base + leaf;
}

void AiAssist::applyAuth(QNetworkRequest& request) const {
    if (!config_.apiKey.isEmpty()) {
        if (config_.provider == Provider::Anthropic) {
            request.setRawHeader("x-api-key", config_.apiKey.toUtf8());
            request.setRawHeader("anthropic-version",
                                 "2023-06-01");
        } else {
            request.setRawHeader(
                "Authorization",
                QByteArrayLiteral("Bearer ") +
                    config_.apiKey.toUtf8());
        }
    }
    request.setRawHeader("Accept", "application/json");
}

QByteArray AiAssist::buildRequestBody(
    const QList<ChatMessage>& messages, QString* error,
    bool stream) const {
    if (config_.provider == Provider::Anthropic) {
        // Messages API: system prompt is a top-level field; turns must
        // alternate user/assistant starting with user.
        QString system = config_.systemPrompt;
        QJsonArray turns;
        QString lastRole;
        for (const ChatMessage& m : messages) {
            if (m.role == QLatin1String("system")) {
                if (!m.content.isEmpty()) {
                    if (!system.isEmpty()) system += QLatin1Char('\n');
                    system += m.content;
                }
                continue;
            }
            const QString role =
                m.role == QLatin1String("assistant")
                    ? QStringLiteral("assistant")
                    : QStringLiteral("user");
            const QString content = m.content;
            if (role == lastRole && !turns.isEmpty()) {
                // Merge consecutive same-role turns — the API rejects
                // them and our history can produce them after trims.
                QJsonObject last = turns.last().toObject();
                last[QStringLiteral("content")] =
                    last.value(QStringLiteral("content")).toString() +
                    QStringLiteral("\n\n") + content;
                turns[turns.size() - 1] = last;
                continue;
            }
            turns.append(QJsonObject{
                {QStringLiteral("role"), role},
                {QStringLiteral("content"), content}});
            lastRole = role;
        }
        if (turns.isEmpty()) {
            *error = QStringLiteral("no user/assistant messages to send");
            return {};
        }
        if (turns.first().toObject()
                .value(QStringLiteral("role"))
                .toString() != QLatin1String("user")) {
            turns.prepend(QJsonObject{
                {QStringLiteral("role"), QStringLiteral("user")},
                {QStringLiteral("content"), QStringLiteral("(start)")}});
        }
        QJsonObject body{
            {QStringLiteral("model"), config_.model},
            {QStringLiteral("max_tokens"), config_.maxTokens},
            {QStringLiteral("messages"), turns},
            {QStringLiteral("stream"), stream}};
        if (!system.isEmpty())
            body[QStringLiteral("system")] = system;
        return QJsonDocument(body).toJson(QJsonDocument::Compact);
    }

    // OpenAI-compatible chat completions.
    QJsonArray turns;
    if (!config_.systemPrompt.trimmed().isEmpty())
        turns.append(QJsonObject{
            {QStringLiteral("role"), QStringLiteral("system")},
            {QStringLiteral("content"), config_.systemPrompt}});
    for (const ChatMessage& m : messages) {
        QString role = m.role;
        if (role != QLatin1String("user") &&
            role != QLatin1String("assistant") &&
            role != QLatin1String("system"))
            role = QStringLiteral("user");
        turns.append(QJsonObject{
            {QStringLiteral("role"), role},
            {QStringLiteral("content"), m.content}});
    }
    const QJsonObject body{
        {QStringLiteral("model"), config_.model},
        {QStringLiteral("messages"), turns},
        {QStringLiteral("stream"), stream}};
    return QJsonDocument(body).toJson(QJsonDocument::Compact);
}

quint64 AiAssist::sendChat(const QList<ChatMessage>& messages) {
    if (!isReady() || messages.isEmpty()) return 0;
    const ChatMessage& last = messages.last();
    if (last.role != QLatin1String("user") || last.content.isEmpty())
        return 0;

    QString bodyError;
    const QByteArray body =
        buildRequestBody(messages, &bodyError, config_.streaming);
    if (body.isEmpty()) return 0;

    const quint64 id = nextId_++;
    QNetworkRequest request(QUrl(endpointFor(
        config_.provider == Provider::Anthropic
            ? QStringLiteral("/messages")
            : QStringLiteral("/chat/completions"))));
    request.setHeader(QNetworkRequest::ContentTypeHeader,
                      QStringLiteral("application/json"));
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(config_.timeoutMs);
    applyAuth(request);

    QNetworkReply* reply =
        net_->post(request, body);
    pending_.append({static_cast<quintptr>(id), reply});

    if (config_.streaming) {
        // Incremental SSE parsing off readyRead — the GUI never waits
        // for finished() to show the first tokens. finishReply still
        // owns the terminal chatFinished emission.
        StreamState st;
        st.id = id;
        streams_.insert(reply, st);
        connect(reply, &QNetworkReply::readyRead, this,
                [this, reply]() { onStreamReady(reply); });
    }

    connect(reply, &QNetworkReply::finished, this,
            [this, reply, id]() { finishReply(reply, id); });
    return id;
}

bool AiAssist::testConnection() {
    if (!isReady()) return false;
    if (testReply_) testReply_->abort();  // old probe reports "cancelled"
    QNetworkRequest request(QUrl(endpointFor(QStringLiteral("/models"))));
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(config_.timeoutMs);
    applyAuth(request);

    QNetworkReply* reply = net_->get(request);
    testReply_ = reply;
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        if (testReply_ == reply) testReply_ = nullptr;
        const int status =
            reply->attribute(QNetworkRequest::HttpStatusCodeAttribute)
                .toInt();
        const QByteArray body = reply->readAll();
        const QString netErr = reply->errorString();
        const bool netFail =
            reply->error() != QNetworkReply::NoError;
        const bool cancelled =
            reply->error() == QNetworkReply::OperationCanceledError;
        reply->deleteLater();

        if (cancelled) {
            emit connectionTestFinished(false,
                                        QStringLiteral("cancelled"));
            return;
        }
        if (netFail) {
            emit connectionTestFinished(
                false, QStringLiteral("%1").arg(netErr));
            return;
        }
        if (status < 200 || status >= 300) {
            emit connectionTestFinished(
                false,
                QStringLiteral("HTTP %1: %2")
                    .arg(status)
                    .arg(bodySnippet(body)));
            return;
        }
                // Count listed models when the payload is the usual
                // {"data":[…]} / {"models":[…]} shape; otherwise just
                // report the byte size.
                const QJsonDocument doc =
                    QJsonDocument::fromJson(body);
                int count = -1;
                if (doc.isObject()) {
                    const QJsonObject root = doc.object();
                    if (root.contains(QStringLiteral("data")))
                        count = root.value(QStringLiteral("data"))
                                    .toArray()
                                    .size();
                    else if (root.contains(QStringLiteral("models")))
                        count = root.value(QStringLiteral("models"))
                                    .toArray()
                                    .size();
                }
                emit connectionTestFinished(
                    true,
                    count >= 0
                        ? QStringLiteral("ok — %1 model(s) listed")
                              .arg(count)
                        : QStringLiteral("ok (%1 bytes)")
                              .arg(body.size()));
            });
    return true;
}

void AiAssist::cancelAll() {
    const auto chats = pending_;
    pending_.clear();
    for (const auto& p : chats) {
        p.second->abort();
        // finishReply still runs (abort triggers finished) and emits
        // the "cancelled" completion so the dock can reset its UI.
    }
    if (testReply_) testReply_->abort();  // reports "cancelled" below
}

void AiAssist::onStreamReady(QNetworkReply* reply) {
    auto it = streams_.find(reply);
    if (it == streams_.end()) return;
    StreamState& st = it.value();

    const QByteArray chunk = reply->readAll();
    st.raw += chunk;
    st.buf += chunk;

    if (st.mode == 0) {
        // First meaningful byte decides the wire format: SSE events
        // start with 'e' (event:), 'd' (data:) or ':' (comment/keep-
        // alive); a provider that ignored "stream":true answers with
        // a plain JSON document ('{' or '['). Whitespace-only prefixes
        // (some servers pad) are skipped.
        int i = 0;
        while (i < st.buf.size() &&
               (st.buf[i] == ' ' || st.buf[i] == '\t' ||
                st.buf[i] == '\r' || st.buf[i] == '\n'))
            ++i;
        if (i >= st.buf.size()) return;  // need more bytes to decide
        const char c = st.buf[i];
        st.mode = (c == '{' || c == '[') ? 2 : 1;
        if (st.mode == 2) return;  // JSON fallback: finishReply parses raw
    }
    if (st.mode == 2) return;  // plain JSON: accumulate only

    // SSE: consume complete lines; a blank line dispatches the
    // pending event's data payload(s). `event:`/`id:`/`retry:` and
    // comment lines carry nothing we need — the JSON `type` field
    // inside each data payload disambiguates Anthropic event kinds.
    int pos = 0;
    while (true) {
        const int nl = st.buf.indexOf('\n', pos);
        if (nl < 0) break;
        QByteArray line = st.buf.mid(pos, nl - pos);
        if (line.endsWith('\r')) line.chop(1);
        pos = nl + 1;
        if (line.isEmpty()) {
            dispatchStreamEvent(st);
            continue;
        }
        if (line.startsWith("data:")) {
            QByteArray payload = line.mid(5);
            if (payload.startsWith(' ')) payload.remove(0, 1);
            if (!st.data.isEmpty()) st.data += '\n';
            st.data += payload;
        }
    }
    st.buf.remove(0, pos);
}

void AiAssist::dispatchStreamEvent(StreamState& st) {
    if (st.data.isEmpty()) return;
    const QByteArray payload = st.data;
    st.data.clear();
    if (payload.trimmed() == "[DONE]") return;  // OpenAI terminator

    QJsonParseError parseErr{};
    const QJsonDocument doc =
        QJsonDocument::fromJson(payload, &parseErr);
    if (parseErr.error != QJsonParseError::NoError ||
        !doc.isObject()) {
        // Non-JSON data payloads we don't model (keep-alives etc.)
        // are skipped rather than failing the whole stream.
        return;
    }
    const QJsonObject root = doc.object();

    // Mid-stream provider errors: Anthropic {"type":"error","error":
    // {"message":…}} and OpenAI-compatible {"error":{…}}.
    if (root.contains(QStringLiteral("error"))) {
        const QJsonValue ev = root.value(QStringLiteral("error"));
        QString msg;
        if (ev.isObject())
            msg = ev.toObject()
                      .value(QStringLiteral("message"))
                      .toString();
        else if (ev.isString())
            msg = ev.toString();
        if (msg.isEmpty()) msg = QStringLiteral("provider stream error");
        if (st.error.isEmpty())
            st.error = QStringLiteral("stream error: %1").arg(msg);
        return;
    }

    QString delta;
    if (config_.provider == Provider::Anthropic) {
        // {"type":"content_block_delta","delta":{"type":"text_delta",
        //  "text":"…"}} — other block types (thinking, tool_use) carry
        // no user-visible text and are ignored.
        if (root.value(QStringLiteral("type")).toString() ==
            QLatin1String("content_block_delta")) {
            const QJsonObject d =
                root.value(QStringLiteral("delta")).toObject();
            if (d.value(QStringLiteral("type")).toString() ==
                QLatin1String("text_delta"))
                delta = d.value(QStringLiteral("text")).toString();
        }
    } else {
        // OpenAI-compatible: {"choices":[{"delta":{"content":"…"}}]}
        const QJsonArray choices =
            root.value(QStringLiteral("choices")).toArray();
        if (!choices.isEmpty()) {
            const QJsonValue content =
                choices.first().toObject()
                    .value(QStringLiteral("delta"))
                    .toObject()
                    .value(QStringLiteral("content"));
            if (content.isString())
                delta = content.toString();
            else if (content.isArray()) {
                for (const QJsonValue& v : content.toArray()) {
                    const QJsonObject part = v.toObject();
                    if (part.contains(QStringLiteral("text")))
                        delta += part.value(QStringLiteral("text"))
                                     .toString();
                }
            }
        }
    }
    if (!delta.isEmpty()) {
        st.text += delta;
        emit chatPartial(st.id, st.text);
    }
}

// Called once from finishReply: fold any bytes that arrived without a
// trailing newline (plus a still-pending data event) into the parser.
void AiAssist::flushStream(StreamState& st) {
    if (st.mode != 1) return;
    if (!st.buf.isEmpty()) {
        QByteArray line = st.buf;
        st.buf.clear();
        if (line.endsWith('\r')) line.chop(1);
        if (line.startsWith("data:")) {
            QByteArray payload = line.mid(5);
            if (payload.startsWith(' ')) payload.remove(0, 1);
            if (!st.data.isEmpty()) st.data += '\n';
            st.data += payload;
        }
    }
    dispatchStreamEvent(st);
}

void AiAssist::finishReply(QNetworkReply* reply, quint64 requestId) {
    pending_.removeAll({static_cast<quintptr>(requestId), reply});
    const int status =
        reply->attribute(QNetworkRequest::HttpStatusCodeAttribute)
            .toInt();
    const QString netErr = reply->errorString();
    const bool cancelled =
        reply->error() == QNetworkReply::OperationCanceledError;
    const bool netFail =
        !cancelled && reply->error() != QNetworkReply::NoError;

    // Drain the streaming parser (if any) before reading the rest of
    // the body: readyRead may already have consumed earlier chunks.
    QByteArray body;
    QString streamText, streamError;
    bool sseMode = false;
    const auto it = streams_.constFind(reply);
    if (it != streams_.constEnd()) {
        StreamState st = it.value();
        streams_.erase(it);
        const QByteArray chunk = reply->readAll();
        st.raw += chunk;
        st.buf += chunk;
        flushStream(st);
        sseMode = (st.mode == 1);
        streamText = st.text;
        streamError = st.error;
        body = st.raw;  // full body: JSON fallback + error snippets
    } else {
        body = reply->readAll();
    }
    reply->deleteLater();

    if (cancelled) {
        emit chatFinished(requestId, false, QString(),
                          QStringLiteral("cancelled"));
        return;
    }
    if (netFail) {
        emit chatFinished(
            requestId, false, sseMode ? streamText : QString(),
            QStringLiteral("%1 (%2)")
                .arg(netErr)
                .arg(providerName(config_.provider)));
        return;
    }
    if (status < 200 || status >= 300) {
        emit chatFinished(
            requestId, false, sseMode ? streamText : QString(),
            QStringLiteral("HTTP %1: %2")
                .arg(status)
                .arg(bodySnippet(body)));
        return;
    }

    if (sseMode) {
        // SSE path: the accumulated deltas ARE the reply. A mid-stream
        // provider error or an empty completion is reported honestly;
        // partial text already reached the dock via chatPartial.
        if (!streamError.isEmpty()) {
            emit chatFinished(requestId, false, streamText,
                              streamError);
            return;
        }
        if (streamText.isEmpty()) {
            emit chatFinished(
                requestId, false, QString(),
                QStringLiteral("stream completed with no text"));
            return;
        }
        emit chatFinished(requestId, true, streamText, QString());
        return;
    }

    // Non-streaming path — also the fallback when a provider ignored
    // "stream":true and answered with a plain JSON document.
    QString text, extractErr;
    if (!extractReplyText(body, config_.provider, &text, &extractErr)) {
        emit chatFinished(requestId, false, QString(), extractErr);
        return;
    }
    emit chatFinished(requestId, true, text, QString());
}

void AiAssist::loadSettings(QSettings* settings) {
    QSettings local(QStringLiteral("dc"), QStringLiteral("re-gui"));
    QSettings* s = settings ? settings : &local;
    s->beginGroup(QStringLiteral("aiAssist"));
    Config c;
    c.enabled = s->value(QStringLiteral("enabled"), false).toBool();
    const int p = s->value(QStringLiteral("provider"), 0).toInt();
    c.provider = p == 1   ? Provider::Anthropic
                 : p == 2 ? Provider::OrcaRouter
                          : Provider::OpenAiCompatible;
    c.baseUrl = s->value(QStringLiteral("baseUrl")).toString();
    c.model = s->value(QStringLiteral("model")).toString();
    c.apiKey = s->value(QStringLiteral("apiKey")).toString();
    c.systemPrompt = s->value(QStringLiteral("systemPrompt")).toString();
    c.timeoutMs =
        s->value(QStringLiteral("timeoutMs"), 120000).toInt();
    c.maxTokens = s->value(QStringLiteral("maxTokens"), 4096).toInt();
    c.streaming =
        s->value(QStringLiteral("streaming"), true).toBool();
    s->endGroup();
    config_ = c;
}

void AiAssist::saveSettings(QSettings* settings) {
    QSettings local(QStringLiteral("dc"), QStringLiteral("re-gui"));
    QSettings* s = settings ? settings : &local;
    s->beginGroup(QStringLiteral("aiAssist"));
    s->setValue(QStringLiteral("enabled"), config_.enabled);
    const int p = config_.provider == Provider::Anthropic    ? 1
                  : config_.provider == Provider::OrcaRouter ? 2
                                                             : 0;
    s->setValue(QStringLiteral("provider"), p);
    s->setValue(QStringLiteral("baseUrl"), config_.baseUrl);
    s->setValue(QStringLiteral("model"), config_.model);
    s->setValue(QStringLiteral("apiKey"), config_.apiKey);
    s->setValue(QStringLiteral("systemPrompt"), config_.systemPrompt);
    s->setValue(QStringLiteral("timeoutMs"), config_.timeoutMs);
    s->setValue(QStringLiteral("maxTokens"), config_.maxTokens);
    s->setValue(QStringLiteral("streaming"), config_.streaming);
    s->endGroup();
    s->sync();
}
