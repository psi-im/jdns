/*
 * qjdns_tcptransport.cpp - RFC 7766 DNS-over-TCP transport
 * Copyright (C) 2026 Psi contributors
 * Licensed under the MIT license (see COPYING).
 */
#include "qjdns_tcptransport.h"
#include "qjdns_tcpstream_p.h"
#include "qjdns_externaltransport.h"
#include "qjdns_wire_p.h"

#include <QAbstractSocket>
#include <QHash>

namespace {
void append16(QByteArray *out, quint16 value)
{
    out->append(char(value >> 8));
    out->append(char(value & 0xff));
}
}

class QJDnsTcpTransport::Private
{
public:
    QJDnsExternalTransport *core = nullptr;
    QString server;
    quint16 port = 0;
    QNetworkProxy proxy;
    QHash<int, QJDnsTcpStream *> requests;
};

QJDnsTcpTransport::QJDnsTcpTransport(const QString &server, quint16 port,
                                     const QNetworkProxy &proxy, QObject *parent)
    : QJDnsQueryTransport(parent), d(new Private)
{
    d->server = server;
    d->port = port;
    d->proxy = proxy;
    d->core = new QJDnsExternalTransport(this);
    connect(d->core, &QJDnsExternalTransport::queryRequested, this,
            [this](int id, const QByteArray &packet) { submitDns(id, packet); });
    connect(d->core, &QJDnsExternalTransport::requestCancelled, this,
            [this](int id) { cancelDns(id); });
    connect(d->core, &QJDnsQueryTransport::responseReady, this, &QJDnsQueryTransport::responseReady);
    connect(d->core, &QJDnsQueryTransport::failed, this, &QJDnsQueryTransport::failed);
    connect(d->core, &QJDnsQueryTransport::debugLine, this, &QJDnsQueryTransport::debugLine);
}

QJDnsTcpTransport::~QJDnsTcpTransport()
{
    // Base destructor can emit requestCancelled(); disconnect our callbacks
    // before the derived state is destroyed.
    d->core->disconnect(this);
    const auto ids = d->requests.keys();
    for(int id : ids)
        cancelDns(id);
    delete d;
}

void QJDnsTcpTransport::setTimeout(int milliseconds)
{
    d->core->setTimeout(milliseconds);
}

void QJDnsTcpTransport::startRequest(int id, const QByteArray &packet)
{
    d->core->startRequest(id, packet);
}

void QJDnsTcpTransport::cancelRequest(int id)
{
    d->core->cancelRequest(id);
}

void QJDnsTcpTransport::cancelDns(int id)
{
    if(auto *stream = d->requests.take(id))
        stream->cancel();
}

void QJDnsTcpTransport::finishDns(int id, const QByteArray &response, const QString &error)
{
    if(!d->requests.contains(id))
        return;
    cancelDns(id);
    if(!error.isEmpty())
        d->core->failRequest(id, error);
    else
        d->core->completeRequest(id, response);
}

void QJDnsTcpTransport::submitDns(int id, const QByteArray &packet)
{
    if(d->server.isEmpty() || !d->port) {
        d->core->failRequest(id, QStringLiteral("DNS-over-TCP server and port are required"));
        return;
    }
    if(packet.size() < 12 || packet.size() > QJDnsWire::MaxMessageSize) {
        d->core->failRequest(id, QStringLiteral("Invalid DNS request size"));
        return;
    }

    auto *stream = new QJDnsTcpStream(this);
    d->requests.insert(id, stream);
    stream->setProxy(d->proxy);
    connect(stream, &QJDnsTcpStream::finished, this,
            [this, id](const QByteArray &response, const QString &error) {
        finishDns(id, response, error);
    });
    stream->start(d->server, d->port, packet, QJDnsWire::MaxMessageSize);
}

void QJDnsTcpStream::cancel()
{
    disconnect(this);
    disconnect(parent());
    abort();
    deleteLater();
}

void QJDnsTcpStream::start(const QString &server, quint16 port, const QByteArray &query,
                           int responseLimit, const QHostAddress &bindAddress)
{
    // Keep the UDP interface choice even when opening a separate TCP socket.
    if(!bindAddress.isNull() && bindAddress != QHostAddress::Any && bindAddress != QHostAddress::AnyIPv4
       && bindAddress != QHostAddress::AnyIPv6 && !bind(bindAddress, 0))
    {
        emit finished({}, QStringLiteral("Cannot bind DNS-over-TCP socket: %1").arg(errorString()));
        return;
    }
    setReadBufferSize(responseLimit + 2);
    connect(this, &QTcpSocket::connected, this, [this, query]() {
        QByteArray framed;
        append16(&framed, quint16(query.size()));
        framed += query;
        if(write(framed) != framed.size())
            emit finished({}, QStringLiteral("Could not queue complete DNS-over-TCP request"));
    });

    connect(this, &QTcpSocket::readyRead, this, [this, responseLimit]() {
        received += readAll();
        if(received.size() > responseLimit + 2) {
            emit finished({}, QStringLiteral("DNS-over-TCP response exceeds size limit"));
            return;
        }
        if(expected == -1 && received.size() >= 2) {
            expected = QJDnsWire::read16(received, 0);
            if(expected < 12 || expected > responseLimit) {
                emit finished({}, QStringLiteral("Invalid DNS-over-TCP frame length"));
                return;
            }
        }
        if(expected != -1 && received.size() >= expected + 2)
            emit finished(received.mid(2, expected), {});
    });
#if QT_VERSION >= QT_VERSION_CHECK(5, 15, 0)
    connect(this, &QTcpSocket::errorOccurred, this, [this](QAbstractSocket::SocketError) {
#else
    connect(this, static_cast<void (QAbstractSocket::*)(QAbstractSocket::SocketError)>(&QAbstractSocket::error),
            this, [this](QAbstractSocket::SocketError) {
#endif
        emit finished({}, QStringLiteral("DNS-over-TCP socket: %1").arg(errorString()));
    });
    connect(this, &QTcpSocket::disconnected, this, [this]() {
        emit finished({}, QStringLiteral("DNS-over-TCP connection closed before receiving a complete response"));
    });
    connectToHost(server, port);
}
