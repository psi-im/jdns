/*
 * A single DNS-over-TCP exchange shared by explicit TCP and UDP retries.
 * SPDX-License-Identifier: MIT
 */
#ifndef QJDNS_TCPSTREAM_P_H
#define QJDNS_TCPSTREAM_P_H

#include <QHostAddress>
#include <QTcpSocket>

class QJDnsTcpStream final : public QTcpSocket
{
    Q_OBJECT
public:
    explicit QJDnsTcpStream(QObject *parent) : QTcpSocket(parent) {}

    void start(const QString &server, quint16 port, const QByteArray &query,
               int responseLimit, const QHostAddress &bindAddress = {});
    void cancel();

signals:
    void finished(const QByteArray &response, const QString &error);

private:
    QByteArray received;
    int expected = -1;
};

#endif
