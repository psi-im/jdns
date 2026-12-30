/* Application-side DoT driver for QCA 3.5 with Qt 5.15+ or Qt 6.
 * SPDX-License-Identifier: MIT
 */
#ifndef JDNS_EXAMPLE_QCA_TLS_DRIVER_H
#define JDNS_EXAMPLE_QCA_TLS_DRIVER_H

#include <qjdns_tlstransport.h>
#include <QTcpSocket>
#include <QtCrypto>

class QcaTlsDriver final : public QJDnsTlsDriver
{
public:
    explicit QcaTlsDriver(QObject *parent, const QCA::CertificateCollection &roots = QCA::systemStore())
        : QJDnsTlsDriver(parent)
    {
        tls.setTrustedCertificates(roots);
    }

    void start(const QString &server, quint16 port, const QString &peerName, const QNetworkProxy &proxy) override
    {
        if(!tls.setProtocolRange(QCA::TLS::TLS_v1_2, QCA::TLS::TLS_v1_3)) {
            emit failed(QStringLiteral("QCA provider cannot enforce the requested TLS versions"));
            return;
        }
        socket.setProxy(proxy);
        socket.setReadBufferSize(65536);
        connect(&socket, &QTcpSocket::connected, this, [this, peerName]() { tls.startClient(peerName); });
        connect(&socket, &QTcpSocket::readyRead, this, [this]() { tls.writeIncoming(socket.readAll()); });
        connect(&socket, &QTcpSocket::errorOccurred, this, [this]() { emit failed(socket.errorString()); });
        connect(&socket, &QTcpSocket::disconnected, this, [this]() { emit failed(QStringLiteral("TCP closed")); });
        connect(&tls, &QCA::TLS::readyReadOutgoing, this, [this]() {
            const auto data = tls.readOutgoing();
            if(socket.write(data) != data.size())
                emit failed(QStringLiteral("TLS write failed"));
        });
        connect(&tls, &QCA::TLS::handshaken, this, [this]() {
            if(tls.peerIdentityResult() != QCA::TLS::Valid) {
                emit failed(QStringLiteral("TLS peer verification failed"));
                return;
            }
            tls.continueAfterStep();
            emit authenticated();
        });
        connect(&tls, &QCA::TLS::readyRead, this, [this]() { emit plaintext(tls.read()); });
        connect(&tls, &QCA::TLS::closed, this, [this]() { emit failed(QStringLiteral("TLS closed")); });
        connect(&tls, &QCA::TLS::error, this, [this]() { emit failed(QStringLiteral("QCA TLS error")); });
        socket.connectToHost(server, port);
    }

    void writePlain(const QByteArray &data) override { tls.write(data); }

    void abort() override
    {
        tls.disconnect(this);
        socket.disconnect(this);
        socket.abort();
    }

private:
    QTcpSocket socket;
    QCA::TLS tls;
};

#endif
