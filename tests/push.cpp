/* RFC 8765 client integration with a scripted TLS peer. SPDX-License-Identifier: MIT */
#include <qjdnspush.h>
#include <qjdns_externaltransport.h>
#include <QtTest>
#include <memory>

namespace {
const QNetworkProxy direct(QNetworkProxy::NoProxy);
QByteArray u16(int n)
{
    return QByteArray(1, char(n >> 8)) + char(n);
}
int read16(const QByteArray &p, int at)
{
    return (quint8(p.at(at)) << 8) | quint8(p.at(at + 1));
}
QByteArray frame(QByteArray data)
{
    return u16(data.size()) + data;
}
QByteArray response(const QByteArray &packet, int code = 0)
{
    QByteArray reply = packet.mid(2, 12);
    reply[2] = char(0xb0);
    reply[3] = char(code);
    if(read16(packet, 14) == 1 && !code)
        reply += packet.mid(14);
    return frame(reply);
}
QByteArray message(int type, const QByteArray &body)
{
    return frame(QByteArray::fromHex("000030000000000000000000") + u16(type) + u16(body.size()) + body);
}
const QByteArray name = QByteArray::fromHex("036f6e65047465737400");
QByteArray update()
{
    return message(65, name + QByteArray::fromHex("00010001000000000004c0000201"));
}

class Driver : public QJDnsTlsStreamDriver
{
public:
    using QJDnsTlsStreamDriver::QJDnsTlsStreamDriver;
    QString host, identity;
    quint16 port = 0;
    QNetworkProxy route;
    QList<QByteArray> writes;
    void start(const QString &h, quint16 p, const QString &n, const QNetworkProxy &proxy) override
    {
        host = h;
        identity = n;
        port = p;
        route = proxy;
    }
    void writePlain(const QByteArray &v) override { writes.append(v); }
    void shutdown() override { deleteLater(); }
    void abort() override {}
};
struct Factory {
    QList<QPointer<Driver>> peers;
    Driver *current() { return peers.isEmpty() ? nullptr : peers.last().data(); }
    QJDnsPush::DriverFactory make()
    {
        return [this](QObject *parent) {
            auto *d = new Driver(parent);
            peers.append(d);
            return d;
        };
    }
};
}

class PushTest : public QObject
{
    Q_OBJECT
private slots:
    void coalescingReplayAndCancellation()
    {
        Factory f;
        QJDnsPush push("192.0.2.1", 853, direct, "push.test", f.make());
        QSignalSpy accepted(&push, &QJDnsPush::subscribed);
        QSignalSpy batches(&push, &QJDnsPush::updated);
        const int a = push.subscribe("ONE.test", 1);
        const int b = push.subscribe("one.test.", 1);
        QVERIFY(a > 0 && b > a);
        QTRY_VERIFY(f.current());
        auto *d = f.current();
        QCOMPARE(d->identity, QString("push.test"));
        QCOMPARE(d->host, QString("192.0.2.1"));
        QCOMPARE(d->route.type(), QNetworkProxy::NoProxy);
        QVERIFY(d->writes.isEmpty());
        emit d->authenticated();
        QTRY_COMPARE(d->writes.size(), 1);
        const auto hello = response(d->writes.first());
        emit d->plaintext(hello.left(1));
        emit d->plaintext(hello.mid(1));
        QTRY_COMPARE(d->writes.size(), 2);
        const auto sub = d->writes.last();
        QCOMPARE(sub.mid(18), name + u16(1) + u16(1));
        emit d->plaintext(response(sub) + update());
        QTRY_COMPARE(accepted.size(), 2);
        QTRY_COMPARE(batches.size(), 2);
        const auto values = batches.first().last().value<QJDnsPush::Changes>();
        QCOMPARE(values.size(), 1);
        QCOMPARE(values.first().record.address, QHostAddress("192.0.2.1"));
        QCOMPARE(values.first().record.ttl, 0);
        QCOMPARE(values.first().operation, QJDnsPush::Add);
        const int c = push.subscribe("one.test.", 1);
        QTRY_COMPARE(batches.size(), 3);
        QCOMPARE(batches.last().first().toInt(), c);
        QVERIFY(push.reconfirm(c, values.first()));
        QTRY_COMPARE(d->writes.size(), 3);
        QCOMPARE(d->writes.last().mid(14), u16(67) + u16(18) + name + u16(1) + u16(1)
                 + QByteArray::fromHex("c0000201"));
        push.unsubscribe(a);
        push.unsubscribe(b);
        emit d->plaintext(message(65, name + QByteArray::fromHex("00010001fffffffe0000")));
        QTRY_COMPARE(batches.size(), 4);
        QVERIFY(!push.reconfirm(c, values.first()));
        push.unsubscribe(c);
        QTRY_COMPARE(d->writes.size(), 4);
        QCOMPARE(d->writes.last(), message(66, sub.mid(2, 2)));
        emit d->plaintext(update());
        QCoreApplication::processEvents();
        QCOMPARE(batches.size(), 4);
    }

    void retryAndResubscribe()
    {
        Factory f;
        QJDnsPush push("192.0.2.1", 853, direct, "push.test", f.make());
        QSignalSpy reset(&push, &QJDnsPush::reset);
        QSignalSpy batches(&push, &QJDnsPush::updated);
        int id = push.subscribe("one.test.", 1);
        for(int i = 1; i <= 2; ++i) {
            QTRY_COMPARE(f.peers.size(), i);
            auto *d = f.current();
            QVERIFY(d);
            emit d->authenticated();
            QTRY_COMPARE(d->writes.size(), 1);
            emit d->plaintext(response(d->writes.first()));
            QTRY_COMPARE(d->writes.size(), 2);
            emit d->plaintext(response(d->writes.last()) + update());
            QTRY_COMPARE(batches.size(), i);
            QCOMPARE(batches.last().first().toInt(), id);
            if(i == 1) {
                QElapsedTimer timer;
                timer.start();
                emit d->plaintext(message(2, QByteArray::fromHex("00000096")) + update());
                QTRY_COMPARE(reset.size(), 1);
                QTRY_COMPARE(f.peers.size(), 2);
                QVERIFY(timer.elapsed() >= 150);
            }
        }
        push.unsubscribe(id);
    }

    void noEarlyData()
    {
        Factory f;
        QJDnsPush push("192.0.2.1", 853, direct, "push.test", f.make());
        QSignalSpy failed(&push, &QJDnsPush::failed);
        int id = push.subscribe("one.test.", 1);
        QTRY_VERIFY(f.current());
        emit f.current()->plaintext(update());
        QTRY_COMPARE(failed.size(), 1);
        push.unsubscribe(id);
        QCOMPARE(f.peers.size(), 1);
    }

    void discovery()
    {
        Factory f;
        auto *transport = new QJDnsExternalTransport;
        std::unique_ptr<QJDns> dns(QJDns::create(transport));
        QVERIFY(dns);
        QList<int> types;
        connect(transport, &QJDnsExternalTransport::queryRequested, this, [&](int id, const QByteArray &p) {
            const int type = read16(p, p.size() - 4);
            types << type;
            QByteArray body;
            if(type == 6)
                body = QByteArray(22, 0);
            else if(type == 33)
                body = u16(0) + u16(0) + u16(8853) + QByteArray::fromHex("0470757368047465737400");
            else if(type == 1)
                body = QByteArray::fromHex("c0000202");
            QByteArray reply = p;
            reply[2] = char(0x81);
            reply[3] = char(0x80);
            reply[7] = 1;
            reply += u16(0xc00c) + u16(type) + u16(1) + u16(0) + u16(60) + u16(body.size()) + body;
            transport->completeRequest(id, reply);
        });
        QJDnsPush push("192.0.2.1", 853, direct, "recursive.test", f.make());
        std::unique_ptr<QJDns> uninitialized(new QJDns);
        QVERIFY(!push.enableDiscovery(uninitialized.get(), [](const QByteArray &, const QString &, quint16) { return true; }));
        QVERIFY(push.enableDiscovery(dns.get(), [](const QByteArray &zone, const QString &host, quint16 port) {
            return zone == "one.test." && host == "push.test" && port == 8853;
        }));
        const auto id = push.subscribe("one.test.", 1);
        QTRY_VERIFY(f.current());
        auto *d = f.current();
        emit d->authenticated();
        QTRY_COMPARE(d->writes.size(), 1);
        emit d->plaintext(response(d->writes.first()));
        QTRY_COMPARE(d->writes.size(), 2);
        emit d->plaintext(response(d->writes.last(), 11));
        QTRY_COMPARE(f.peers.size(), 2);
        QCOMPARE(types, QList<int>({6, 33, 1}));
        QCOMPARE(f.current()->host, QString("192.0.2.2"));
        QCOMPARE(f.current()->identity, QString("push.test"));
        QCOMPARE(f.current()->port, quint16(8853));
        push.unsubscribe(id);
    }
};
QTEST_GUILESS_MAIN(PushTest)
#include "push.moc"
