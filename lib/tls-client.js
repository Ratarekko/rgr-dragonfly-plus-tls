// Клієнт рукостискання: ініціює сеанс, перевіряє сертифікат сервера, надсилає premaster
const crypto = require('crypto');
const c = require('./crypto');
const df = require('./dragonfly');
const { hex, encryptFinished, checkFinished, HANDSHAKE_TIMEOUT } = require('./finished');

class TlsClient {
    constructor(host) {
        this.host = host;
        this.handshakes = new Map();  // hsid -> стан рукостискання
        this.connecting = new Map();  // сервер -> Promise<SecureSession>
    }

    connect(peer) {
        if (!this.connecting.has(peer)) {
            const p = this.#handshake(peer).finally(() => this.connecting.delete(peer));
            this.connecting.set(peer, p);
        }
        return this.connecting.get(peer);
    }

    owns(src, hsid) {
        return this.handshakes.get(hsid)?.peer === src;
    }

    onMessage(msg) {
        const hs = this.handshakes.get(msg.hsid);
        hs.inbox.push(msg);
        this.#drain(hs);
    }

    #waitStep(hs, step) {
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error(`тайм-аут очікування ${step}`)), HANDSHAKE_TIMEOUT);
            hs.waiter = { step, resolve: (m) => { clearTimeout(timer); resolve(m); }, reject: (e) => { clearTimeout(timer); reject(e); } };
            this.#drain(hs);
        });
    }

    #drain(hs) {
        while (hs.waiter && hs.inbox.length) {
            const msg = hs.inbox.shift();
            const { waiter } = hs;
            hs.waiter = null;
            if (msg.step === 'alert') waiter.reject(new Error(`співрозмовник перервав рукостискання: ${msg.reason}`));
            else if (msg.step !== waiter.step) waiter.reject(new Error(`очікувалось ${waiter.step}, отримано ${msg.step}`));
            else waiter.resolve(msg);
        }
    }

    async #handshake(peer) {
        const { host } = this;
        const started = Date.now();
        host.debug(`\x1b[1mрукостискання з ${peer}\x1b[0m, маршрут ${df.path(host.topology, host.id, peer).join(' → ')}`);
        const hsid = `${host.id}>${peer}:${crypto.randomUUID().slice(0, 8)}`;
        const hs = { hsid, peer, inbox: [], transcript: new c.Transcript() };
        this.handshakes.set(hsid, hs);
        try {
            // 1. Client Hello
            const clientRandom = c.randomBytes();
            const hello = { step: 'client_hello', hsid, random: clientRandom.toString('base64') };
            hs.transcript.add(hello);
            host.send(peer, 'hs', hello);
            host.debug(`  [1] Client Hello -> ${peer}, client_random ${hex(clientRandom)}`);

            // 2. Server Hello + сертифікат сервера
            const serverHello = await this.#waitStep(hs, 'server_hello');
            hs.transcript.add(serverHello);
            const serverRandom = Buffer.from(serverHello.random, 'base64');
            host.debug(`  [2] Server Hello <- ${peer}, server_random ${hex(serverRandom)}, сертифікат ${serverHello.certificate.length} Б`);

            // 3. Автентифікація сервера: локально + CA-сервер
            const serverCert = await host.verifyPeerCertificate(serverHello.certificate, peer).catch((e) => {
                host.trySend(peer, 'hs', { step: 'alert', hsid, reason: 'bad_certificate' });
                throw e;
            });
            host.debug(`  [3] сертифікат ${peer}: CN=${serverCert.info.subject}, issuer ${serverCert.info.issuer}, CA-сервер: good ✔`);

            // 4. Premaster, зашифрований відкритим ключем сервера
            const premaster = c.randomBytes(c.PREMASTER_SIZE);
            const keyExchange = { step: 'client_key_exchange', hsid, encrypted_premaster: c.rsaEncrypt(serverCert.publicKey, premaster).toString('base64') };
            hs.transcript.add(keyExchange);
            host.send(peer, 'hs', keyExchange);
            host.debug(`  [4] premaster ${hex(premaster)} зашифровано RSA-OAEP відкритим ключем ${peer}`);

            // 5. Ключі сеансу
            const keys = c.deriveSessionKeys(premaster, clientRandom, serverRandom);
            host.debug(`  [5] master_secret ${hex(keys.masterSecret)}`);
            const session = new c.SecureSession({ sendKey: keys.clientKey, sendIv: keys.clientIv, recvKey: keys.serverKey, recvIv: keys.serverIv });

            // 6. "Готовий" в обидва боки, зашифровано ключем сеансу
            const record = encryptFinished(session, keys.masterSecret, 'client finished', hs.transcript);
            host.send(peer, 'hs', { step: 'finished', hsid, record });
            hs.transcript.add({ step: 'finished', record });
            const serverFinished = await this.#waitStep(hs, 'finished');
            checkFinished(session, serverFinished.record, keys.masterSecret, 'server finished', hs.transcript);
            host.debug(`  [6] отримано "готовий" від ${peer}, verify_data збігається ✔`);

            // 7. Захищений сеанс
            host.setSession(peer, session);
            host.debug(`\x1b[32m  [7] захищений сеанс з ${peer} встановлено за ${((Date.now() - started) / 1000).toFixed(2)} с\x1b[0m`);
            return session;
        } catch (e) {
            host.log(`\x1b[31m  рукостискання з ${peer} не вдалося: ${e.message}\x1b[0m`);
            throw e;
        } finally {
            this.handshakes.delete(hsid);
        }
    }
}

module.exports = { TlsClient };
