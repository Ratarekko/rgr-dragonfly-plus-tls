// Сервер рукостискання: відповідає на Client Hello сертифікатом, розшифровує premaster
const c = require('./crypto');
const { hex, encryptFinished, checkFinished, HANDSHAKE_TIMEOUT } = require('./finished');

class TlsServer {
    constructor(host) {
        this.host = host;
        this.handshakes = new Map();  // hsid -> стан рукостискання
    }

    onMessage(src, msg) {
        if (msg.step === 'client_hello') return this.#serverHello(src, msg);
        const hs = this.handshakes.get(msg.hsid);
        if (!hs || hs.peer !== src) return;
        try {
            if (msg.step === 'alert') throw new Error(`співрозмовник перервав рукостискання: ${msg.reason}`);
            if (msg.step === 'client_key_exchange') this.#keyExchange(hs, msg);
            else if (msg.step === 'finished') this.#finished(hs, msg);
        } catch (e) {
            this.host.log(`\x1b[31m  рукостискання з ${src} (як сервер) не вдалося: ${e.message}\x1b[0m`);
            if (msg.step !== 'alert') this.host.trySend(src, 'hs', { step: 'alert', hsid: msg.hsid, reason: 'handshake_failure' });
            this.handshakes.delete(msg.hsid);
        }
    }

    // кроки 1–2: Client Hello -> Server Hello + X.509-сертифікат
    #serverHello(src, hello) {
        const { host } = this;
        const hs = { hsid: hello.hsid, peer: src, transcript: new c.Transcript(), clientRandom: Buffer.from(hello.random, 'base64') };
        hs.transcript.add(hello);
        hs.serverRandom = c.randomBytes();
        const reply = { step: 'server_hello', hsid: hello.hsid, random: hs.serverRandom.toString('base64'), certificate: host.certPem };
        hs.transcript.add(reply);
        this.handshakes.set(hello.hsid, hs);
        setTimeout(() => this.handshakes.get(hello.hsid) === hs && this.handshakes.delete(hello.hsid), HANDSHAKE_TIMEOUT).unref();
        host.send(src, 'hs', reply);
        host.debug(`  сервер [2]: Client Hello від ${src}, надіслано Server Hello (server_random ${hex(hs.serverRandom)}) і сертифікат CN=${host.id}`);
    }

    // кроки 4–5: розшифрування premaster, ключі сеансу
    #keyExchange(hs, msg) {
        hs.transcript.add(msg);
        const premaster = c.rsaDecrypt(this.host.keys.privateKey, Buffer.from(msg.encrypted_premaster, 'base64'));
        hs.keys = c.deriveSessionKeys(premaster, hs.clientRandom, hs.serverRandom);
        hs.session = new c.SecureSession({ sendKey: hs.keys.serverKey, sendIv: hs.keys.serverIv, recvKey: hs.keys.clientKey, recvIv: hs.keys.clientIv });
        this.host.debug(`  сервер [4–5]: premaster ${hex(premaster)} розшифровано приватним ключем, master_secret ${hex(hs.keys.masterSecret)}`);
    }

    // кроки 6–7: "готовий" в обидва боки
    #finished(hs, msg) {
        if (!hs.session) throw new Error('"готовий" до обміну ключами');
        checkFinished(hs.session, msg.record, hs.keys.masterSecret, 'client finished', hs.transcript);
        hs.transcript.add({ step: 'finished', record: msg.record });
        const record = encryptFinished(hs.session, hs.keys.masterSecret, 'server finished', hs.transcript);
        this.host.setSession(hs.peer, hs.session);
        this.host.send(hs.peer, 'hs', { step: 'finished', hsid: hs.hsid, record });
        this.handshakes.delete(hs.hsid);
        this.host.debug(`\x1b[32m  сервер [6–7]: "готовий" від ${hs.peer} перевірено, захищений сеанс встановлено\x1b[0m`);
    }
}

module.exports = { TlsServer };
