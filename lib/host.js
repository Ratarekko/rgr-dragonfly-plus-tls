// Хост: рукостискання, захищені сеанси, чат, файли, all-to-all і бродкаст
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { NetNode, BROADCAST } = require('./net-node');
const pki = require('./pki');
const c = require('./crypto');
const df = require('./dragonfly');

const READY = 'готовий';
const HANDSHAKE_TIMEOUT = 30000;
const FILE_CHUNK = 4096; // фрагмент файлу на прикладному рівні (далі ще ділиться на радіокадри)

const hex = (buf, n = 8) => `${buf.toString('hex').slice(0, n * 2)}…`;

class Host extends NetNode {
    constructor({ rootCertPem, enrollToken, caUrl, ...rest }) {
        super(rest);
        this.rootCertPem = rootCertPem;
        this.rootPublicKey = new crypto.X509Certificate(rootCertPem).publicKey;
        this.enrollToken = enrollToken;
        this.caUrl = caUrl;
        this.sessions = new Map();    // хост -> SecureSession
        this.handshakes = new Map();  // hsid -> стан рукостискання
        this.connecting = new Map();  // хост -> Promise<SecureSession>
        this.files = new Map();
        this.group = null;            // свій груповий ключ для бродкасту: { key, iv, session, members }
        this.groups = new Map();      // джерело бродкасту -> SecureSession з його груповим ключем
        this.pendingBroadcasts = new Map(); // джерело -> записи, що випередили груповий ключ
    }

    // ---- Запуск: сертифікат від CA ----
    async start() {
        // CA-сервер має віддавати той самий корінь, що й розданий вузлу заздалегідь
        const { certificate: serverRoot } = await (await fetch(`${this.caUrl}/root`)).json();
        if (!serverRoot || new crypto.X509Certificate(serverRoot).fingerprint256 !== new crypto.X509Certificate(this.rootCertPem).fingerprint256) {
            throw new Error('кореневий сертифікат CA-сервера не збігається з довіреним — сервер підмінено');
        }
        this.keys = pki.generateKeyPair();
        const res = await this.#caRequest('/issue', { id: this.id, token: this.enrollToken, publicKey: this.keys.publicKey });
        if (!res.certificate) throw new Error(`CA відмовив у сертифікаті: ${JSON.stringify(res)}`);
        const check = pki.verifyCertificate(res.certificate, this.rootCertPem, this.id);
        if (!check.ok || check.publicKey.trim() !== this.keys.publicKey.trim()) {
            throw new Error(`CA видав некоректний сертифікат: ${check.reason || 'чужий відкритий ключ'}`);
        }
        this.certPem = res.certificate;
        this.debug(`отримано сертифікат від CA, serial ${check.info.serial}`);
        await super.start();
    }

    forget(peer) {
        this.sessions.delete(peer);
    }

    deliver(packet) {
        switch (packet.kind) {
            case 'hs': return this.#onHandshake(packet.src, packet.body);
            case 'data': return this.#onData(packet.src, packet.body);
            case 'broadcast': return this.#onBroadcast(packet.src, packet.body);
            case 'alert':
                if (this.group) this.group.members.delete(packet.src);
                if (this.sessions.delete(packet.src)) this.log(`\x1b[31mотримано alert від ${packet.src}: ${packet.body.reason}, сеанс закрито\x1b[0m`);
                return;
            default: return this.log(`невідомий тип пакета ${packet.kind}`);
        }
    }

    #trySend(dst, kind, body) {
        try {
            this.send(dst, kind, body);
        } catch (e) {
            this.log(`не вдалося надіслати ${kind} до ${dst}: ${e.message}`);
        }
    }

    // ---- CA ----
    async #caRequest(urlPath, body) {
        const res = await fetch(this.caUrl + urlPath, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
        return res.json();
    }

    // локально (підпис CA, термін дії, CN) і онлайн на CA-сервері (відповідь підписана ключем CA, з nonce)
    async verifyPeerCertificate(certPem, expectedName) {
        const local = pki.verifyCertificate(certPem, this.rootCertPem, expectedName);
        if (!local.ok) throw new Error(`сертифікат відхилено: ${local.reason}`);
        const nonce = c.randomBytes(16).toString('hex');
        const { response, signature } = await this.#caRequest('/verify', { certificate: certPem, nonce });
        const signedOk = response && c.verify(this.rootPublicKey, Buffer.from(JSON.stringify(response)), Buffer.from(signature || '', 'base64'));
        if (!signedOk || response.nonce !== nonce) throw new Error('відповідь CA-сервера не пройшла перевірку підпису');
        if (response.serial !== local.info.serial) throw new Error('відповідь CA-сервера стосується іншого сертифіката');
        if (response.status !== 'good') throw new Error(`CA-сервер: статус сертифіката ${response.status}`);
        return local;
    }

    // ---- Рукостискання (клієнт) ----
    connect(peer) {
        if (peer === this.id) return Promise.reject(new Error('рукостискання з самим собою не має сенсу'));
        if (this.topology.nodes[peer]?.role !== 'host') return Promise.reject(new Error(`${peer} — не хост`));
        if (this.sessions.has(peer)) return Promise.resolve(this.sessions.get(peer));
        if (!this.connecting.has(peer)) {
            const p = this.#clientHandshake(peer).finally(() => this.connecting.delete(peer));
            this.connecting.set(peer, p);
        }
        return this.connecting.get(peer);
    }

    #waitStep(hs, step) {
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error(`тайм-аут очікування ${step}`)), HANDSHAKE_TIMEOUT);
            hs.waiter = { step, resolve: (m) => { clearTimeout(timer); resolve(m); }, reject: (e) => { clearTimeout(timer); reject(e); } };
            if (hs.inbox.length) this.#drain(hs);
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

    async #clientHandshake(peer) {
        const started = Date.now();
        this.debug(`\x1b[1mрукостискання з ${peer}\x1b[0m, маршрут ${df.path(this.topology, this.id, peer).join(' → ')}`);
        const hsid = `${this.id}>${peer}:${crypto.randomUUID().slice(0, 8)}`;
        const hs = { hsid, peer, inbox: [], transcript: new c.Transcript() };
        this.handshakes.set(hsid, hs);
        try {
            // 1. Client Hello
            const clientRandom = c.randomBytes();
            const hello = { step: 'client_hello', hsid, random: clientRandom.toString('base64') };
            hs.transcript.add(hello);
            this.send(peer, 'hs', hello);
            this.debug(`  [1] Client Hello -> ${peer}, client_random ${hex(clientRandom)}`);

            // 2. Server Hello + сертифікат сервера
            const serverHello = await this.#waitStep(hs, 'server_hello');
            hs.transcript.add(serverHello);
            const serverRandom = Buffer.from(serverHello.random, 'base64');
            this.debug(`  [2] Server Hello <- ${peer}, server_random ${hex(serverRandom)}, сертифікат ${serverHello.certificate.length} Б`);

            // 3. Автентифікація сервера: локально + CA-сервер
            const serverCert = await this.verifyPeerCertificate(serverHello.certificate, peer).catch((e) => {
                this.#trySend(peer, 'hs', { step: 'alert', hsid, reason: 'bad_certificate' });
                throw e;
            });
            this.debug(`  [3] сертифікат ${peer}: CN=${serverCert.info.subject}, issuer ${serverCert.info.issuer}, CA-сервер: good ✔`);

            // 4. Premaster, зашифрований відкритим ключем сервера
            const premaster = c.randomBytes(c.PREMASTER_SIZE);
            const keyExchange = { step: 'client_key_exchange', hsid, encrypted_premaster: c.rsaEncrypt(serverCert.publicKey, premaster).toString('base64') };
            hs.transcript.add(keyExchange);
            this.send(peer, 'hs', keyExchange);
            this.debug(`  [4] premaster ${hex(premaster)} зашифровано RSA-OAEP відкритим ключем ${peer}`);

            // 5. Ключі сеансу
            const keys = c.deriveSessionKeys(premaster, clientRandom, serverRandom);
            this.debug(`  [5] master_secret ${hex(keys.masterSecret)}`);
            const session = new c.SecureSession({ sendKey: keys.clientKey, sendIv: keys.clientIv, recvKey: keys.serverKey, recvIv: keys.serverIv });

            // 6. "Готовий" в обидва боки, зашифровано ключем сеансу
            const finished = session.encrypt('finished', Buffer.from(JSON.stringify({ text: READY, verify_data: c.verifyData(keys.masterSecret, 'client finished', hs.transcript.digest()) })));
            this.send(peer, 'hs', { step: 'finished', hsid, record: finished });
            hs.transcript.add({ step: 'finished', record: finished });
            const serverFinished = await this.#waitStep(hs, 'finished');
            this.#checkFinished(session, serverFinished.record, keys.masterSecret, 'server finished', hs.transcript);
            this.debug(`  [6] отримано "${READY}" від ${peer}, verify_data збігається ✔`);

            // 7. Захищений сеанс
            this.sessions.set(peer, session);
            this.debug(`\x1b[32m  [7] захищений сеанс з ${peer} встановлено за ${((Date.now() - started) / 1000).toFixed(2)} с\x1b[0m`);
            return session;
        } catch (e) {
            this.log(`\x1b[31m  рукостискання з ${peer} не вдалося: ${e.message}\x1b[0m`);
            throw e;
        } finally {
            this.handshakes.delete(hsid);
        }
    }

    #checkFinished(session, record, masterSecret, label, transcript) {
        let payload;
        try {
            payload = JSON.parse(session.decrypt(record).toString('utf8'));
        } catch {
            throw new Error('"готовий" не розшифровується: ключі сеансу різні (рукостискання змінено)');
        }
        if (payload.text !== READY || payload.verify_data !== c.verifyData(masterSecret, label, transcript.digest())) {
            throw new Error('"готовий": verify_data не збігається');
        }
    }

    // ---- Рукостискання (сервер) ----
    #onHandshake(src, msg) {
        const hs = this.handshakes.get(msg.hsid);
        if (hs && hs.inbox) {           // ми клієнт цього рукостискання
            hs.inbox.push(msg);
            return this.#drain(hs);
        }
        if (msg.step === 'client_hello') return this.#serverHello(src, msg);
        if (!hs || hs.peer !== src) return;
        try {
            if (msg.step === 'alert') throw new Error(`співрозмовник перервав рукостискання: ${msg.reason}`);
            if (msg.step === 'client_key_exchange') this.#serverKeyExchange(hs, msg);
            else if (msg.step === 'finished') this.#serverFinished(hs, msg);
        } catch (e) {
            this.log(`\x1b[31m  рукостискання з ${src} (як сервер) не вдалося: ${e.message}\x1b[0m`);
            if (msg.step !== 'alert') this.#trySend(src, 'hs', { step: 'alert', hsid: msg.hsid, reason: 'handshake_failure' });
            this.handshakes.delete(msg.hsid);
        }
    }

    #serverHello(src, hello) {
        const hs = { hsid: hello.hsid, peer: src, transcript: new c.Transcript(), clientRandom: Buffer.from(hello.random, 'base64') };
        hs.transcript.add(hello);
        hs.serverRandom = c.randomBytes();
        const reply = { step: 'server_hello', hsid: hello.hsid, random: hs.serverRandom.toString('base64'), certificate: this.certPem };
        hs.transcript.add(reply);
        this.handshakes.set(hello.hsid, hs);
        setTimeout(() => this.handshakes.get(hello.hsid) === hs && this.handshakes.delete(hello.hsid), HANDSHAKE_TIMEOUT).unref();
        this.send(src, 'hs', reply);
        this.debug(`  запит рукостискання від ${src}: надіслано Server Hello і сертифікат`);
    }

    #serverKeyExchange(hs, msg) {
        hs.transcript.add(msg);
        const premaster = c.rsaDecrypt(this.keys.privateKey, Buffer.from(msg.encrypted_premaster, 'base64'));
        hs.keys = c.deriveSessionKeys(premaster, hs.clientRandom, hs.serverRandom);
        hs.session = new c.SecureSession({ sendKey: hs.keys.serverKey, sendIv: hs.keys.serverIv, recvKey: hs.keys.clientKey, recvIv: hs.keys.clientIv });
        this.debug(`  premaster від ${hs.peer} розшифровано приватним ключем, ключі сеансу обчислено`);
    }

    #serverFinished(hs, msg) {
        if (!hs.session) throw new Error('"готовий" до обміну ключами');
        this.#checkFinished(hs.session, msg.record, hs.keys.masterSecret, 'client finished', hs.transcript);
        hs.transcript.add({ step: 'finished', record: msg.record });
        const record = hs.session.encrypt('finished', Buffer.from(JSON.stringify({ text: READY, verify_data: c.verifyData(hs.keys.masterSecret, 'server finished', hs.transcript.digest()) })));
        this.send(hs.peer, 'hs', { step: 'finished', hsid: hs.hsid, record });
        this.sessions.set(hs.peer, hs.session);
        this.handshakes.delete(hs.hsid);
        this.debug(`\x1b[32m  захищений сеанс з ${hs.peer} встановлено (ми — сервер)\x1b[0m`);
    }

    // ---- Прикладний рівень ----
    async sendRecord(peer, type, plaintext) {
        const session = await this.connect(peer);
        const record = session.encrypt(type, plaintext);
        this.send(peer, 'data', record);
        return record;
    }

    // Груповий ключ для бродкасту: генерується раз і роздається кожному хосту його захищеним сеансом
    async shareGroupKey(peers) {
        if (!this.group) {
            const key = c.randomBytes(32);
            const iv = c.randomBytes(12);
            this.group = { key, iv, session: new c.SecureSession({ sendKey: key, sendIv: iv }), members: new Set() };
        }
        const { key, iv, session, members } = this.group;
        const missing = peers.filter((peer) => !members.has(peer));
        await Promise.all(missing.map(async (peer) => {
            const payload = { key: key.toString('base64'), iv: iv.toString('base64'), seq: Number(session.sendSeq) };
            await this.sendRecord(peer, 'group_key', Buffer.from(JSON.stringify(payload)));
            members.add(peer);
        }));
        return missing.length;
    }

    // Один зашифрований пакет на всіх: далі його копіюють комутатори за деревом бродкасту
    sendBroadcast(text) {
        const record = this.group.session.encrypt('broadcast', Buffer.from(JSON.stringify({ text })));
        this.send(BROADCAST, 'broadcast', record);
        this.log(`→ усім: "${text}"`);
    }

    #onGroupKey(src, { key, iv, seq }) {
        const session = new c.SecureSession({ recvKey: Buffer.from(key, 'base64'), recvIv: Buffer.from(iv, 'base64') });
        session.recvSeq = BigInt(seq);
        this.groups.set(src, session);
        this.debug(`отримано груповий ключ від ${src}`);
        const pending = this.pendingBroadcasts.get(src) || [];
        this.pendingBroadcasts.delete(src);
        pending.forEach((record) => this.#onBroadcast(src, record));
    }

    #onBroadcast(src, record) {
        const session = this.groups.get(src);
        if (!session) {                 // ключ іде іншим маршрутом і може прийти пізніше за бродкаст
            const pending = this.pendingBroadcasts.get(src) || [];
            if (pending.length < 16) this.pendingBroadcasts.set(src, [...pending, record]);
            return;
        }
        let plaintext;
        try {
            plaintext = session.decrypt(record);
        } catch {
            this.log(`\x1b[31mбродкаст #${record.seq} від ${src} відхилено: тег AES-GCM не збігається (змінено в дорозі)\x1b[0m`);
            this.groups.delete(src);
            this.sessions.delete(src);
            this.#trySend(src, 'alert', { reason: 'bad_record_mac' });
            return this.emit('rejected', { src, record });
        }
        const { text } = JSON.parse(plaintext.toString('utf8'));
        this.log(`\x1b[36m← ${src} (бродкаст): "${text}"\x1b[0m`);
        this.emit('broadcast', { from: src, text });
    }

    async sendChat(peer, text) {
        await this.sendRecord(peer, 'chat', Buffer.from(JSON.stringify({ text })));
        this.log(`→ ${peer}: "${text}"`);
    }

    async sendFile(peer, filePath) {
        const data = fs.readFileSync(filePath);
        const sha256 = c.sha256(data).toString('hex');
        const chunks = Math.max(1, Math.ceil(data.length / FILE_CHUNK));
        await this.sendRecord(peer, 'file_begin', Buffer.from(JSON.stringify({ name: path.basename(filePath), size: data.length, chunks, sha256 })));
        for (let i = 0; i < chunks; i++) await this.sendRecord(peer, 'file_chunk', data.subarray(i * FILE_CHUNK, (i + 1) * FILE_CHUNK));
        await this.sendRecord(peer, 'file_end', Buffer.from('{}'));
        this.log(`→ ${peer}: файл ${path.basename(filePath)}, ${data.length} Б, фрагментів: ${chunks}`);
        return { size: data.length, chunks, sha256 };
    }

    #onData(src, record) {
        const session = this.sessions.get(src);
        if (!session) return this.log(`дані від ${src} без встановленого сеансу — відкинуто`);
        let plaintext;
        try {
            plaintext = session.decrypt(record);
        } catch {
            this.log(`\x1b[31mзапис #${record.seq} від ${src} відхилено: тег AES-GCM не збігається (змінено в дорозі), сеанс розірвано\x1b[0m`);
            this.sessions.delete(src);
            this.#trySend(src, 'alert', { reason: 'bad_record_mac' });
            return this.emit('rejected', { src, record });
        }
        if (record.type === 'chat') {
            const { text } = JSON.parse(plaintext.toString('utf8'));
            this.log(`\x1b[36m← ${src}: "${text}"\x1b[0m`);
            return this.emit('chat', { from: src, text });
        }
        if (record.type === 'a2a') {
            const { to, text } = JSON.parse(plaintext.toString('utf8'));
            this.debug(`\x1b[36m← ${src} (all-to-all): "${text}"\x1b[0m`);
            return this.emit('a2a', { from: src, to, text });
        }
        if (record.type === 'group_key') return this.#onGroupKey(src, JSON.parse(plaintext.toString('utf8')));
        if (record.type === 'file_begin') {
            const meta = JSON.parse(plaintext.toString('utf8'));
            return this.files.set(src, { ...meta, name: path.basename(String(meta.name)) || 'file.bin', parts: [] });
        }
        const file = this.files.get(src);
        if (!file) return this.log(`фрагмент файлу від ${src} без file_begin — відкинуто`);
        if (record.type === 'file_chunk') return file.parts.push(plaintext);
        if (record.type === 'file_end') {
            this.files.delete(src);
            const data = Buffer.concat(file.parts);
            const ok = c.sha256(data).toString('hex') === file.sha256;
            const dir = path.join(process.cwd(), 'received', this.id);
            fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(path.join(dir, file.name), data);
            this.log(`\x1b[36m← ${src}: файл ${file.name}, ${data.length} Б, SHA-256 ${ok ? 'збігається ✔' : 'НЕ збігається ✘'} -> received/${this.id}/\x1b[0m`);
            this.emit('file', { from: src, name: file.name, size: data.length, ok });
        }
    }
}

module.exports = { Host };
