// Хост: захищені сеанси, чат, файли, all-to-all і бродкаст; рукостискання — у tls-client.js і tls-server.js
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { NetNode, BROADCAST } = require('./net-node');
const pki = require('./pki');
const c = require('./crypto');
const { TlsClient } = require('./tls-client');
const { TlsServer } = require('./tls-server');

const FILE_CHUNK = 4096; // фрагмент файлу на прикладному рівні (далі ще ділиться на радіокадри)

class Host extends NetNode {
    constructor({ rootCertPem, enrollToken, caUrl, ...rest }) {
        super(rest);
        this.rootCertPem = rootCertPem;
        this.rootPublicKey = new crypto.X509Certificate(rootCertPem).publicKey;
        this.enrollToken = enrollToken;
        this.caUrl = caUrl;
        this.sessions = new Map();    // хост -> SecureSession
        this.client = new TlsClient(this);
        this.server = new TlsServer(this);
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

    // груповий ключ діє в межах сеансу: без сеансу хост отримає його заново
    forget(peer) {
        if (this.group) this.group.members.delete(peer);
        return this.sessions.delete(peer);
    }

    deliver(packet) {
        switch (packet.kind) {
            case 'hs':
                if (this.client.owns(packet.src, packet.body.hsid)) return this.client.onMessage(packet.body);
                return this.server.onMessage(packet.src, packet.body);
            case 'data': return this.#onData(packet.src, packet.body);
            case 'broadcast': return this.#onBroadcast(packet.src, packet.body);
            case 'alert':
                if (this.forget(packet.src)) this.log(`\x1b[31mотримано alert від ${packet.src}: ${packet.body.reason}, сеанс закрито\x1b[0m`);
                return;
            default: return this.log(`невідомий тип пакета ${packet.kind}`);
        }
    }

    trySend(dst, kind, body) {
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

    // ---- Сеанси ----
    async connect(peer) {
        if (peer === this.id) throw new Error('рукостискання з самим собою не має сенсу');
        if (this.topology.nodes[peer]?.role !== 'host') throw new Error(`${peer} — не хост`);
        return this.sessions.get(peer) || this.client.connect(peer);
    }

    setSession(peer, session) {
        this.forget(peer);
        this.sessions.set(peer, session);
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
        const results = await Promise.allSettled(missing.map(async (peer) => {
            const payload = { key: key.toString('base64'), iv: iv.toString('base64'), seq: Number(session.sendSeq) };
            await this.sendRecord(peer, 'group_key', Buffer.from(JSON.stringify(payload)));
            members.add(peer);
        }));
        return results.filter((r) => r.status === 'fulfilled').length;   // недоступні хости пропускаються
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
        if (!this.sessions.has(src)) {
            this.log(`бродкаст від ${src} без встановленого сеансу — відкинуто`);
            return this.trySend(src, 'alert', { reason: 'no_session' });
        }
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
            this.forget(src);
            this.trySend(src, 'alert', { reason: 'bad_record_mac' });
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

    // all-to-all: окреме повідомлення кожному отримувачу
    async sendPersonal(messages) {
        for (const { to, text } of messages) await this.sendRecord(to, 'a2a', Buffer.from(JSON.stringify({ to, text })));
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
        if (!session) {                 // напр. хост перезапущено, а співрозмовник має старий сеанс
            this.log(`дані від ${src} без встановленого сеансу — відкинуто`);
            return this.trySend(src, 'alert', { reason: 'no_session' });
        }
        let plaintext;
        try {
            plaintext = session.decrypt(record);
        } catch {
            this.log(`\x1b[31mзапис #${record.seq} від ${src} відхилено: тег AES-GCM не збігається (змінено в дорозі), сеанс розірвано\x1b[0m`);
            this.forget(src);
            this.trySend(src, 'alert', { reason: 'bad_record_mac' });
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
