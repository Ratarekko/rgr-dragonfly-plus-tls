// Сервер центру сертифікації: /root, /issue, /verify
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const pki = require('../lib/pki');
const topology = require('../lib/topology');

const DATA_DIR = process.env.RGR_CA_DATA || path.join(__dirname, 'data');
const tag = '\x1b[35m[CA]\x1b[0m';
const color = (code, s) => `\x1b[${code}m${s}\x1b[0m`;

function initCA() {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const file = (name) => path.join(DATA_DIR, name);
    if (!fs.existsSync(file('root-cert.pem'))) {
        const root = pki.createRootCA();
        fs.writeFileSync(file('root-key.pem'), root.keyPem);
        fs.writeFileSync(file('root-cert.pem'), root.certPem);
        const enroll = Object.fromEntries(topology.hosts.map((id) => [id, crypto.randomBytes(16).toString('hex')]));
        fs.writeFileSync(file('enroll.json'), JSON.stringify(enroll, null, 2));
        fs.writeFileSync(file('issued.json'), '{}');
    }
    return {
        keyPem: fs.readFileSync(file('root-key.pem'), 'utf8'),
        certPem: fs.readFileSync(file('root-cert.pem'), 'utf8'),
        enroll: JSON.parse(fs.readFileSync(file('enroll.json'), 'utf8')),
        issuedFile: file('issued.json'),
    };
}

function startCA({ port = topology.ca.port, log = console.log } = {}) {
    const ca = initCA();
    const issued = JSON.parse(fs.readFileSync(ca.issuedFile, 'utf8')); // serial -> { id, fingerprint, issuedAt }
    const root = new crypto.X509Certificate(ca.certPem);

    const signResponse = (response) => ({
        response,
        signature: crypto.sign('sha256', Buffer.from(JSON.stringify(response)), { key: ca.keyPem, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }).toString('base64'),
    });

    const routes = {
        'GET /root': () => ({ certificate: ca.certPem }),

        'POST /issue': ({ id, token, publicKey }) => {
            if (!ca.enroll[id] || ca.enroll[id] !== token) {
                log(tag, color(31, `відмова у видачі сертифіката для ${id}: невірний секрет реєстрації`));
                return [403, { error: 'enrollment_denied' }];
            }
            const certificate = pki.issueCertificate({ caKeyPem: ca.keyPem, caCertPem: ca.certPem, publicKeyPem: publicKey, commonName: id });
            const x = new crypto.X509Certificate(certificate);
            issued[x.serialNumber] = { id, fingerprint: x.fingerprint256, issuedAt: new Date().toISOString() };
            fs.writeFileSync(ca.issuedFile, JSON.stringify(issued, null, 2));
            log(tag, `видано сертифікат CN=${id}, serial ${x.serialNumber}`);
            return { certificate };
        },

        'POST /verify': ({ certificate, nonce }) => {
            let status = 'unknown';
            let subject = null;
            let serial = null;
            try {
                const x = new crypto.X509Certificate(certificate);
                subject = pki.commonNameOf(x);
                serial = x.serialNumber;
                const record = issued[serial];
                if (x.checkIssued(root) && x.verify(root.publicKey) && record && record.fingerprint === x.fingerprint256) status = 'good';
            } catch { /* status unknown */ }
            log(tag, `перевірка сертифіката CN=${subject} serial ${serial}: ${color(status === 'good' ? 32 : 31, status)}`);
            return signResponse({ status, subject, serial, nonce, producedAt: new Date().toISOString() });
        },
    };

    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => {
            const handler = routes[`${req.method} ${req.url}`];
            let status = 200;
            let result;
            if (!handler) {
                status = 404;
                result = { error: 'not_found' };
            } else {
                try {
                    result = handler(body ? JSON.parse(body) : {});
                    if (Array.isArray(result)) [status, result] = result;
                } catch (e) {
                    status = 400;
                    result = { error: e.message };
                }
            }
            res.writeHead(status, { 'content-type': 'application/json' });
            res.end(JSON.stringify(result));
        });
    });
    server.on('error', (e) => {
        console.error(tag, e.code === 'EADDRINUSE' ? `порт ${port} зайнятий — CA-сервер уже запущено` : e.message);
        process.exit(1);
    });
    server.listen(port, () => {
        log(tag, `CA-сервер на http://localhost:${port}, root: ${pki.commonNameOf(root)}, SHA-256 ${root.fingerprint256.slice(0, 23)}…`);
        if (process.send) process.send({ started: true });   // запущено з network.js або demo.js
    });
}

process.on('disconnect', () => process.exit(0));
startCA();
