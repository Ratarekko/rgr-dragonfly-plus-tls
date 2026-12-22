const crypto = require('crypto');
const forge = require('node-forge');

function generateKeyPair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
}

const randomSerial = () => '01' + crypto.randomBytes(8).toString('hex'); // додатне число

function baseCertificate(publicKeyPem, subjectAttrs, issuerAttrs, days) {
    const cert = forge.pki.createCertificate();
    cert.publicKey = forge.pki.publicKeyFromPem(publicKeyPem);
    cert.serialNumber = randomSerial();
    cert.validity.notBefore = new Date(Date.now() - 60 * 1000);
    cert.validity.notAfter = new Date(Date.now() + days * 24 * 3600 * 1000);
    cert.setSubject(subjectAttrs);
    cert.setIssuer(issuerAttrs);
    return cert;
}

const attrs = (commonName) => [
    { name: 'commonName', value: commonName },
    { name: 'organizationName', value: 'KPI Security Lab' },
    { name: 'countryName', value: 'UA' },
];

function createRootCA(commonName = 'KPI Lab Root CA') {
    const keys = generateKeyPair();
    const cert = baseCertificate(keys.publicKey, attrs(commonName), attrs(commonName), 3650);
    cert.setExtensions([
        { name: 'basicConstraints', cA: true, critical: true },
        { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
        { name: 'subjectKeyIdentifier' },
    ]);
    cert.sign(forge.pki.privateKeyFromPem(keys.privateKey), forge.md.sha256.create());
    return { keyPem: keys.privateKey, certPem: forge.pki.certificateToPem(cert) };
}

function issueCertificate({ caKeyPem, caCertPem, publicKeyPem, commonName, days = 365 }) {
    const caCert = forge.pki.certificateFromPem(caCertPem);
    const cert = baseCertificate(publicKeyPem, attrs(commonName), caCert.subject.attributes, days);
    cert.setExtensions([
        { name: 'basicConstraints', cA: false },
        { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
        { name: 'extKeyUsage', serverAuth: true, clientAuth: true },
        { name: 'subjectAltName', altNames: [{ type: 2, value: `${commonName}.mesh.local` }] },
    ]);
    cert.sign(forge.pki.privateKeyFromPem(caKeyPem), forge.md.sha256.create());
    return forge.pki.certificateToPem(cert);
}

// для атаки «вузол-самозванець»
function createSelfSigned(commonName) {
    const keys = generateKeyPair();
    const cert = baseCertificate(keys.publicKey, attrs(commonName), attrs(commonName), 365);
    cert.sign(forge.pki.privateKeyFromPem(keys.privateKey), forge.md.sha256.create());
    return { keyPem: keys.privateKey, certPem: forge.pki.certificateToPem(cert) };
}

const commonNameOf = (x509) => (x509.subject.split('\n').find((l) => l.startsWith('CN=')) || '').slice(3);

function verifyCertificate(certPem, rootCertPem, expectedName) {
    let cert;
    try {
        cert = new crypto.X509Certificate(certPem);
    } catch (e) {
        return { ok: false, reason: 'не вдалося розібрати сертифікат' };
    }
    const root = new crypto.X509Certificate(rootCertPem);
    const info = { subject: commonNameOf(cert), issuer: commonNameOf({ subject: cert.issuer }), serial: cert.serialNumber, fingerprint: cert.fingerprint256, validTo: cert.validTo };

    if (!cert.checkIssued(root) || !cert.verify(root.publicKey)) {
        return { ok: false, reason: `сертифікат не підписаний довіреним кореневим CA (issuer: ${info.issuer})`, info };
    }
    if (cert.ca) {
        return { ok: false, reason: 'сертифікат центру сертифікації не може бути сертифікатом вузла', info };
    }
    const now = Date.now();
    if (now < Date.parse(cert.validFrom) || now > Date.parse(cert.validTo)) {
        return { ok: false, reason: 'термін дії сертифіката минув або ще не настав', info };
    }
    if (expectedName && info.subject !== expectedName) {
        return { ok: false, reason: `сертифікат видано вузлу ${info.subject}, а очікувався ${expectedName}`, info };
    }
    return { ok: true, info, publicKey: cert.publicKey.export({ type: 'spki', format: 'pem' }) };
}

module.exports = { generateKeyPair, createRootCA, issueCertificate, createSelfSigned, verifyCertificate, commonNameOf };
