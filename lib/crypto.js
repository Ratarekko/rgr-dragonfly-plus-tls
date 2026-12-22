const crypto = require('crypto');

const RANDOM_SIZE = 32;
const PREMASTER_SIZE = 48;

const randomBytes = (n = RANDOM_SIZE) => crypto.randomBytes(n);
const sha256 = (data) => crypto.createHash('sha256').update(data).digest();

function rsaEncrypt(publicKey, data) {
    return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, data);
}

function rsaDecrypt(privateKey, data) {
    return crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, data);
}

// перевірка підпису відповіді CA-сервера (RSA-PSS)
function verify(publicKey, data, signature) {
    return crypto.verify('sha256', data, { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }, signature);
}

// master_secret = HKDF(premaster, client_random | server_random);
// key_block = client_key | server_key | client_iv | server_iv
function deriveSessionKeys(premaster, clientRandom, serverRandom) {
    const salt = Buffer.concat([clientRandom, serverRandom]);
    const masterSecret = Buffer.from(crypto.hkdfSync('sha256', premaster, salt, 'master secret', 48));
    const block = Buffer.from(crypto.hkdfSync('sha256', masterSecret, salt, 'key expansion', 88));
    return {
        masterSecret,
        clientKey: block.subarray(0, 32),
        serverKey: block.subarray(32, 64),
        clientIv: block.subarray(64, 76),
        serverIv: block.subarray(76, 88),
    };
}

// журнал рукостискання — хеш усіх повідомлень по черзі
class Transcript {
    constructor() { this.hash = crypto.createHash('sha256'); }
    add(message) { this.hash.update(JSON.stringify(message)); }
    digest() { return this.hash.copy().digest(); }
}

const verifyData = (masterSecret, label, transcriptHash) =>
    crypto.createHmac('sha256', masterSecret).update(label).update(transcriptHash).digest('base64');

// Записи AES-256-GCM; nonce = IV XOR номер запису, тип і номер — у AAD
class SecureSession {
    constructor({ sendKey, sendIv, recvKey, recvIv }) {
        Object.assign(this, { sendKey, sendIv, recvKey, recvIv });
        this.sendSeq = 0n;
        this.recvSeq = 0n;
    }

    static nonce(iv, seq) {
        const nonce = Buffer.from(iv);
        const seqBuf = Buffer.alloc(8);
        seqBuf.writeBigUInt64BE(seq);
        for (let i = 0; i < 8; i++) nonce[4 + i] ^= seqBuf[i];
        return nonce;
    }

    encrypt(type, plaintext) {
        const seq = this.sendSeq++;
        const cipher = crypto.createCipheriv('aes-256-gcm', this.sendKey, SecureSession.nonce(this.sendIv, seq));
        cipher.setAAD(Buffer.from(`${type}|${seq}`));
        const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
        return { type, seq: Number(seq), ct: ct.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
    }

    decrypt(record) {
        const seq = this.recvSeq;
        const decipher = crypto.createDecipheriv('aes-256-gcm', this.recvKey, SecureSession.nonce(this.recvIv, seq));
        decipher.setAAD(Buffer.from(`${record.type}|${seq}`));
        decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
        const plaintext = Buffer.concat([decipher.update(Buffer.from(record.ct, 'base64')), decipher.final()]);
        this.recvSeq++;
        return plaintext;
    }
}

module.exports = { PREMASTER_SIZE, randomBytes, sha256, rsaEncrypt, rsaDecrypt, verify, deriveSessionKeys, Transcript, verifyData, SecureSession };
