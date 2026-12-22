// Повідомлення «готовий»: спільне для клієнта і сервера
const c = require('./crypto');

const READY = 'готовий';
const HANDSHAKE_TIMEOUT = 10000;

const hex = (buf, n = 8) => `${buf.toString('hex').slice(0, n * 2)}…`;

function encryptFinished(session, masterSecret, label, transcript) {
    const payload = { text: READY, verify_data: c.verifyData(masterSecret, label, transcript.digest()) };
    return session.encrypt('finished', Buffer.from(JSON.stringify(payload)));
}

function checkFinished(session, record, masterSecret, label, transcript) {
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

module.exports = { hex, encryptFinished, checkFinished, HANDSHAKE_TIMEOUT };
