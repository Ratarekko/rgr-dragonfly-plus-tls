const { ensureSessions, collectDeliveries } = require('./all-to-all');

// Бродкаст: один пакет, зашифрований груповим ключем, іде деревом до всіх хостів
async function prepareBroadcast(hosts, sources) {
    const newHandshakes = await ensureSessions(hosts, ([a, b]) => sources.includes(a) || sources.includes(b));
    const keys = await Promise.all(sources.map((s) => s.call('shareGroupKey', hosts.filter((h) => h !== s).map((h) => h.id))));
    return { newHandshakes, newKeys: keys.reduce((sum, k) => sum + k, 0) };
}

const broadcast = (hosts, sources, { text = 'оголошення для всіх', timeoutMs = 30000 } = {}) =>
    collectDeliveries(hosts, sources, 'broadcast', timeoutMs, () =>
        Promise.all(sources.map((s) => s.call('sendBroadcast', sources.length > 1 ? `${text} від ${s.id}` : text))));

module.exports = { prepareBroadcast, broadcast };
