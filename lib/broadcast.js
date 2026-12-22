const { ensureSessions } = require('./all-to-all');

// Бродкаст: один пакет, зашифрований груповим ключем, іде деревом до всіх хостів
async function prepareBroadcast(hosts, sources) {
    const newHandshakes = await ensureSessions(hosts, ([a, b]) => sources.includes(a) || sources.includes(b));
    const keys = await Promise.all(sources.map((s) => s.shareGroupKey(hosts.filter((h) => h !== s).map((h) => h.id))));
    return { newHandshakes, newKeys: keys.reduce((sum, k) => sum + k, 0) };
}

async function broadcast(hosts, sources, { text = 'оголошення для всіх', timeoutMs = 30000 } = {}) {
    const expected = sources.length * (hosts.length - 1);
    const delivered = new Map(sources.map((s) => [s.id, new Set()]));
    let total = 0;
    let finish;
    const done = new Promise((resolve) => { finish = resolve; });
    const listeners = hosts.map((h) => {
        const onMessage = ({ from }) => {
            if (!delivered.has(from) || delivered.get(from).has(h.id)) return;
            delivered.get(from).add(h.id);
            if (++total === expected) finish();
        };
        h.on('broadcast', onMessage);
        return () => h.off('broadcast', onMessage);
    });

    const started = Date.now();
    const timer = setTimeout(finish, timeoutMs);
    sources.forEach((s) => s.sendBroadcast(sources.length > 1 ? `${text} від ${s.id}` : text));
    await done;
    clearTimeout(timer);
    listeners.forEach((off) => off());

    const matrix = Object.fromEntries(sources.map((from) => [
        `від ${from.id}`,
        Object.fromEntries(hosts.map((to) => [to.id, from === to ? '—' : delivered.get(from.id).has(to.id) ? '✔' : '✘'])),
    ]));
    return { expected, delivered: total, ms: Date.now() - started, matrix };
}

module.exports = { prepareBroadcast, broadcast };
