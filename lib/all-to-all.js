// hosts — хости в окремих процесах (RemoteNode)

// Сеанси для пар хостів, у яких їх ще немає; повертає кількість нових рукостискань
async function ensureSessions(hosts, needed = () => true) {
    const pairs = [];
    for (let i = 0; i < hosts.length; i++) for (let j = i + 1; j < hosts.length; j++) pairs.push([hosts[i], hosts[j]]);
    const sessions = new Map(await Promise.all(hosts.map(async (h) => [h.id, new Set(await h.call('sessions'))])));
    // сеанс потрібен з обох боків; якщо його немає хоча б в одного — нове рукостискання
    const missing = pairs.filter(needed).filter(([a, b]) => !sessions.get(a.id).has(b.id) || !sessions.get(b.id).has(a.id));
    await Promise.all(missing.map(([a, b]) => a.call('handshake', b.id)));
    return missing.length;
}

// Очікує expected різних доставок (подія event на хостах) і складає матрицю:
// рядок — відправник, стовпець — отримувач
async function collectDeliveries(hosts, sources, event, timeoutMs, send) {
    const expected = sources.length * (hosts.length - 1);
    const delivered = new Set();
    const errors = [];
    let finish;
    const done = new Promise((resolve) => { finish = resolve; });
    const onDelivery = ({ at, from, to }) => {
        if (to && to !== at) errors.push(`${at} отримав повідомлення для ${to}`);
        else delivered.add(`${from}>${at}`);
        if (delivered.size === expected) finish();
    };
    hosts.forEach((h) => h.on(event, onDelivery));

    const started = Date.now();
    const timer = setTimeout(finish, timeoutMs);
    try {
        await send();
        await done;
    } finally {
        clearTimeout(timer);
        hosts.forEach((h) => h.off(event, onDelivery));
    }

    const matrix = Object.fromEntries(sources.map((from) => [
        `від ${from.id}`,
        Object.fromEntries(hosts.map((to) => [to.id, from === to ? '—' : delivered.has(`${from.id}>${to.id}`) ? '✔' : '✘'])),
    ]));
    return { expected, delivered: delivered.size, ms: Date.now() - started, matrix, errors };
}

// Обмін all-to-all: кожен хост надсилає окреме повідомлення кожному іншому
async function allToAll(hosts, { text = 'привіт', timeoutMs = 30000 } = {}) {
    // Фаза 1: сеанс для кожної пари
    const started = Date.now();
    const newHandshakes = await ensureSessions(hosts);
    const handshakeMs = Date.now() - started;

    // Фаза 2: усі хости надсилають одночасно
    const result = await collectDeliveries(hosts, hosts, 'a2a', timeoutMs, () => Promise.all(hosts.map((h) => {
        const messages = hosts.filter((peer) => peer !== h).map((peer) => ({ to: peer.id, text: `${text} від ${h.id}` }));
        return h.call('sendPersonal', messages);
    })));
    return { pairs: hosts.length * (hosts.length - 1) / 2, newHandshakes, handshakeMs, ...result };
}

module.exports = { allToAll, ensureSessions, collectDeliveries };
