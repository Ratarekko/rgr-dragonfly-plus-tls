// Сеанси для пар хостів, у яких їх ще немає; повертає кількість нових рукостискань
async function ensureSessions(hosts, needed = () => true) {
    const pairs = [];
    for (let i = 0; i < hosts.length; i++) for (let j = i + 1; j < hosts.length; j++) pairs.push([hosts[i], hosts[j]]);
    // сеанс потрібен з обох боків; якщо його немає хоча б в одного — нове рукостискання
    const missing = pairs.filter(needed).filter(([a, b]) => !a.sessions.has(b.id) || !b.sessions.has(a.id));
    await Promise.all(missing.map(([a, b]) => {
        a.forget(b.id);
        b.forget(a.id);
        return a.connect(b.id);
    }));
    return missing.length;
}

// Обмін all-to-all: кожен хост надсилає окреме повідомлення кожному іншому
async function allToAll(hosts, { text = 'привіт', timeoutMs = 30000 } = {}) {
    const n = hosts.length;

    // Фаза 1
    let t = Date.now();
    const newHandshakes = await ensureSessions(hosts);
    const handshakeMs = Date.now() - t;

    // Фаза 2: усі хости надсилають одночасно
    const delivered = new Map(hosts.map((h) => [h.id, new Set()]));
    const errors = [];
    let total = 0;
    let finish;
    const done = new Promise((resolve) => { finish = resolve; });
    const listeners = hosts.map((h) => {
        const onMessage = ({ from, to }) => {
            if (to !== h.id) return errors.push(`${h.id} отримав повідомлення для ${to}`);
            if (!delivered.get(h.id).has(from)) total++;
            delivered.get(h.id).add(from);
            if (total === n * (n - 1)) finish();
        };
        h.on('a2a', onMessage);
        return () => h.off('a2a', onMessage);
    });

    t = Date.now();
    await Promise.all(hosts.map(async (h) => {
        for (const peer of hosts) {
            if (peer === h) continue;
            const msg = { to: peer.id, text: `${text} від ${h.id}` };
            const payload = Buffer.from(JSON.stringify(msg));
            await h.sendRecord(peer.id, 'a2a', payload);
        }
    }));
    const timer = setTimeout(finish, timeoutMs);
    await done;
    clearTimeout(timer);
    listeners.forEach((off) => off());
    const exchangeMs = Date.now() - t;

    // матриця доставки: рядок — відправник, стовпець — отримувач
    const matrix = Object.fromEntries(hosts.map((from) => [
        `від ${from.id}`,
        Object.fromEntries(hosts.map((to) => [to.id, from === to ? '—' : delivered.get(to.id).has(from.id) ? '✔' : '✘'])),
    ]));
    return { pairs: n * (n - 1) / 2, newHandshakes, messages: n * (n - 1), delivered: total, handshakeMs, exchangeMs, matrix, errors };
}

module.exports = { allToAll, ensureSessions };
