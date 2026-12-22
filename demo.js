const fs = require('fs');
const path = require('path');
const df = require('./lib/dragonfly');
const { allToAll } = require('./lib/all-to-all');
const { prepareBroadcast, broadcast } = require('./lib/broadcast');
const { topology, startCaProcess, startNetwork, printTopology, linkLoad, diffLoad, summarizeLoad } = require('./lib/bootstrap');

const DEMO_DATA = path.join(__dirname, 'ca', 'data-demo');
const env = { RGR_CA_DATA: DEMO_DATA, RGR_QUIET: '1' };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const title = (t) => console.log(`\n\x1b[1m\x1b[33m════════ ${t} ════════\x1b[0m`);
const note = (t) => console.log(`\x1b[2m${t}\x1b[0m`);

async function expectFailure(promise, label) {
    try {
        await promise;
        console.log(`\x1b[31m✘ ${label}: неочікувано пройшло\x1b[0m`);
    } catch {
        console.log(`\x1b[32m✔ ${label}: відхилено\x1b[0m`);
    }
    await sleep(500);
}

(async () => {
    fs.rmSync(DEMO_DATA, { recursive: true, force: true });
    fs.rmSync(path.join(__dirname, 'received'), { recursive: true, force: true });
    const ca = await startCaProcess(env);

    title('0. Запуск мережі Dragonfly+');
    printTopology();
    const { nodes, hosts, ms } = await startNetwork({ env });
    const { A, B, F } = nodes;
    console.log(`Усі ${Object.keys(nodes).length} вузлів (кожен — окремий процес) і ${topology.links.length} канали піднято за ${ms} мс. Маршрути хоста A:`);
    console.table(df.routeTable(topology, 'A'));

    title('1. Рукостискання між хостами різних груп: A (група 1) і F (група 3)');
    note(`клієнт A — процес PID ${A.pid}, сервер F — процес PID ${F.pid}`);
    const routeAF = df.path(topology, 'A', 'F');
    const globalSpine = nodes[routeAF[3]];
    await Promise.all([A, F].map((h) => h.call('setVerbose', true)));
    await globalSpine.call('tap', 'watch');
    await A.call('connect', 'F');
    await sleep(200);
    await A.call('sendChat', 'F', 'Привіт, F! Це секретне повідомлення від A.');
    await sleep(300);
    await F.call('sendChat', 'A', 'Привіт, A! Отримав.');
    await sleep(300);
    await globalSpine.call('tap', null);
    await Promise.all([A, F].map((h) => h.call('setVerbose', false)));

    title('2. Передача файлу A → D і обмеження розміру радіокадру');
    note(`маршрут A → D: ${df.path(topology, 'A', 'D').join(' → ')}`);
    await A.call('connect', 'D');
    const before = await linkLoad(nodes);
    const info = await A.call('sendFile', 'D', path.join(__dirname, 'sample.txt'));
    await sleep(1000);
    const used = diffLoad(before, await linkLoad(nodes)).filter((e) => e.packets > 0);
    note(`файл ${info.size} Б — три записи (file_begin, file_chunk, file_end); кожен пакет розбито на радіокадри ≤ ${topology.radio.mtu} Б:`);
    console.table(used);

    title('3. Обмін all-to-all між усіма хостами');
    note(`кожен з ${hosts.length} хостів надсилає власне зашифроване повідомлення кожному іншому: ${hosts.length * (hosts.length - 1)} повідомлень, ${hosts.length * (hosts.length - 1) / 2} сеансів`);
    await Promise.all(hosts.map((h) => h.call('forget', topology.hosts))); // усі сеанси з нуля, щоб навантаження було порівнянним
    const beforeA2A = await linkLoad(nodes);
    const result = await allToAll(hosts, { text: 'all-to-all' });
    await sleep(500);
    console.log(`сеансів: ${result.pairs} (нових рукостискань ${result.newHandshakes}, ${result.handshakeMs} мс), повідомлень доставлено ${result.delivered}/${result.expected} за ${result.ms} мс`);
    console.table(result.matrix);
    if (result.errors.length) console.log(result.errors);
    const a2aLoad = diffLoad(beforeA2A, await linkLoad(nodes));
    note('навантаження глобальних каналів під час all-to-all (кожна пара груп з\'єднана двома площинами — S*1 і S*2):');
    console.table(a2aLoad.filter((e) => e.kind === 'global'));
    console.table(summarizeLoad(a2aLoad));

    title('4. Бродкаст від A усім хостам деревом Dragonfly+');
    note(`дерево: ${df.formatTree(topology, 'A')}`);
    const { newKeys } = await prepareBroadcast(hosts, [A]);
    await sleep(500);
    note(`груповий ключ A роздано ${newKeys} хостам через захищені сеанси; далі — один зашифрований пакет, який копіюють комутатори:`);
    const beforeBcast = await linkLoad(nodes);
    const bcast = await broadcast(hosts, [A], { text: 'Увага всім! Бродкаст від A.' });
    const bcastLoad = diffLoad(beforeBcast, await linkLoad(nodes)).filter((e) => e.packets > 0);
    console.log(`доставлено ${bcast.delivered}/${bcast.expected}; передач пакета каналами: ${bcastLoad.reduce((sum, e) => sum + e.packets, 0)} (окремими повідомленнями кожному було б ${df.unicastHops(topology, 'A')})`);
    console.table(summarizeLoad(bcastLoad));
    note('те саме від кожного хоста (all-to-all broadcast):');
    await prepareBroadcast(hosts, hosts);
    await sleep(500);
    const beforeAllData = await linkLoad(nodes);
    hosts.forEach((h) => { h.muted = true; });   // 6 × 5 рядків журналу замінює матриця
    const all = await broadcast(hosts, hosts, { text: 'бродкаст' });
    hosts.forEach((h) => { h.muted = false; });
    const allPackets = diffLoad(beforeAllData, await linkLoad(nodes)).reduce((sum, e) => sum + e.packets, 0);
    console.log(`доставлено ${all.delivered}/${all.expected}; передач пакетів каналами: ${allPackets} (окремими повідомленнями було б ${hosts.reduce((sum, h) => sum + df.unicastHops(topology, h.id), 0)})`);
    console.table(all.matrix);

    title('Перевірка 1. Хост-самозванець із самопідписаним сертифікатом "F"');
    await F.call('impersonate', true);
    await expectFailure(B.call('handshake', 'F'), 'самопідписаний сертифікат');
    await F.call('impersonate', false);

    title('Перевірка 2. Комутатор на маршруті змінює зашифрований запис A → F');
    note(`маршрут A → F: ${routeAF.join(' → ')}; змінює ${globalSpine.id}`);
    await globalSpine.call('tap', 'flip');
    await A.call('sendChat', 'F', 'Переказати 100 грн');
    await sleep(500);
    await globalSpine.call('tap', null);
    note('сеанс розірвано; наступне повідомлення A встановлює новий:');
    await A.call('setVerbose', true);
    await A.call('sendChat', 'F', 'Повторна спроба після нового рукостискання');
    await sleep(500);

    Object.values(nodes).forEach((n) => n.stop());
    ca.disconnect();
    console.log('\n\x1b[1m\x1b[32mДемонстрацію завершено.\x1b[0m');
    setTimeout(() => process.exit(0), 300);
})().catch((e) => { console.error(e); process.exit(1); });
