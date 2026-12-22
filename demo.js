const fs = require('fs');
const path = require('path');
const df = require('./lib/dragonfly');
const pki = require('./lib/pki');
const { startCA } = require('./ca/ca-server');
const { allToAll } = require('./lib/all-to-all');
const { prepareBroadcast, broadcast } = require('./lib/broadcast');
const { topology, createNetwork, startNetwork, printTopology, linkLoad, diffLoad, summarizeLoad } = require('./lib/bootstrap');

const DEMO_DATA = path.join(__dirname, 'ca', 'data-demo');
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
    const { server: caServer } = await startCA({ dataDir: DEMO_DATA });

    title('0. Запуск мережі Dragonfly+');
    printTopology();
    const { nodes, hosts } = createNetwork({ dataDir: DEMO_DATA, verbose: false });
    const { A, B, D, F } = nodes;
    console.log(`Усі ${Object.keys(nodes).length} вузлів і ${topology.links.length} канали піднято за ${await startNetwork(nodes)} мс. Маршрути хоста A:`);
    console.table(df.routeTable(topology, 'A'));

    title('1. Рукостискання між хостами різних груп: A (група 1) і F (група 3)');
    const routeAF = df.path(topology, 'A', 'F');
    const globalSpine = nodes[routeAF[3]];
    A.verbose = true;
    F.verbose = true;
    globalSpine.hooks.onForward = (p) => {
        if (p.kind === 'data') note(`[${globalSpine.id} бачить у пакеті ${p.src}→${p.dst}] type=${p.body.type}, seq=${p.body.seq}, ct=${p.body.ct.slice(0, 24)}… — лише шифротекст`);
    };
    await A.connect('F');
    await A.sendChat('F', 'Привіт, F! Це секретне повідомлення від A.');
    await sleep(300);
    await F.sendChat('A', 'Привіт, A! Отримав.');
    await sleep(300);
    globalSpine.hooks.onForward = null;
    A.verbose = false;
    F.verbose = false;

    title('2. Передача файлу A → D і обмеження розміру радіокадру');
    note(`маршрут A → D: ${df.path(topology, 'A', 'D').join(' → ')}`);
    await A.connect('D');
    const before = linkLoad(nodes);
    const info = await A.sendFile('D', path.join(__dirname, 'sample.txt'));
    await sleep(1000);
    const used = diffLoad(before, linkLoad(nodes)).filter((e) => e.packets > 0);
    note(`файл ${info.size} Б — три записи (file_begin, file_chunk, file_end); кожен пакет розбито на радіокадри ≤ ${topology.radio.mtu} Б:`);
    console.table(used);

    title('3. Обмін all-to-all між усіма хостами');
    note(`кожен з ${hosts.length} хостів надсилає власне зашифроване повідомлення кожному іншому: ${hosts.length * (hosts.length - 1)} повідомлень, ${hosts.length * (hosts.length - 1) / 2} сеансів`);
    hosts.forEach((h) => h.sessions.clear()); // усі сеанси з нуля, щоб навантаження було порівнянним
    const beforeA2A = linkLoad(nodes);
    const result = await allToAll(hosts, { text: 'all-to-all' });
    await sleep(500);
    console.log(`сеансів: ${result.pairs} (нових рукостискань ${result.newHandshakes}, ${result.handshakeMs} мс), повідомлень доставлено ${result.delivered}/${result.messages} за ${result.exchangeMs} мс`);
    console.table(result.matrix);
    if (result.errors.length) console.log(result.errors);
    const a2aLoad = diffLoad(beforeA2A, linkLoad(nodes));
    note('навантаження глобальних каналів під час all-to-all (кожна пара груп з\'єднана двома площинами — S*1 і S*2):');
    console.table(a2aLoad.filter((e) => e.kind === 'global'));
    console.table(summarizeLoad(a2aLoad));

    title('4. Бродкаст від A усім хостам деревом Dragonfly+');
    note(`дерево: ${df.formatTree(topology, 'A')}`);
    const { newKeys } = await prepareBroadcast(hosts, [A]);
    await sleep(500);
    note(`груповий ключ A роздано ${newKeys} хостам через захищені сеанси; далі — один зашифрований пакет, який копіюють комутатори:`);
    const beforeBcast = linkLoad(nodes);
    const bcast = await broadcast(hosts, [A], { text: 'Увага всім! Бродкаст від A.' });
    const bcastLoad = diffLoad(beforeBcast, linkLoad(nodes)).filter((e) => e.packets > 0);
    const hops = (from) => hosts.reduce((sum, h) => (h === from ? sum : sum + df.path(topology, from.id, h.id).length - 1), 0);
    console.log(`доставлено ${bcast.delivered}/${bcast.expected}; передач пакета каналами: ${bcastLoad.reduce((sum, e) => sum + e.packets, 0)} (окремими повідомленнями кожному було б ${hops(A)})`);
    console.table(summarizeLoad(bcastLoad));
    note('те саме від кожного хоста (all-to-all broadcast):');
    await prepareBroadcast(hosts, hosts);
    await sleep(500);
    const beforeAllData = linkLoad(nodes);
    const log = hosts.map((h) => h.out);
    hosts.forEach((h) => { h.out = () => {}; });   // 6 × 5 рядків журналу замінює матриця
    const all = await broadcast(hosts, hosts, { text: 'бродкаст' });
    hosts.forEach((h, i) => { h.out = log[i]; });
    const allPackets = diffLoad(beforeAllData, linkLoad(nodes)).reduce((sum, e) => sum + e.packets, 0);
    console.log(`доставлено ${all.delivered}/${all.expected}; передач пакетів каналами: ${allPackets} (окремими повідомленнями було б ${hosts.reduce((sum, h) => sum + hops(h), 0)})`);
    console.table(all.matrix);

    title('Перевірка 1. Хост-самозванець із самопідписаним сертифікатом "F"');
    const realF = { certPem: F.certPem, keys: F.keys };
    const fake = pki.createSelfSigned('F');
    F.certPem = fake.certPem;
    F.keys = { privateKey: fake.keyPem };
    B.forget('F');
    F.forget('B');
    await expectFailure(B.connect('F'), 'самопідписаний сертифікат');
    Object.assign(F, realF);

    title('Перевірка 2. Комутатор на маршруті змінює зашифрований запис A → F');
    note(`маршрут A → F: ${routeAF.join(' → ')}; змінює ${globalSpine.id}`);
    globalSpine.hooks.onForward = (p) => {
        if (p.kind === 'data' && p.src === 'A') {
            const ct = Buffer.from(p.body.ct, 'base64');
            ct[0] ^= 1;
            p.body.ct = ct.toString('base64');
            note(`[${globalSpine.id}] змінено 1 біт шифротексту`);
        }
    };
    await A.sendChat('F', 'Переказати 100 грн');
    await sleep(500);
    globalSpine.hooks.onForward = null;
    note('сеанс розірвано; наступне повідомлення A встановлює новий:');
    A.verbose = true;
    await A.sendChat('F', 'Повторна спроба після нового рукостискання');
    await sleep(500);

    Object.values(nodes).forEach((n) => n.stop());
    caServer.close();
    console.log('\n\x1b[1m\x1b[32mДемонстрацію завершено.\x1b[0m');
    setTimeout(() => process.exit(0), 300);
})().catch((e) => { console.error(e); process.exit(1); });
