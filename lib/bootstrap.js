const fs = require('fs');
const path = require('path');
const topology = require('./topology');
const { NetNode } = require('./net-node');
const { Host } = require('./host');
const { DATA_DIR } = require('../ca/ca-server');

const caUrl = `http://localhost:${topology.ca.port}`;

async function caAvailable() {
    try {
        return (await fetch(`${caUrl}/root`)).ok;
    } catch {
        return false;
    }
}

// Усі вузли мережі: комутатори (spine, leaf) і хости
function createNetwork({ dataDir = DATA_DIR, verbose = true, logger } = {}) {
    const rootCertPem = fs.readFileSync(path.join(dataDir, 'root-cert.pem'), 'utf8');
    const enroll = JSON.parse(fs.readFileSync(path.join(dataDir, 'enroll.json'), 'utf8'));
    const nodes = {};
    for (const [id, info] of Object.entries(topology.nodes)) {
        nodes[id] = info.role === 'host'
            ? new Host({ id, topology, rootCertPem, enrollToken: enroll[id], caUrl, verbose, logger })
            : new NetNode({ id, topology, logger });
    }
    const hosts = topology.hosts.map((id) => nodes[id]);
    return { nodes, hosts };
}

async function startNetwork(nodes, timeoutMs = 20000) {
    const all = Object.values(nodes);
    const started = Date.now();
    await Promise.all(all.map((n) => n.start()));
    while (!all.every((n) => n.ready)) {
        if (Date.now() - started > timeoutMs) throw new Error('не всі канали піднялися');
        await new Promise((r) => setTimeout(r, 50));
    }
    return Date.now() - started;
}

function printTopology(log = console.log) {
    const { params, nodes, links } = topology;
    const byRole = (role, g) => Object.keys(nodes).filter((id) => nodes[id].role === role && nodes[id].group === g);
    log(`Топологія Dragonfly+: ${params.groups} групи × (${params.spinesPerGroup} spine + ${params.leavesPerGroup} leaf), ${params.hostsPerLeaf} хост на leaf`);
    for (let g = 1; g <= params.groups; g++) {
        const hosts = byRole('host', g).map((h) => `${h}@${nodes[h].leaf}`);
        log(`  група ${g}: spine ${byRole('spine', g).join(', ')}; leaf ${byRole('leaf', g).join(', ')}; хости ${hosts.join(', ')}`);
    }
    log(`  локальні канали (leaf–spine у групі): ${links.filter((l) => l[2] === 'local').length}`);
    log(`  глобальні канали (spine–spine між групами, кожна група з кожною):`);
    log(`    ${links.filter((l) => l[2] === 'global').map(([a, b]) => `${a}–${b}`).join(', ')}`);
    log(`Радіоканал: кадр ≤ ${topology.radio.mtu} Б корисного навантаження`);
}

// Навантаження на канали (обидва напрямки разом)
function linkLoad(nodes) {
    const load = new Map();
    for (const n of Object.values(nodes)) {
        for (const s of n.linkStats()) {
            const key = [n.id, s.link.split('–')[1]].sort().join('–');
            const entry = load.get(key) || { link: key, kind: s.kind, packets: 0, frames: 0, bytes: 0 };
            entry.packets += s.packets;
            entry.frames += s.frames;
            entry.bytes += s.bytes;
            load.set(key, entry);
        }
    }
    return [...load.values()];
}

function diffLoad(before, after) {
    const prev = new Map(before.map((e) => [e.link, e]));
    return after.map((e) => {
        const p = prev.get(e.link) || { packets: 0, frames: 0, bytes: 0 };
        return { link: e.link, kind: e.kind, packets: e.packets - p.packets, frames: e.frames - p.frames, bytes: e.bytes - p.bytes };
    });
}

function summarizeLoad(load) {
    const names = { host: 'хост–leaf', local: 'leaf–spine', global: 'spine–spine (глобальні)' };
    return Object.entries(names).map(([kind, name]) => {
        const items = load.filter((e) => e.kind === kind);
        return { 'тип каналу': name, 'каналів': items.length, 'пакетів': items.reduce((s, e) => s + e.packets, 0), 'кадрів': items.reduce((s, e) => s + e.frames, 0), 'байт': items.reduce((s, e) => s + e.bytes, 0) };
    });
}

module.exports = { topology, caUrl, caAvailable, createNetwork, startNetwork, printTopology, linkLoad, diffLoad, summarizeLoad };
