// Дії зловмисника для demo.js
const pki = require('./pki');

const dim = (s) => `\x1b[2m${s}\x1b[0m`;

// Комутатор переглядає ('watch') або змінює ('flip') записи, які пересилає
function tap(node, mode) {
    node.onForward = !mode ? null : (p) => {
        if (p.kind !== 'data') return;
        if (mode === 'watch') {
            node.out(dim(`[${node.id} бачить у пакеті ${p.src}→${p.dst}] type=${p.body.type}, seq=${p.body.seq}, ct=${p.body.ct.slice(0, 24)}… — лише шифротекст`));
        } else {
            const ct = Buffer.from(p.body.ct, 'base64');
            ct[0] ^= 1;
            p.body.ct = ct.toString('base64');
            node.out(dim(`[${node.id}] змінено 1 біт шифротексту`));
        }
    };
}

// Хост видає себе за справжній із самопідписаним сертифікатом
function impersonate(host, on) {
    if (on) {
        const fake = pki.createSelfSigned(host.id);
        host.real = { certPem: host.certPem, keys: host.keys };
        host.certPem = fake.certPem;
        host.keys = { privateKey: fake.keyPem };
    } else if (host.real) {
        Object.assign(host, host.real);
        host.real = null;
    }
}

module.exports = { tap, impersonate };
