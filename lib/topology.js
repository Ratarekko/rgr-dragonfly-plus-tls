const config = require('../topology.json');
const { buildDragonflyPlus } = require('./dragonfly');

// Повна топологія (вузли, канали, хости), побудована за параметрами з topology.json
module.exports = { ca: config.ca, radio: config.radio, params: config.dragonflyPlus, ...buildDragonflyPlus(config.dragonflyPlus) };
