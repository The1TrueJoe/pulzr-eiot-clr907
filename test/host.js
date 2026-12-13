// The parts of Pulzr's codec API (`pulzr`) the codec uses, for Node.
const crypto = require('node:crypto');
const { DOMParser } = require('@xmldom/xmldom');

function convert(n) {
  return {
    name: n.nodeName, local: n.localName, attrs: {},
    text: Array.from(n.childNodes).filter((c) => c.nodeType === 3).map((c) => c.data).join(''),
    children: Array.from(n.childNodes).filter((c) => c.nodeType === 1).map(convert),
  };
}

global.pulzr = {
  md5: (t) => Uint8Array.from(crypto.createHash('md5').update(t).digest()),
  xml: (text) => convert(new DOMParser().parseFromString(text, 'text/xml').documentElement),
};

module.exports = require('../decoder.js');
