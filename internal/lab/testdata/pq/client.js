// TLS client on Node's bundled OpenSSL. usage: node client.js CAFILE PORT
// Prints 'ok <group>' or 'fail <reason>'.
const tls = require('tls'), fs = require('fs');
const [ca, port] = process.argv.slice(2);
const s = tls.connect({ host: '127.0.0.1', port: +port, servername: 'svc.lab.test', ca: fs.readFileSync(ca) }, () => {
  const k = s.getEphemeralKeyInfo() || {};
  console.log('ok', k.name || k.type || '-');
  s.end();
});
s.setTimeout(10000, () => { console.log('fail timeout'); s.destroy(); });
s.on('error', e => { console.log('fail', e.code || '', e.message); });
