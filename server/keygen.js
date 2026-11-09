// Genera la coppia di chiavi del server e scrive la chiave pubblica nel client.
//   node keygen.js [URL_API_DI_DEFAULT]
// - private_key.pem resta SOLO sul server (non va mai distribuita né messa nel client)
// - ../acscan/acs_config.h viene compilato dentro acscan.exe
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const keyFile = path.join(__dirname, 'private_key.pem');
const cfgFile = path.join(__dirname, '..', 'acscan', 'acs_config.h');
const defaultApi = process.argv[2] || '';

let privateKey;
if (fs.existsSync(keyFile)) {
  privateKey = crypto.createPrivateKey(fs.readFileSync(keyFile));
  console.log('Chiave privata esistente riutilizzata:', keyFile);
} else {
  privateKey = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
  fs.writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  console.log('Nuova chiave privata creata:', keyFile);
}
const jwk = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
const pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);

fs.writeFileSync(cfgFile,
  '// Generato da server/keygen.js - non modificare a mano.\n' +
  '// Chiave PUBBLICA del server (P-256, punto non compresso). Non è un segreto.\n' +
  `#define ACS_SERVER_PUBKEY_HEX "${pub.toString('hex')}"\n` +
  '// URL dell\'API usato se non si passa --api (vuoto = nessun invio automatico)\n' +
  `#define ACS_DEFAULT_API "${defaultApi.replace(/["\\]/g, '')}"\n`);
console.log('Configurazione del client scritta:', cfgFile);
console.log('Ricompila acscan.exe con build.bat.');
