const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const certsDir = path.join(__dirname, 'certs');

if (!fs.existsSync(certsDir)) {
  fs.mkdirSync(certsDir, { recursive: true });
}

const keyPath = path.join(certsDir, 'key.pem');
const certPath = path.join(certsDir, 'cert.pem');

if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
  console.log('Los certificados ya existen en /certs/');
  console.log('  - key.pem');
  console.log('  - cert.pem');
  process.exit(0);
}

console.log('Generando certificados SSL auto-firmados para localhost...');

try {
  execSync(
    `openssl req -x509 -newkey rsa:2048 -nodes ` +
    `-keyout "${keyPath}" -out "${certPath}" ` +
    `-days 365 ` +
    `-subj "/C=ES/ST=Local/L=Local/O=LMStudio/CN=localhost" ` +
    `-addext "subjectAltName=DNS:localhost,IP:127.0.0.1"`,
    { stdio: 'inherit' }
  );
  console.log('\nCertificados generados exitosamente en /certs/');
} catch (error) {
  console.error('Error generando certificados. Asegúrate de tener openssl instalado.');
  console.error('En Ubuntu/Debian: sudo apt install openssl');
  process.exit(1);
}
