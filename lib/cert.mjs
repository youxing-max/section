// lib/cert.mjs —— 读取叶子证书信息（用于有效期与签发者）
import tls from 'node:tls';

export function certInfo(hostname, { timeout = 6000 } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (payload) => {
      if (settled) return;
      settled = true;
      resolve(payload);
    };
    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      rejectUnauthorized: false,
      timeout,
    });
    socket.on('secureConnect', () => {
      try {
        const peer = socket.getPeerCertificate(true);
        if (!peer || !peer.valid_to) return done({ error: 'NO_CERT' });
        const validTo = new Date(peer.valid_to);
        const validFrom = new Date(peer.valid_from);
        const daysRemaining = Math.floor((validTo.getTime() - Date.now()) / 86400000);
        const issuer = peer.issuer || {};
        const subject = peer.subject || {};
        done({
          ok: true,
          validFrom: validFrom.toISOString(),
          validTo: validTo.toISOString(),
          daysRemaining,
          issuer: issuer.O || issuer.CN || '未知',
          subject: subject.CN || hostname,
          san: peer.subjectaltname || null,
          serialNumber: peer.serialNumber || null,
          fingerprint: peer.fingerprint || null,
        });
      } catch (err) {
        done({ error: String(err && err.message ? err.message : err) });
      } finally {
        socket.end();
      }
    });
    socket.on('error', (err) => done({ error: err.code || err.message }));
    socket.on('timeout', () => {
      socket.destroy();
      done({ error: 'ETIMEDOUT' });
    });
  });
}
