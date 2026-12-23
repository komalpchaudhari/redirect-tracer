import { applySecurityHeaders } from '../lib/security.js';

export default function handler(req, res) {
  applySecurityHeaders(res);
  res.setHeader('Cache-Control', 'no-store');
  res.status(200).json({ status: 'ok', time: new Date().toISOString() });
}
