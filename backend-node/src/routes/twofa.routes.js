import express from 'express';
import jwt from 'jsonwebtoken';
import db from '../utils/db.js';
import speakeasy from 'speakeasy';
import QRCode from 'qrcode';
import { verifyToken } from '../middleware/verifyToken.js';
import { generateTokens } from '../utils/jwtHelper.js';

const router = express.Router();

// POST /api/2fa/setup — Genera secreto TOTP + QR
router.post('/setup', verifyToken, async (req, res) => {
  const userId = req.user.sub;
  const email = req.user.email;

  try {
    const secret = speakeasy.generateSecret({
      name: `MiApp (${email})`,
      length: 20
    });

    const upsertStmt = db.prepare(`
      INSERT INTO user_2fa (user_id, secret, is_enabled) 
      VALUES (?, ?, 0)
      ON CONFLICT(user_id) DO UPDATE SET secret = ?, is_enabled = 0
    `);
    upsertStmt.run(userId, secret.base32, secret.base32);

    const qrCode = await QRCode.toDataURL(secret.otpauth_url);

    res.json({
      secret: secret.base32,
      qrCodeUri: qrCode
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Error al generar QR' });
  }
});

// POST /api/2fa/complete-login — Verificar código post-login
router.post('/complete-login', async (req, res) => {
  try {
    const { tempToken, code } = req.body;

    const decoded = jwt.verify(tempToken, process.env.JWT_ACCESS_SECRET);
    if (decoded.type !== '2fa_pending') throw new Error('Token inválido');

    const userStmt = db.prepare(`
      SELECT u.email, u.role, f.secret
      FROM users u 
      JOIN user_2fa f ON f.user_id = u.id
      WHERE u.id = ? AND f.is_enabled = 1
    `);
    
    const userData = userStmt.get(decoded.sub);
    if (!userData) return res.status(404).json({ error: '2FA no habilitado' });

    const valid = speakeasy.totp.verify({
      secret: userData.secret,
      encoding: 'base32',
      token: code.replace(/\D/g, ''),
      window: 1
    });

    if (!valid)
      return res.status(401).json({ error: 'Código incorrecto o expirado' });

    const tokens = generateTokens({
      sub: decoded.sub,
      email: userData.email,
      role: userData.role
    });

    // Guardar refresh token para permitir revocación en logout
    const updateStmt = db.prepare('UPDATE users SET refresh_token = ? WHERE id = ?');
    updateStmt.run(tokens.refreshToken, decoded.sub);

    res.json({ success: true, ...tokens });

  } catch (e) {
    console.error(e);
    res.status(401).json({ error: e.message });
  }
});

// POST /api/2fa/enable — Verifica el código TOTP y habilita 2FA para el usuario
router.post('/enable', verifyToken, async (req, res) => {
  try {
    console.log('ENABLE 2FA request body:', req.body);
    console.log('ENABLE 2FA user:', req.user);

    const { code } = req.body;
    const userId = req.user.sub;

    const secretStmt = db.prepare(`
      SELECT secret FROM user_2fa WHERE user_id = ?
    `);
    const user2fa = secretStmt.get(userId);
    console.log('ENABLE 2FA stored secret:', !!user2fa?.secret);

    if (!user2fa || !user2fa.secret)
      return res.status(400).json({ error: 'No se ha generado un código 2FA' });

    const valid = speakeasy.totp.verify({
      secret: user2fa.secret,
      encoding: 'base32',
      token: code.replace(/\D/g, ''),
      window: 1
    });

    console.log('ENABLE 2FA valid:', valid);

    if (!valid)
      return res.status(401).json({ error: 'Código incorrecto o expirado' });

    const updateStmt = db.prepare(`
      UPDATE user_2fa SET is_enabled = 1 WHERE user_id = ?
    `);
    updateStmt.run(userId);

    res.json({ success: true, message: '2FA habilitado correctamente' });
  } catch (e) {
    console.error('ENABLE 2FA ERROR:', e.message, e.stack);
    res.status(500).json({ error: 'Error al habilitar 2FA' });
  }
});

export default router;
