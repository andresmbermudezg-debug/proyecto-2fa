import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import db from '../utils/db.js';
import { generateTokens, verifyRefresh } from '../utils/jwtHelper.js';
import { verifyToken } from '../middleware/verifyToken.js';

const router = express.Router();

// POST /api/auth/login — Paso 1 del login
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    console.log('LOGIN attempt:', { email });
    
    const userStmt = db.prepare(`
      SELECT u.*, 
             (SELECT secret FROM user_2fa WHERE user_id = u.id) as secret,
             (SELECT is_enabled FROM user_2fa WHERE user_id = u.id) as twofa_enabled
      FROM users u
      WHERE u.email = ? AND u.is_active = 1
    `);
    
    const user = userStmt.get(email);
    console.log('User found:', { id: user?.id, email: user?.email });

    if (!user || !await bcrypt.compare(password, user.password))
      return res.status(401).json({ error: 'Credenciales incorrectas' });

    console.log('Password match OK');

    const payload = {
      sub:   user.id,
      email: user.email,
      role:  user.role
    };

    if (user.twofa_enabled) {
      console.log('2FA enabled, generating temp token');
      const tempToken = jwt.sign(
        { sub: user.id, type: '2fa_pending' },
        process.env.JWT_ACCESS_SECRET,
        { expiresIn: '5m' }
      );
      return res.json({
        requires2FA: true,
        tempToken,
        message: 'Ingresa el código de tu app autenticadora'
      });
    }

    console.log('2FA not enabled, generating access tokens');
    const tokens = generateTokens(payload);
    const updateStmt = db.prepare('UPDATE users SET last_login = CURRENT_TIMESTAMP, refresh_token = ? WHERE id = ?');
    updateStmt.run(tokens.refreshToken, user.id);

    res.json({ requires2FA: false, ...tokens, user: payload });

  } catch (e) {
    console.error('LOGIN ERROR:', e.message, e.stack);
    res.status(500).json({ error: 'Error interno del servidor' });
  }
});

// POST /api/auth/register — Crear nueva cuenta y emitir tokens
router.post('/register', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Correo y contraseña son obligatorios' });
    if (password.length < 8)
      return res.status(400).json({ error: 'La contraseña debe tener al menos 8 caracteres' });

    const checkStmt = db.prepare('SELECT id FROM users WHERE email = ?');
    const existing = checkStmt.get(email);
    
    if (existing)
      return res.status(409).json({ error: 'El correo ya está registrado' });

    const hashedPassword = await bcrypt.hash(password, 12);
    
    const insertStmt = db.prepare(
      'INSERT INTO users (email, password, role, is_active) VALUES (?, ?, ?, 1)'
    );
    const result = insertStmt.run(email, hashedPassword, 'user');

    const payload = {
      sub:   result.lastInsertRowid,
      email,
      role:  'user'
    };

    const tokens = generateTokens(payload);
    const updateStmt = db.prepare('UPDATE users SET refresh_token = ? WHERE id = ?');
    updateStmt.run(tokens.refreshToken, result.lastInsertRowid);
    res.status(201).json({ ...tokens, user: payload });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Error interno del servidor' });
  }
});

// POST /api/auth/refresh — Renovar access token
router.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    const decoded = verifyRefresh(refreshToken);

    const userStmt = db.prepare('SELECT id, email, role, refresh_token FROM users WHERE id = ?');
    const user = userStmt.get(decoded.sub);

    if (!user) throw new Error('User not found');

    // Verify that the presented refresh token matches the stored one
    if (!user.refresh_token || user.refresh_token !== refreshToken) {
      return res.status(401).json({ error: 'Refresh token inválido o revocado' });
    }

    const tokens = generateTokens({ sub: user.id, email: user.email, role: user.role });
    const updateStmt = db.prepare('UPDATE users SET refresh_token = ? WHERE id = ?');
    updateStmt.run(tokens.refreshToken, user.id);
    res.json(tokens);
  } catch {
    res.status(401).json({ error: 'Refresh token inválido o expirado' });
  }
});

// POST /api/auth/logout — Revocar refresh token
router.post('/logout', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) return res.status(400).json({ error: 'refreshToken requerido' });

    const decoded = verifyRefresh(refreshToken);
    const updateStmt = db.prepare('UPDATE users SET refresh_token = NULL WHERE id = ? AND refresh_token = ?');
    const info = updateStmt.run(decoded.sub, refreshToken);

    if (info.changes === 0) return res.status(400).json({ error: 'Token no válido o ya revocado' });

    res.json({ success: true });
  } catch (e) {
    res.status(400).json({ error: 'Refresh token inválido' });
  }
});

export default router;