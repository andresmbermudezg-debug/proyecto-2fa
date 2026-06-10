import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, '../.env') });

console.log('JWT secrets loaded:', {
  access: Boolean(process.env.JWT_ACCESS_SECRET),
  refresh: Boolean(process.env.JWT_REFRESH_SECRET)
});

import express from 'express';
import cors from 'cors';
import fs from 'fs';
import authRoutes from './routes/auth.routes.js';
import tfaRoutes from './routes/twofa.routes.js';
import reservationRoutes from './routes/reservations.routes.js';
import { initDb } from './utils/db.js';

initDb();
console.log('✓ Base de datos SQLite inicializada');

const app = express();

// Middleware global
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:4200',
  credentials: true
}));
app.use(express.json());

// Rate limiting básico anti-brute-force
const loginAttempts = new Map();
app.use('/api/auth/login', (req, res, next) => {
  const ip = req.ip;
  const data = loginAttempts.get(ip) || { count: 0, time: Date.now() };
  if (Date.now() - data.time > 15 * 60000) loginAttempts.delete(ip);
  if (data.count >= 5)
    return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
  loginAttempts.set(ip, { count: data.count + 1, time: data.time });
  next();
});

// Rutas
app.use('/api/auth', authRoutes);
app.use('/api/2fa', tfaRoutes);
app.use('/api/reservations', reservationRoutes);

// Health check
app.get('/health', (_, res) => res.json({ status: 'ok' }));

// Serve frontend production files if present
const distPath = path.resolve(process.cwd(), '..', 'frontend', 'dist', 'frontend', 'browser');
console.log('Buscando frontend en:', distPath);
console.log('¿Existe?', fs.existsSync(distPath));
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.use((req, res, next) => {
    if (req.path.startsWith('/api')) return next();
    res.sendFile(path.join(distPath, 'index.csr.html'));
  });
} else {
  // fallback root for API-only deployments
  app.get('/', (_, res) => res.send('API running. Frontend not built.'));
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () =>
  console.log(`🚀 Node API corriendo en http://localhost:${PORT}`)
);