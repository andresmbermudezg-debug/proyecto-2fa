import express from 'express';
import db from '../utils/db.js';
import { verifyToken } from '../middleware/verifyToken.js';

const router = express.Router();

// POST /api/reservations — guardar reserva del usuario autenticado
router.post('/', verifyToken, (req, res) => {
  try {
    const { origin, destination, depart_date, return_date, passengers } = req.body;
    const userId = req.user.sub;

    if (!origin || !destination || !depart_date || !passengers) {
      return res.status(400).json({ error: 'Faltan campos obligatorios' });
    }

    const insertStmt = db.prepare(`
      INSERT INTO reservations (user_id, origin, destination, depart_date, return_date, passengers)
      VALUES (?, ?, ?, ?, ?, ?)
    `);

    const result = insertStmt.run(
      userId,
      origin,
      destination,
      depart_date,
      return_date || null,
      Number(passengers)
    );

    res.status(201).json({
      id: result.lastInsertRowid,
      user_id: userId,
      origin,
      destination,
      depart_date,
      return_date: return_date || null,
      passengers: Number(passengers)
    });
  } catch (e) {
    console.error('RESERVATION CREATE ERROR:', e.message);
    res.status(500).json({ error: 'Error al guardar la reserva' });
  }
});

// GET /api/reservations — listar las reservas del usuario autenticado
router.get('/', verifyToken, (req, res) => {
  try {
    const userId = req.user.sub;
    const listStmt = db.prepare(`
      SELECT id, origin, destination, depart_date, return_date, passengers, created_at
      FROM reservations
      WHERE user_id = ?
      ORDER BY created_at DESC
    `);
    const reservations = listStmt.all(userId);
    res.json({ reservations });
  } catch (e) {
    console.error('RESERVATION LIST ERROR:', e.message);
    res.status(500).json({ error: 'Error al obtener las reservas' });
  }
});

export default router;
