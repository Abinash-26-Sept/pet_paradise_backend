import jwt from 'jsonwebtoken';
import pool from '../config/db.js';

export const verifyToken = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ message: 'Access denied. No token provided.' });
    }

    const token = authHeader.split(' ')[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // Check if session_id is still valid in MySQL
    const [rows] = await pool.query(
      'SELECT id, full_name, email, session_id FROM users WHERE id = ?',
      [decoded.userId]
    );

    if (rows.length === 0 || rows[0].session_id !== decoded.sessionId) {
      return res.status(401).json({ message: 'Session expired or invalid. Please log in again.' });
    }

    req.user = rows[0];
    next();
  } catch (error) {
    return res.status(401).json({ message: 'Invalid or expired token.' });
  }
};