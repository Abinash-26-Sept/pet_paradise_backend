import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';
import pool from '../config/db.js';

// 1. SIGNUP
export const signup = async (req, res) => {
  const { fullName, email, password } = req.body;

  if (!fullName || !email || !password) {
    return res.status(400).json({ message: 'All fields are required.' });
  }

  try {
    const [existingUser] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);
    if (existingUser.length > 0) {
      return res.status(409).json({ message: 'Email is already registered.' });
    }

    // Encrypt password using bcrypt
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    await pool.query(
      'INSERT INTO users (full_name, email, password) VALUES (?, ?, ?)',
      [fullName, email, hashedPassword]
    );

    res.status(201).json({ message: 'Account created successfully! Please log in.' });
  } catch (error) {
    console.error('Signup Error:', error);
    res.status(500).json({ message: 'Server error during registration.' });
  }
};

// 2. LOGIN (Creates Session ID + JWT Token)
export const login = async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: 'Email and password are required.' });
  }

  try {
    const [users] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
    if (users.length === 0) {
      return res.status(401).json({ message: 'Invalid email or password.' });
    }

    const user = users[0];
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(401).json({ message: 'Invalid email or password.' });
    }

    // Generate a unique Session ID and store it in MySQL
    const sessionId = uuidv4();
    await pool.query('UPDATE users SET session_id = ? WHERE id = ?', [sessionId, user.id]);

    // Sign JWT containing userId and sessionId
    const token = jwt.sign(
      { userId: user.id, email: user.email, sessionId },
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(200).json({
      message: 'Login successful!',
      token,
      sessionId,
      user: {
        id: user.id,
        fullName: user.full_name,
        email: user.email,
      },
    });
  } catch (error) {
    console.error('Login Error:', error);
    res.status(500).json({ message: 'Server error during login.' });
  }
};

// 3. FORGOT PASSWORD (Reset Password)
export const forgotPassword = async (req, res) => {
  const { email, newPassword } = req.body;

  if (!email || !newPassword) {
    return res.status(400).json({ message: 'Email and new password are required.' });
  }

  try {
    const [users] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);
    if (users.length === 0) {
      return res.status(404).json({ message: 'No account found with this email.' });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);

    // Update password and clear any old session_id for security
    await pool.query(
      'UPDATE users SET password = ?, session_id = NULL WHERE email = ?',
      [hashedPassword, email]
    );

    res.status(200).json({ message: 'Password updated successfully! You can now log in.' });
  } catch (error) {
    console.error('Forgot Password Error:', error);
    res.status(500).json({ message: 'Server error while resetting password.' });
  }
};

// 4. LOGOUT (Clears Session ID in DB)
export const logout = async (req, res) => {
  try {
    await pool.query('UPDATE users SET session_id = NULL WHERE id = ?', [req.user.id]);
    res.status(200).json({ message: 'Logged out successfully.' });
  } catch (error) {
    console.error('Logout Error:', error);
    res.status(500).json({ message: 'Server error during logout.' });
  }
};

// 5. VERIFY SESSION (Used when visiting protected routes like Shop)
export const getProfile = async (req, res) => {
  res.status(200).json({
    user: {
      id: req.user.id,
      fullName: req.user.full_name,
      email: req.user.email,
    },
  });
};