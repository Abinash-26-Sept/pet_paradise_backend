import express from 'express';
import {
  signup,
  login,
  forgotPassword,
  logout,
  getProfile,
} from '../controllers/authController.js';
import { verifyToken } from '../middleware/authMiddleware.js';

const router = express.Router();

router.post('/signup', signup);
router.post('/login', login);
router.post('/forgot-password', forgotPassword);
router.post('/logout', verifyToken, logout);
router.get('/profile', verifyToken, getProfile);

export default router;