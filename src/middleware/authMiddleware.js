const jwt = require('jsonwebtoken');
const User = require('../models/User');

const protect = async (req, res, next) => {
  try {
    const token =
      req.headers.authorization?.split(' ')[1] || req.cookies?.token;

    if (!token)
      return res.status(401).json({ success: false, message: 'No token provided.' });

    let decoded;
    try {
      decoded = jwt.verify(token, process.env.JWT_SECRET);
    } catch {
      return res.status(401).json({ success: false, message: 'Invalid or expired token.' });
    }

    const user = await User.findById(decoded.id).select('+blacklistedTokens');
    if (!user)
      return res.status(401).json({ success: false, message: 'User not found.' });

    if (user.isTokenBlacklisted(token))
      return res.status(401).json({ success: false, message: 'Token invalidated. Please log in again.' });

    req.user = user;
    req.token = token;
    next();
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
};

module.exports = { protect };
