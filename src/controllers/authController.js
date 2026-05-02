const jwt = require('jsonwebtoken');
const User = require('../models/User');

const signToken = (id) =>
  jwt.sign({ id }, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRES_IN || '7d' });

const sendToken = (user, status, res, message) => {
  const token = signToken(user._id);
  res
    .status(status)
    .cookie('token', token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', maxAge: 7 * 24 * 60 * 60 * 1000 })
    .json({ success: true, message, token, data: { user } });
};

// POST /api/auth/register
exports.registerUser = async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password)
      return res.status(400).json({ success: false, message: 'All fields are required.' });

    if (await User.findOne({ email }))
      return res.status(409).json({ success: false, message: 'Email already registered.' });

    const user = await User.create({ name, email, password });
    sendToken(user, 201, res, 'Registered successfully.');
  } catch (err) {
    if (err.name === 'ValidationError')
      return res.status(400).json({ success: false, message: Object.values(err.errors).map(e => e.message).join(', ') });
    res.status(500).json({ success: false, message: 'Server error.' });
  }
};

// POST /api/auth/login
exports.loginUser = async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ success: false, message: 'Email and password required.' });

    const user = await User.findOne({ email }).select('+password');
    if (!user || !(await user.comparePassword(password)))
      return res.status(401).json({ success: false, message: 'Invalid credentials.' });

    sendToken(user, 200, res, 'Logged in successfully.');
  } catch {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
};

// GET /api/auth/profile  (protected)
exports.getProfile = (req, res) => {
  res.status(200).json({ success: true, data: { user: req.user } });
};

// POST /api/auth/logout  (protected)
exports.logoutUser = async (req, res) => {
  try {
    await User.findByIdAndUpdate(req.user._id, { $push: { blacklistedTokens: req.token } });
    res.clearCookie('token').json({ success: true, message: 'Logged out successfully.' });
  } catch {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
};
