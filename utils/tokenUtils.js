const jwt = require('jsonwebtoken');
require('dotenv').config();

exports.generateAccessToken = (travelerId, role) => {
  return jwt.sign(
    { id: travelerId, role },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRY }
  );
};

exports.generateRefreshToken = (travelerId) => {
  return jwt.sign(
    { id: travelerId },
    process.env.REFRESH_TOKEN_SECRET,
    { expiresIn: process.env.REFRESH_TOKEN_EXPIRY }
  );
};

exports.verifyAccessToken = (token) => {
  return jwt.verify(token, process.env.JWT_SECRET);
};

exports.verifyRefreshToken = (token) => {
  return jwt.verify(token, process.env.REFRESH_TOKEN_SECRET);
};