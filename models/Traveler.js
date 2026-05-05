const mongoose = require('mongoose');
const bcrypt = require('bcrypt');

const travelerSchema = new mongoose.Schema({
  fullName: {
    type: String,
    required: [true, 'Le nom complet est requis'],
    trim: true,
    minlength: 3
  },
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    match: [/^\S+@\S+\.\S+$/, 'Email invalide']
  },
  password: {
    type: String,
    required: true,
    minlength: 6,
    select: false
  },
  role: {
    type: String,
    enum: ['traveler', 'admin'],
    default: 'traveler'
  },
  refreshToken: {
    type: String,
    select: false
  },
  preferences: {
    language: { type: String, default: 'fr' },
    newsletter: { type: Boolean, default: false }
  },
  createdAt: { type: Date, default: Date.now }
});

travelerSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  const salt = await bcrypt.genSalt(12);
  this.password = await bcrypt.hash(this.password, salt);
  next();
});

travelerSchema.methods.comparePassword = async function(candidatePassword) {
  return await bcrypt.compare(candidatePassword, this.password);
};

module.exports = mongoose.model('Traveler', travelerSchema);