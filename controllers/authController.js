const Traveler = require('../models/Traveler');
const { generateAccessToken, generateRefreshToken, verifyRefreshToken } = require('../utils/tokenUtils');

exports.registerWithJWT = async (req, res) => {
    try {
        const { fullName, email, password } = req.body;
        
        const existing = await Traveler.findOne({ email });
        if (existing) {
            return res.status(400).json({ success: false, message: 'Email deja utilise' });
        }
        
        const traveler = await Traveler.create({ fullName, email, password });
        const accessToken = generateAccessToken(traveler._id, traveler.role);
        const refreshToken = generateRefreshToken(traveler._id);
        
        traveler.refreshToken = refreshToken;
        await traveler.save();
        
        res.cookie('refreshToken', refreshToken, { httpOnly: true, maxAge: 7 * 24 * 60 * 60 * 1000 });
        
        return res.status(201).json({
            success: true,
            accessToken,
            traveler: { id: traveler._id, fullName, email, role: traveler.role }
        });
    } catch (error) {
        return res.status(500).json({ success: false, error: error.message });
    }
};

exports.loginWithJWT = async (req, res) => {
    try {
        const { email, password } = req.body;
        
        const traveler = await Traveler.findOne({ email }).select('+password');
        if (!traveler) {
            return res.status(401).json({ success: false, message: 'Identifiants invalides' });
        }
        
        const isMatch = await traveler.comparePassword(password);
        if (!isMatch) {
            return res.status(401).json({ success: false, message: 'Identifiants invalides' });
        }
        
        const accessToken = generateAccessToken(traveler._id, traveler.role);
        const refreshToken = generateRefreshToken(traveler._id);
        
        traveler.refreshToken = refreshToken;
        await traveler.save();
        
        res.cookie('refreshToken', refreshToken, { httpOnly: true });
        
        return res.status(200).json({ success: true, accessToken });
    } catch (error) {
        return res.status(500).json({ success: false, error: error.message });
    }
};

exports.refreshToken = async (req, res) => {
    const refreshToken = req.cookies.refreshToken;
    if (!refreshToken) {
        return res.status(401).json({ success: false, message: 'Refresh token manquant' });
    }
    
    try {
        const decoded = verifyRefreshToken(refreshToken);
        const traveler = await Traveler.findOne({ _id: decoded.id, refreshToken });
        
        if (!traveler) {
            return res.status(403).json({ success: false, message: 'Refresh token invalide' });
        }
        
        const newAccessToken = generateAccessToken(traveler._id, traveler.role);
        return res.json({ success: true, accessToken: newAccessToken });
    } catch (error) {
        return res.status(403).json({ success: false, message: 'Refresh token expire' });
    }
};

exports.logoutWithJWT = async (req, res) => {
    const refreshToken = req.cookies.refreshToken;
    if (refreshToken) {
        await Traveler.findOneAndUpdate({ refreshToken }, { refreshToken: null });
    }
    res.clearCookie('refreshToken');
    return res.json({ success: true, message: 'Deconnecte' });
};

exports.getProfileWithJWT = async (req, res) => {
    try {
        const traveler = await Traveler.findById(req.user.id).select('-password -refreshToken');
        if (!traveler) {
            return res.status(404).json({ success: false, message: 'Utilisateur non trouve' });
        }
        return res.json({ success: true, traveler });
    } catch (error) {
        return res.status(500).json({ success: false, error: error.message });
    }
};