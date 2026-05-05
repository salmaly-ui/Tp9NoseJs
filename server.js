const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));

const JWT_SECRET = 'my_secret_key_2024';
const REFRESH_SECRET = 'my_refresh_secret_2024';

let users = [];
let nextId = 1;

function generateAccessToken(userId, email, role) {
    return jwt.sign({ userId, email, role }, JWT_SECRET, { expiresIn: '15m' });
}

function generateRefreshToken(userId) {
    return jwt.sign({ userId }, REFRESH_SECRET, { expiresIn: '7d' });
}

function verifyAccessToken(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ success: false, message: 'Token manquant' });
    }
    
    const token = authHeader.split(' ')[1];
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (error) {
        return res.status(401).json({ success: false, message: 'Token invalide ou expire' });
    }
}

app.post('/api/register', async (req, res) => {
    try {
        const { fullName, email, password } = req.body;
        
        if (!fullName || !email || !password) {
            return res.status(400).json({ success: false, message: 'Tous les champs sont requis' });
        }
        
        const existingUser = users.find(u => u.email === email);
        if (existingUser) {
            return res.status(400).json({ success: false, message: 'Email deja utilise' });
        }
        
        const hashedPassword = await bcrypt.hash(password, 10);
        const newUser = {
            id: nextId++,
            fullName,
            email,
            password: hashedPassword,
            role: 'user',
            refreshToken: null,
            createdAt: new Date()
        };
        
        users.push(newUser);
        
        const accessToken = generateAccessToken(newUser.id, newUser.email, newUser.role);
        const refreshToken = generateRefreshToken(newUser.id);
        
        newUser.refreshToken = refreshToken;
        
        res.cookie('refreshToken', refreshToken, { httpOnly: true, maxAge: 7 * 24 * 60 * 60 * 1000 });
        
        res.status(201).json({
            success: true,
            accessToken,
            user: {
                id: newUser.id,
                fullName: newUser.fullName,
                email: newUser.email,
                role: newUser.role
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        const user = users.find(u => u.email === email);
        if (!user) {
            return res.status(401).json({ success: false, message: 'Email ou mot de passe incorrect' });
        }
        
        const isValidPassword = await bcrypt.compare(password, user.password);
        if (!isValidPassword) {
            return res.status(401).json({ success: false, message: 'Email ou mot de passe incorrect' });
        }
        
        const accessToken = generateAccessToken(user.id, user.email, user.role);
        const refreshToken = generateRefreshToken(user.id);
        
        user.refreshToken = refreshToken;
        
        res.cookie('refreshToken', refreshToken, { httpOnly: true, maxAge: 7 * 24 * 60 * 60 * 1000 });
        
        res.json({
            success: true,
            accessToken,
            user: {
                id: user.id,
                fullName: user.fullName,
                email: user.email,
                role: user.role
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.get('/api/profile', verifyAccessToken, async (req, res) => {
    const user = users.find(u => u.id === req.user.userId);
    if (!user) {
        return res.status(404).json({ success: false, message: 'Utilisateur non trouve' });
    }
    
    res.json({
        success: true,
        user: {
            id: user.id,
            fullName: user.fullName,
            email: user.email,
            role: user.role,
            createdAt: user.createdAt
        }
    });
});

app.post('/api/refresh', async (req, res) => {
    const refreshToken = req.cookies.refreshToken;
    if (!refreshToken) {
        return res.status(401).json({ success: false, message: 'Refresh token manquant' });
    }
    
    try {
        const decoded = jwt.verify(refreshToken, REFRESH_SECRET);
        const user = users.find(u => u.id === decoded.userId && u.refreshToken === refreshToken);
        
        if (!user) {
            return res.status(403).json({ success: false, message: 'Refresh token invalide' });
        }
        
        const newAccessToken = generateAccessToken(user.id, user.email, user.role);
        
        res.json({ success: true, accessToken: newAccessToken });
    } catch (error) {
        res.status(403).json({ success: false, message: 'Refresh token expire' });
    }
});

app.post('/api/logout', async (req, res) => {
    const refreshToken = req.cookies.refreshToken;
    if (refreshToken) {
        const user = users.find(u => u.refreshToken === refreshToken);
        if (user) {
            user.refreshToken = null;
        }
    }
    res.clearCookie('refreshToken');
    res.json({ success: true, message: 'Deconnecte avec succes' });
});

app.get('/api/admin/offers', verifyAccessToken, async (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Acces refuse. Droits administrateur requis.' });
    }
    
    res.json({
        success: true,
        offers: [
            { id: 1, destination: 'Paris', price: '599€', duration: '4 jours', description: 'Vol + Hotel 4*' },
            { id: 2, destination: 'New York', price: '899€', duration: '7 jours', description: 'Vol + Hotel 3*' },
            { id: 3, destination: 'Tokyo', price: '1299€', duration: '10 jours', description: 'Vol + Hotel 5*' },
            { id: 4, destination: 'Rome', price: '399€', duration: '3 jours', description: 'Vol + Hotel 3*' }
        ]
    });
});

app.post('/api/admin/make-admin/:email', async (req, res) => {
    const { email } = req.params;
    const user = users.find(u => u.email === email);
    
    if (!user) {
        return res.status(404).json({ success: false, message: 'Utilisateur non trouve' });
    }
    
    user.role = 'admin';
    res.json({ success: true, message: `${email} est maintenant administrateur` });
});

app.get('/api/users', verifyAccessToken, async (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Acces refuse' });
    }
    
    const publicUsers = users.map(u => ({
        id: u.id,
        fullName: u.fullName,
        email: u.email,
        role: u.role,
        createdAt: u.createdAt
    }));
    
    res.json({ success: true, users: publicUsers });
});

app.get('/dashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
});

app.get('/', (req, res) => {
    res.json({
        api: 'TravelBooking API',
        version: '1.0.0',
        endpoints: {
            register: 'POST /api/register',
            login: 'POST /api/login',
            profile: 'GET /api/profile (Bearer token)',
            refresh: 'POST /api/refresh',
            logout: 'POST /api/logout',
            adminOffers: 'GET /api/admin/offers (Bearer token + admin role)',
            makeAdmin: 'POST /api/admin/make-admin/:email',
            users: 'GET /api/users (Bearer token + admin role)',
            dashboard: 'GET /dashboard'
        }
    });
});

const PORT = 4000;
app.listen(PORT, () => {
    console.log('');
    console.log('TravelBooking API demarree');
    console.log('http://localhost:' + PORT);
    console.log('Dashboard: http://localhost:' + PORT + '/dashboard');
    console.log('');
});