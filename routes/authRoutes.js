const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const { isJWTAuth, authorize } = require('../middlewares/auth');

router.post('/jwt/register', authController.registerWithJWT);
router.post('/jwt/login', authController.loginWithJWT);
router.get('/jwt/profile', isJWTAuth, authController.getProfileWithJWT);
router.get('/jwt/refresh', authController.refreshToken);
router.get('/jwt/logout', authController.logoutWithJWT);

router.get('/admin/offers', isJWTAuth, authorize(['admin']), (req, res) => {
    res.json({ 
        success: true, 
        offers: [
            { id: 1, destination: 'Paris', price: '599€', duration: '4 jours' },
            { id: 2, destination: 'New York', price: '899€', duration: '7 jours' },
            { id: 3, destination: 'Tokyo', price: '1299€', duration: '10 jours' }
        ]
    });
});

module.exports = router;