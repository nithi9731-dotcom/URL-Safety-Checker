const express = require('express');
const {
  analyzeAndSaveScan,
  getMyScans,
  getMyStats,
  getScanById,
  deleteMyScan,
} = require('../controllers/scanController');
const { protect, optionalAuth } = require('../middleware/auth');

const router = express.Router();

router.post('/analyze', optionalAuth, analyzeAndSaveScan);
router.get('/history', protect, getMyScans);
router.get('/stats', protect, getMyStats);
router.get('/:id', protect, getScanById);
router.delete('/:id', protect, deleteMyScan);

module.exports = router;
