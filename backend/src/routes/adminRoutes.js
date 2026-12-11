const express = require('express');
const {
  getOverview,
  listUsers,
  updateUserRole,
  updateUserStatus,
  listAllScans,
  deleteScanAdmin,
} = require('../controllers/adminController');
const { protect, requireAdmin } = require('../middleware/auth');

const router = express.Router();

router.use(protect, requireAdmin);

router.get('/overview', getOverview);
router.get('/users', listUsers);
router.patch('/users/:id/role', updateUserRole);
router.patch('/users/:id/status', updateUserStatus);
router.get('/scans', listAllScans);
router.delete('/scans/:id', deleteScanAdmin);

module.exports = router;
