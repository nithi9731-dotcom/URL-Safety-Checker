const mongoose = require('mongoose');
const User = require('../models/User');
const Scan = require('../models/Scan');
const { buildScanListQuery } = require('../utils/scanQuery');

async function getOverview(req, res, next) {
  try {
    const [totalUsers, activeUsers, adminUsers, scanAgg, topRulesAgg] = await Promise.all([
      User.countDocuments(),
      User.countDocuments({ isActive: true }),
      User.countDocuments({ role: 'admin' }),
      Scan.aggregate([
        {
          $group: {
            _id: null,
            totalScans: { $sum: 1 },
            averageRiskScore: { $avg: '$riskScore' },
            safeCount: {
              $sum: { $cond: [{ $eq: ['$classification', 'Safe'] }, 1, 0] },
            },
            suspiciousCount: {
              $sum: { $cond: [{ $eq: ['$classification', 'Suspicious'] }, 1, 0] },
            },
            dangerousCount: {
              $sum: { $cond: [{ $eq: ['$classification', 'Dangerous'] }, 1, 0] },
            },
            guestScans: {
              $sum: { $cond: [{ $eq: ['$user', null] }, 1, 0] },
            },
          },
        },
      ]),
      Scan.aggregate([
        { $unwind: '$findings' },
        {
          $group: {
            _id: '$findings.ruleId',
            title: { $first: '$findings.title' },
            count: { $sum: 1 },
          },
        },
        { $sort: { count: -1 } },
        { $limit: 5 },
      ]),
    ]);

    const scanSummary = scanAgg[0] || {
      totalScans: 0,
      averageRiskScore: 0,
      safeCount: 0,
      suspiciousCount: 0,
      dangerousCount: 0,
      guestScans: 0,
    };

    return res.json({
      overview: {
        users: {
          total: totalUsers,
          active: activeUsers,
          admins: adminUsers,
        },
        scans: {
          total: scanSummary.totalScans,
          averageRiskScore: Math.round((scanSummary.averageRiskScore || 0) * 10) / 10,
          safeCount: scanSummary.safeCount,
          suspiciousCount: scanSummary.suspiciousCount,
          dangerousCount: scanSummary.dangerousCount,
          guestScans: scanSummary.guestScans,
        },
        topTriggeredRules: topRulesAgg.map((r) => ({
          ruleId: r._id,
          title: r.title,
          count: r.count,
        })),
      },
    });
  } catch (err) {
    return next(err);
  }
}

async function listUsers(req, res, next) {
  try {
    const search = (req.query.search || '').trim();
    const filter = {};
    if (search) {
      const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      filter.$or = [
        { name: { $regex: escaped, $options: 'i' } },
        { email: { $regex: escaped, $options: 'i' } },
      ];
    }

    const users = await User.find(filter).sort({ createdAt: -1 });
    const userIds = users.map((u) => u._id);

    const scanCounts = await Scan.aggregate([
      { $match: { user: { $in: userIds } } },
      {
        $group: {
          _id: '$user',
          totalScans: { $sum: 1 },
          dangerousScans: {
            $sum: { $cond: [{ $eq: ['$classification', 'Dangerous'] }, 1, 0] },
          },
        },
      },
    ]);

    const countMap = new Map(
      scanCounts.map((c) => [
        c._id.toString(),
        { totalScans: c.totalScans, dangerousScans: c.dangerousScans },
      ])
    );

    const enriched = users.map((user) => {
      const safeUser = user.toSafeObject();
      const counts = countMap.get(user._id.toString()) || { totalScans: 0, dangerousScans: 0 };
      return { ...safeUser, ...counts };
    });

    return res.json({ users: enriched });
  } catch (err) {
    return next(err);
  }
}

async function updateUserRole(req, res, next) {
  try {
    const { id } = req.params;
    const { role } = req.body || {};

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid user ID.' });
    }
    if (!['user', 'admin'].includes(role)) {
      return res.status(400).json({ message: 'Role must be either "user" or "admin".' });
    }
    if (id === req.user._id.toString() && role !== 'admin') {
      return res.status(400).json({ message: 'You cannot remove your own admin role.' });
    }

    const user = await User.findByIdAndUpdate(id, { role }, { new: true, runValidators: true });
    if (!user) {
      return res.status(404).json({ message: 'User not found.' });
    }

    return res.json({ user: user.toSafeObject() });
  } catch (err) {
    return next(err);
  }
}

async function updateUserStatus(req, res, next) {
  try {
    const { id } = req.params;
    const { isActive } = req.body || {};

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid user ID.' });
    }
    if (typeof isActive !== 'boolean') {
      return res.status(400).json({ message: 'isActive must be a boolean value.' });
    }
    if (id === req.user._id.toString() && !isActive) {
      return res.status(400).json({ message: 'You cannot deactivate your own admin account.' });
    }

    const user = await User.findByIdAndUpdate(id, { isActive }, { new: true });
    if (!user) {
      return res.status(404).json({ message: 'User not found.' });
    }

    return res.json({ user: user.toSafeObject() });
  } catch (err) {
    return next(err);
  }
}

async function listAllScans(req, res, next) {
  try {
    const { filter, page, limit, skip } = buildScanListQuery({
      classification: req.query.classification,
      search: req.query.search,
      page: req.query.page,
      limit: req.query.limit,
      defaultLimit: 15,
    });

    const [scans, total] = await Promise.all([
      Scan.find(filter)
        .populate('user', 'name email role')
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit),
      Scan.countDocuments(filter),
    ]);

    return res.json({
      scans,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.max(1, Math.ceil(total / limit)),
      },
    });
  } catch (err) {
    return next(err);
  }
}

async function deleteScanAdmin(req, res, next) {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid scan ID.' });
    }

    const deleted = await Scan.findByIdAndDelete(id);
    if (!deleted) {
      return res.status(404).json({ message: 'Scan record not found.' });
    }

    return res.json({ message: 'Scan record deleted by administrator.' });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  getOverview,
  listUsers,
  updateUserRole,
  updateUserStatus,
  listAllScans,
  deleteScanAdmin,
};
