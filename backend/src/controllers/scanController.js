const mongoose = require('mongoose');
const Scan = require('../models/Scan');
const { analyzeUrl } = require('../services/urlAnalyzer');
const { buildScanListQuery } = require('../utils/scanQuery');

async function analyzeAndSaveScan(req, res, next) {
  try {
    const { url } = req.body || {};
    const report = analyzeUrl(url);

    const savedScan = await Scan.create({
      user: req.user ? req.user._id : null,
      ...report,
    });

    return res.status(201).json({
      scan: savedScan,
      savedToUserHistory: Boolean(req.user),
    });
  } catch (err) {
    return next(err);
  }
}

async function getMyScans(req, res, next) {
  try {
    const { filter, page, limit, skip } = buildScanListQuery({
      baseFilter: { user: req.user._id },
      classification: req.query.classification,
      search: req.query.search,
      page: req.query.page,
      limit: req.query.limit,
      defaultLimit: 10,
    });

    const [scans, total] = await Promise.all([
      Scan.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit),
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

async function getMyStats(req, res, next) {
  try {
    const userId = req.user._id;
    const [summaryAgg, recentScans] = await Promise.all([
      Scan.aggregate([
        { $match: { user: userId } },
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
          },
        },
      ]),
      Scan.find({ user: userId }).sort({ createdAt: -1 }).limit(5),
    ]);

    const stats = summaryAgg[0] || {
      totalScans: 0,
      averageRiskScore: 0,
      safeCount: 0,
      suspiciousCount: 0,
      dangerousCount: 0,
    };

    return res.json({
      stats: {
        totalScans: stats.totalScans,
        averageRiskScore: Math.round((stats.averageRiskScore || 0) * 10) / 10,
        safeCount: stats.safeCount,
        suspiciousCount: stats.suspiciousCount,
        dangerousCount: stats.dangerousCount,
      },
      recentScans,
    });
  } catch (err) {
    return next(err);
  }
}

async function getScanById(req, res, next) {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid scan ID.' });
    }

    const scan = await Scan.findById(id).populate('user', 'name email role');
    if (!scan) {
      return res.status(404).json({ message: 'Scan record not found.' });
    }

    const isOwner = scan.user && scan.user._id.toString() === req.user._id.toString();
    const isAdmin = req.user.role === 'admin';
    if (!isOwner && !isAdmin) {
      return res.status(403).json({ message: 'You do not have permission to view this scan.' });
    }

    return res.json({ scan });
  } catch (err) {
    return next(err);
  }
}

async function deleteMyScan(req, res, next) {
  try {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid scan ID.' });
    }

    const deleted = await Scan.findOneAndDelete({ _id: id, user: req.user._id });
    if (!deleted) {
      return res.status(404).json({ message: 'Scan record not found in your history.' });
    }

    return res.json({ message: 'Scan record deleted.' });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  analyzeAndSaveScan,
  getMyScans,
  getMyStats,
  getScanById,
  deleteMyScan,
};
