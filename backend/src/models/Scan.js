const mongoose = require('mongoose');

const findingSchema = new mongoose.Schema(
  {
    ruleId: { type: String, required: true },
    category: { type: String, required: true },
    title: { type: String, required: true },
    severity: {
      type: String,
      enum: ['low', 'medium', 'high', 'critical'],
      required: true,
    },
    points: { type: Number, required: true },
    description: { type: String, required: true },
    evidence: { type: String, default: '' },
  },
  { _id: false }
);

const passedCheckSchema = new mongoose.Schema(
  {
    ruleId: { type: String, required: true },
    category: { type: String, required: true },
    title: { type: String, required: true },
    description: { type: String, required: true },
  },
  { _id: false }
);

const scanSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      default: null,
      index: true,
    },
    originalUrl: {
      type: String,
      required: true,
      trim: true,
    },
    normalizedUrl: {
      type: String,
      required: true,
      trim: true,
    },
    parsedUrl: {
      protocol: { type: String, required: true },
      hostname: { type: String, required: true, index: true },
      registrableDomain: { type: String, default: '' },
      subdomains: [{ type: String }],
      subdomainCount: { type: Number, default: 0 },
      tld: { type: String, default: '' },
      port: { type: String, default: '' },
      path: { type: String, default: '/' },
      queryLength: { type: Number, default: 0 },
      urlLength: { type: Number, required: true },
      isIpAddress: { type: Boolean, default: false },
    },
    riskScore: {
      type: Number,
      required: true,
      min: 0,
      max: 100,
    },
    rawScore: {
      type: Number,
      required: true,
      min: 0,
    },
    classification: {
      type: String,
      enum: ['Safe', 'Suspicious', 'Dangerous'],
      required: true,
      index: true,
    },
    findings: [findingSchema],
    passedChecks: [passedCheckSchema],
    summary: {
      type: String,
      required: true,
    },
    recommendations: [{ type: String }],
    assessmentDisclaimer: {
      mode: { type: String, default: 'heuristic' },
      heuristicAssessment: { type: Boolean, default: true },
      threatIntelVerified: { type: Boolean, default: false },
      threatIntelStatus: {
        type: String,
        default: 'Not Checked (Local Heuristic Mode)',
      },
      fetchedRemoteUrl: { type: Boolean, default: false },
      notice: { type: String, required: true },
    },
  },
  {
    timestamps: true,
  }
);

scanSchema.index({ createdAt: -1 });
scanSchema.index({ user: 1, createdAt: -1 });

module.exports = mongoose.model('Scan', scanSchema);
