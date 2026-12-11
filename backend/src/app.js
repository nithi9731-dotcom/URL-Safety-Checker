const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const authRoutes = require('./routes/authRoutes');
const scanRoutes = require('./routes/scanRoutes');
const adminRoutes = require('./routes/adminRoutes');
const { notFoundHandler, errorHandler } = require('./middleware/errorHandler');

function parseAllowedOrigins(rawOrigin) {
  if (!rawOrigin || rawOrigin.trim() === '*') {
    return '*';
  }

  const origins = new Set();
  for (const entry of rawOrigin.split(',')) {
    const trimmed = entry.trim().replace(/\/+$/, '');
    if (!trimmed) continue;
    origins.add(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
  }

  return origins.size > 0 ? origins : '*';
}

function createCorsOptions() {
  const allowedOrigins = parseAllowedOrigins(process.env.CLIENT_ORIGIN);
  if (allowedOrigins === '*') {
    return { origin: '*', credentials: true };
  }

  return {
    origin(origin, callback) {
      if (!origin || allowedOrigins.has(origin.replace(/\/+$/, ''))) {
        return callback(null, true);
      }
      const err = new Error('Origin not allowed by CORS.');
      err.statusCode = 403;
      return callback(err);
    },
    credentials: true,
  };
}

function createApp() {
  const app = express();

  app.set('trust proxy', 1);
  app.use(helmet());
  app.use(cors(createCorsOptions()));
  app.use(express.json({ limit: '100kb' }));

  app.get('/api/health', (req, res) => {
    res.json({
      status: 'ok',
      service: 'url-safety-checker-api',
      analysisMode: 'static-heuristic',
      timestamp: new Date().toISOString(),
    });
  });

  app.use('/api/auth', authRoutes);
  app.use('/api/scans', scanRoutes);
  app.use('/api/admin', adminRoutes);

  if (process.env.SERVE_FRONTEND === 'true') {
    const distPath = path.resolve(__dirname, '../../frontend/dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get(/^(?!\/api(?:\/|$)).*/, (_req, res) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}

module.exports = { createApp, parseAllowedOrigins };
