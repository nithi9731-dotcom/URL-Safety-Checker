const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const mongoose = require('mongoose');
const request = require('supertest');
const { MongoMemoryServer } = require('mongodb-memory-server');

process.env.JWT_SECRET = 'test_jwt_secret_for_url_safety_checker_2026';

const { createApp, parseAllowedOrigins } = require('../src/app');
const User = require('../src/models/User');

function findSystemMongod() {
  const baseDir = 'C:\\Program Files\\MongoDB\\Server';
  if (!fs.existsSync(baseDir)) return undefined;
  const versions = fs.readdirSync(baseDir).sort().reverse();
  for (const ver of versions) {
    const candidate = path.join(baseDir, ver, 'bin', 'mongod.exe');
    if (fs.existsSync(candidate)) return candidate;
  }
  return undefined;
}

describe('URL Safety Checker - API Integration', () => {
  let mongoServer;
  let app;
  let userToken;
  let adminToken;
  let userId;
  let savedScanId;

  before(async () => {
    const systemBinary = findSystemMongod();
    mongoServer = await MongoMemoryServer.create({
      ...(systemBinary ? { binary: { systemBinary } } : {}),
      instance: { launchTimeout: 30000 },
    });
    await mongoose.connect(mongoServer.getUri());
    app = createApp();
  });

  after(async () => {
    await mongoose.disconnect();
    if (mongoServer) {
      await mongoServer.stop();
    }
  });

  it('registers a user, hashes password, and logs in with JWT', async () => {
    const regRes = await request(app)
      .post('/api/auth/register')
      .send({ name: 'Alice Tester', email: 'alice@example.com', password: 'Password123!' });

    assert.equal(regRes.status, 201);
    assert.ok(regRes.body.token);
    assert.equal(regRes.body.user.role, 'user');
    userId = regRes.body.user.id;

    const dbUser = await User.findById(userId).select('+password');
    assert.notEqual(dbUser.password, 'Password123!');
    assert.ok(dbUser.password.startsWith('$2'));

    const loginRes = await request(app)
      .post('/api/auth/login')
      .send({ email: 'alice@example.com', password: 'Password123!' });

    assert.equal(loginRes.status, 200);
    assert.ok(loginRes.body.token);
    userToken = loginRes.body.token;
  });

  it('analyzes URLs for authenticated users, stores history, and computes stats', async () => {
    const analyzeRes = await request(app)
      .post('/api/scans/analyze')
      .set('Authorization', `Bearer ${userToken}`)
      .send({ url: 'http://login.paypal.com.verify.xyz/signin' });

    assert.equal(analyzeRes.status, 201);
    assert.equal(analyzeRes.body.savedToUserHistory, true);
    assert.equal(analyzeRes.body.scan.classification, 'Dangerous');
    savedScanId = analyzeRes.body.scan._id;

    const statsRes = await request(app)
      .get('/api/scans/stats')
      .set('Authorization', `Bearer ${userToken}`);

    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.body.stats.totalScans, 1);
    assert.equal(statsRes.body.stats.dangerousCount, 1);

    const historyRes = await request(app)
      .get('/api/scans/history')
      .set('Authorization', `Bearer ${userToken}`);

    assert.equal(historyRes.status, 200);
    assert.equal(historyRes.body.scans.length, 1);
  });

  it('enforces admin authorization on /api/admin routes and allows admin monitoring', async () => {
    const forbiddenRes = await request(app)
      .get('/api/admin/overview')
      .set('Authorization', `Bearer ${userToken}`);
    assert.equal(forbiddenRes.status, 403);

    await User.create({
      name: 'Admin Tester',
      email: 'admin@example.com',
      password: 'AdminPassword123!',
      role: 'admin',
    });

    const adminLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: 'admin@example.com', password: 'AdminPassword123!' });
    adminToken = adminLogin.body.token;

    const overviewRes = await request(app)
      .get('/api/admin/overview')
      .set('Authorization', `Bearer ${adminToken}`);
    assert.equal(overviewRes.status, 200);
    assert.equal(overviewRes.body.overview.users.total, 2);
    assert.equal(overviewRes.body.overview.scans.total, 1);

    const usersRes = await request(app)
      .get('/api/admin/users')
      .set('Authorization', `Bearer ${adminToken}`);
    assert.equal(usersRes.status, 200);
    assert.equal(usersRes.body.users.length, 2);

    const deleteScanRes = await request(app)
      .delete(`/api/admin/scans/${savedScanId}`)
      .set('Authorization', `Bearer ${adminToken}`);
    assert.equal(deleteScanRes.status, 200);
  });

  it('exposes /api/health and enforces normalized CLIENT_ORIGIN allowlists', async () => {
    const healthRes = await request(app).get('/api/health');
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.body.status, 'ok');

    const origins = parseAllowedOrigins('urlshield-web.onrender.com/, http://localhost:5173/');
    assert.equal(origins.has('https://urlshield-web.onrender.com'), true);
    assert.equal(origins.has('http://localhost:5173'), true);

    const prevOrigin = process.env.CLIENT_ORIGIN;
    process.env.CLIENT_ORIGIN = 'https://urlshield-web.onrender.com';
    try {
      const restrictedApp = createApp();
      const allowedRes = await request(restrictedApp)
        .get('/api/health')
        .set('Origin', 'https://urlshield-web.onrender.com');
      assert.equal(allowedRes.status, 200);
      assert.equal(allowedRes.headers['access-control-allow-origin'], 'https://urlshield-web.onrender.com');

      const blockedRes = await request(restrictedApp)
        .get('/api/health')
        .set('Origin', 'https://evil.example.com');
      assert.equal(blockedRes.status, 403);
    } finally {
      if (prevOrigin === undefined) {
        delete process.env.CLIENT_ORIGIN;
      } else {
        process.env.CLIENT_ORIGIN = prevOrigin;
      }
    }
  });
});
