require('dotenv').config();
const mongoose = require('mongoose');
const { connectDB } = require('../config/db');
const User = require('../models/User');
const Scan = require('../models/Scan');
const { analyzeUrl } = require('../services/urlAnalyzer');

const SAMPLE_URLS = [
  'https://developer.mozilla.org/en-US/docs/Web/Security',
  'https://bit.ly/3xSampleShortLink',
  'http://login.secure.paypal.com.verify-account-check.xyz/signin?update=password',
  'http://192.168.45.12/banking/login/verify.html',
  'https://github.com/nodejs/node',
];

async function upsertUser({ name, email, password, role }) {
  let user = await User.findOne({ email });
  if (!user) {
    user = await User.create({ name, email, password, role });
    console.log(`Created ${role} user: ${email}`);
  } else {
    console.log(`User already exists: ${email}`);
  }
  return user;
}

async function seed() {
  await connectDB();

  const admin = await upsertUser({
    name: 'SOC Administrator',
    email: 'admin@urlshield.local',
    password: 'Admin@12345',
    role: 'admin',
  });

  const analyst = await upsertUser({
    name: 'Security Analyst',
    email: 'analyst@urlshield.local',
    password: 'Analyst@12345',
    role: 'user',
  });

  const existingScans = await Scan.countDocuments();
  if (existingScans === 0) {
    const docs = SAMPLE_URLS.map((url, idx) => ({
      user: idx % 2 === 0 ? analyst._id : admin._id,
      ...analyzeUrl(url),
    }));
    await Scan.insertMany(docs);
    console.log(`Inserted ${docs.length} sample scan records.`);
  } else {
    console.log(`Scans collection already has ${existingScans} records; skipping sample scans.`);
  }

  await mongoose.disconnect();
  console.log('Seed completed.');
}

seed().catch((err) => {
  console.error('Seed failed:', err);
  process.exit(1);
});
