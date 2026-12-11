const mongoose = require('mongoose');

/**
 * Connect to MongoDB using the configured URI.
 * Throws if MONGODB_URI is missing or connection fails.
 */
async function connectDB(uri = process.env.MONGODB_URI) {
  if (!uri) {
    throw new Error('MONGODB_URI is not defined in environment variables.');
  }

  mongoose.set('strictQuery', true);
  const conn = await mongoose.connect(uri);
  return conn;
}

module.exports = { connectDB };
