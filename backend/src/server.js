require('dotenv').config();
const mongoose = require('mongoose');
const { connectDB } = require('./config/db');
const { createApp } = require('./app');

const PORT = Number(process.env.PORT) || 5000;

async function startServer() {
  try {
    if (!process.env.JWT_SECRET) {
      throw new Error('JWT_SECRET is not defined in environment variables.');
    }

    await connectDB();
    console.log('Connected to MongoDB');

    const app = createApp();
    const server = app.listen(PORT, () => {
      console.log(`URL Safety Checker API listening on port ${PORT}`);
    });

    const shutdown = async (signal) => {
      console.log(`Received ${signal}; shutting down gracefully...`);
      server.close(async () => {
        await mongoose.disconnect();
        process.exit(0);
      });
    };

    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
  } catch (err) {
    console.error('Failed to start server:', err.message);
    process.exit(1);
  }
}

startServer();
