import mongoose from "mongoose";
import dotenv from "dotenv";
import readline from "readline";
import VisitorLog from "../models/visitor_model.js";
import Anomaly from "../models/anomaly_model.js";

dotenv.config();

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
});

// Connect to MongoDB
const connectDB = async () => {
  try {
    const mongoURI =
      process.env.MONGODB_URI || "mongodb://localhost:27017/visitor-forensics";
    await mongoose.connect(mongoURI);
    console.log("✓ Connected to MongoDB\n");
  } catch (error) {
    console.error("✗ MongoDB connection error:", error.message);
    process.exit(1);
  }
};

// Format visitor data for display
const formatVisitor = (visitor) => {
  const timestamp = new Date(visitor.timing?.serverReceived).toLocaleString();
  const country = visitor.location?.countryName || "Unknown";
  const city = visitor.location?.city || "Unknown";
  const device = visitor.client?.device || "Unknown";
  const os = visitor.client?.os || "Unknown";
  const browser = visitor.client?.browser || "Unknown";
  const ip = visitor.network?.clientIP || "Unknown";
  const anomalyCount = visitor.anomalies?.length || 0;

  return {
    timestamp,
    location: `${city}, ${country}`,
    device: `${device} (${os})`,
    browser,
    ip,
    anomalies: anomalyCount,
  };
};

// Display visitors in a table format
const displayVisitors = (visitors) => {
  if (visitors.length === 0) {
    console.log("\nNo visitors found.\n");
    return;
  }

  console.log("\n" + "=".repeat(120));
  console.log(
    "TIME".padEnd(25) +
    "LOCATION".padEnd(30) +
    "DEVICE".padEnd(25) +
    "BROWSER".padEnd(15) +
    "IP".padEnd(18) +
    "ALERTS"
  );
  console.log("=".repeat(120));

  visitors.forEach((visitor) => {
    const formatted = formatVisitor(visitor);
    console.log(
      formatted.timestamp.padEnd(25) +
      formatted.location.substring(0, 29).padEnd(30) +
      formatted.device.substring(0, 24).padEnd(25) +
      formatted.browser.padEnd(15) +
      formatted.ip.padEnd(18) +
      (formatted.anomalies > 0 ? `⚠ ${formatted.anomalies}` : "✓")
    );
  });

  console.log("=".repeat(120) + "\n");
};

// Menu options
const showMenu = () => {
  console.log("\n╔════════════════════════════════════════════╗");
  console.log("║   Visitor Forensics - Database Viewer     ║");
  console.log("╚════════════════════════════════════════════╝\n");
  console.log("1. View recent visitors (last 10)");
  console.log("2. View visitors by country");
  console.log("3. View visitors by device type");
  console.log("4. View visitors with anomalies");
  console.log("5. View statistics");
  console.log("6. Search by IP address");
  console.log("7. View visitors from today");
  console.log("8. Custom date range");
  console.log("0. Exit\n");
};

// Query functions
const viewRecentVisitors = async () => {
  const visitors = await VisitorLog.find()
    .sort({ "timing.serverReceived": -1 })
    .limit(10)
    .populate("anomalies");
  displayVisitors(visitors);
};

const viewByCountry = async () => {
  const country = await askQuestion("Enter country code (e.g., US, GB, KR): ");
  const visitors = await VisitorLog.find({
    "location.country": country.toUpperCase(),
  })
    .sort({ "timing.serverReceived": -1 })
    .limit(20)
    .populate("anomalies");
  displayVisitors(visitors);
};

const escapeRegex = (str) => str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const viewByDevice = async () => {
  console.log("\nDevice types: Desktop, Mobile, Tablet");
  const device = await askQuestion("Enter device type: ");
  const visitors = await VisitorLog.find({
    "client.device": new RegExp(escapeRegex(device), "i"),
  })
    .sort({ "timing.serverReceived": -1 })
    .limit(20)
    .populate("anomalies");
  displayVisitors(visitors);
};

const viewWithAnomalies = async () => {
  const visitors = await VisitorLog.find({
    anomalies: { $exists: true, $not: { $size: 0 } },
  })
    .sort({ "timing.serverReceived": -1 })
    .limit(20)
    .populate("anomalies");

  if (visitors.length === 0) {
    console.log("\n✓ No anomalies detected!\n");
    return;
  }

  displayVisitors(visitors);

  // Show anomaly details
  console.log("\nAnomaly Details:");
  console.log("─".repeat(120));
  for (const visitor of visitors) {
    if (visitor.anomalies && visitor.anomalies.length > 0) {
      console.log(
        `\n${formatVisitor(visitor).timestamp} | ${visitor.network.clientIP}`
      );
      visitor.anomalies.forEach((anomaly) => {
        console.log(
          `  → ${anomaly.severity.padEnd(8)} ${anomaly.type.padEnd(25)} ${anomaly.details}`
        );
      });
    }
  }
  console.log("\n");
};

const viewStatistics = async () => {
  const total = await VisitorLog.countDocuments();
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const todayCount = await VisitorLog.countDocuments({
    "timing.serverReceived": { $gte: today },
  });

  // Country breakdown
  const byCountry = await VisitorLog.aggregate([
    { $group: { _id: "$location.countryName", count: { $sum: 1 } } },
    { $sort: { count: -1 } },
    { $limit: 5 },
  ]);

  // Device breakdown
  const byDevice = await VisitorLog.aggregate([
    { $group: { _id: "$client.device", count: { $sum: 1 } } },
    { $sort: { count: -1 } },
  ]);

  // Anomaly count
  const anomalyCount = await VisitorLog.countDocuments({
    anomalies: { $exists: true, $not: { $size: 0 } },
  });

  console.log("\n╔════════════════════════════════════════════╗");
  console.log("║            Database Statistics             ║");
  console.log("╚════════════════════════════════════════════╝\n");
  console.log(`Total Visitors: ${total}`);
  console.log(`Today: ${todayCount}`);
  console.log(`Suspicious Activity: ${anomalyCount} (${total > 0 ? ((anomalyCount / total) * 100).toFixed(1) : "0.0"}%)`);

  console.log("\n📍 Top Countries:");
  byCountry.forEach((c, i) => {
    console.log(
      `   ${i + 1}. ${(c._id || "Unknown").padEnd(20)} ${c.count} visitors`
    );
  });

  console.log("\n📱 Device Breakdown:");
  byDevice.forEach((d) => {
    console.log(
      `   ${(d._id || "Unknown").padEnd(10)} ${d.count} (${total > 0 ? ((d.count / total) * 100).toFixed(1) : "0.0"}%)`
    );
  });

  console.log("\n");
};

const searchByIP = async () => {
  const ip = await askQuestion("Enter IP address: ");
  const visitors = await VisitorLog.find({
    "network.clientIP": ip,
  })
    .sort({ "timing.serverReceived": -1 })
    .populate("anomalies");

  if (visitors.length === 0) {
    console.log(`\nNo records found for IP: ${ip}\n`);
    return;
  }

  console.log(`\n📊 Found ${visitors.length} visits from ${ip}\n`);
  displayVisitors(visitors);
};

const viewToday = async () => {
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const visitors = await VisitorLog.find({
    "timing.serverReceived": { $gte: today },
  })
    .sort({ "timing.serverReceived": -1 })
    .populate("anomalies");
  console.log(`\n📅 Visitors today (${visitors.length}):\n`);
  displayVisitors(visitors);
};

const viewDateRange = async () => {
  console.log("\nEnter date in format: YYYY-MM-DD");
  const startDate = await askQuestion("Start date: ");
  const endDate = await askQuestion("End date: ");

  const start = new Date(startDate);
  const end = new Date(endDate);
  end.setHours(23, 59, 59, 999);

  if (isNaN(start.getTime()) || isNaN(end.getTime())) {
    console.log("\n✗ Invalid date format\n");
    return;
  }

  const visitors = await VisitorLog.find({
    "timing.serverReceived": { $gte: start, $lte: end },
  })
    .sort({ "timing.serverReceived": -1 })
    .populate("anomalies");

  console.log(
    `\n📅 Visitors from ${startDate} to ${endDate} (${visitors.length}):\n`
  );
  displayVisitors(visitors);
};

// Helper function for async readline
const askQuestion = (question) => {
  return new Promise((resolve) => {
    rl.question(question, (answer) => {
      resolve(answer);
    });
  });
};

// Main menu loop
const mainLoop = async () => {
  let running = true;

  while (running) {
    showMenu();
    const choice = await askQuestion("Select an option: ");

    try {
      switch (choice.trim()) {
        case "1":
          await viewRecentVisitors();
          break;
        case "2":
          await viewByCountry();
          break;
        case "3":
          await viewByDevice();
          break;
        case "4":
          await viewWithAnomalies();
          break;
        case "5":
          await viewStatistics();
          break;
        case "6":
          await searchByIP();
          break;
        case "7":
          await viewToday();
          break;
        case "8":
          await viewDateRange();
          break;
        case "0":
          console.log("\n👋 Goodbye!\n");
          running = false;
          break;
        default:
          console.log("\n✗ Invalid option. Please try again.\n");
      }
    } catch (error) {
      console.error("\n✗ Error:", error.message, "\n");
    }
  }

  // Clean exit
  rl.close();
  await mongoose.connection.close();
  process.exit(0);
};

// Start the program
const start = async () => {
  await connectDB();
  await mainLoop();
};

start();
