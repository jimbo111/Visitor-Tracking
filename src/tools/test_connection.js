import mongoose from "mongoose";
import dotenv from "dotenv";

dotenv.config();

const testConnection = async () => {
  try {
    console.log("Testing MongoDB connection...");
    console.log(`URI: ${process.env.MONGODB_URI?.replace(/\/\/([^:]+):([^@]+)@/, '//$1:****@')}`);

    await mongoose.connect(process.env.MONGODB_URI);
    console.log("✓ Successfully connected to MongoDB!");

    // Test database access
    const collections = await mongoose.connection.db.listCollections().toArray();
    console.log(`\nDatabase: ${mongoose.connection.db.databaseName}`);
    console.log(`Collections found: ${collections.length}`);

    if (collections.length > 0) {
      console.log("\nCollections:");
      collections.forEach(col => console.log(`  - ${col.name}`));
    }

    // Check visitor count
    const VisitorLog = mongoose.connection.db.collection('visitorlogs');
    const count = await VisitorLog.countDocuments();
    console.log(`\nVisitor records: ${count}`);

    await mongoose.connection.close();
    console.log("\n✓ Connection test complete!");
    process.exit(0);
  } catch (error) {
    console.error("\n✗ Connection failed:", error.message);
    process.exit(1);
  }
};

testConnection();
