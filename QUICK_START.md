# Quick Start Guide

## Prerequisites

- Node.js 18+ ([download](https://nodejs.org))
- MongoDB ([local install](https://www.mongodb.com/docs/manual/installation/) or [MongoDB Atlas](https://www.mongodb.com/cloud/atlas))
- IPStack API key (get free at [ipstack.com](https://ipstack.com))

## Setup Steps

### 1. Clone & Install

```bash
# If from GitHub
git clone https://github.com/yourusername/visitor-forensics-tracker.git
cd visitor-forensics-tracker

# Install dependencies
npm install
```

### 2. Configure Environment

```bash
# Copy example environment file
cp .env.example .env

# Edit .env with your settings
nano .env  # or use your favorite editor
```

Required settings in `.env`:
```env
PORT=3000
MONGODB_URI=mongodb://localhost:27017/visitor-forensics
IPSTACK_API_KEY=your_ipstack_api_key_here
ALLOWED_ORIGINS=http://localhost:3000,http://127.0.0.1:3000
```

### 3. Start MongoDB

**If using local MongoDB:**
```bash
# macOS
brew services start mongodb-community

# Linux
sudo systemctl start mongod

# Windows
net start MongoDB
```

**If using MongoDB Atlas:**
- Just use your Atlas connection string in `.env`

### 4. Run the Server

```bash
# Development mode (auto-restarts on changes)
npm run dev

# Or production mode
npm start
```

You should see:
```
 MongoDB connected successfully
 Server running on port 3000
 Environment: development
 Tracking endpoint: http://localhost:3000/api/track
```

### 5. Test It

Open `examples/tracking-example.html` in your browser:

```bash
# macOS
open examples/tracking-example.html

# Linux
xdg-open examples/tracking-example.html

# Windows
start examples/tracking-example.html
```

You should see a success message and data in your MongoDB database!

## Verify Installation

### Test with curl:

```bash
curl -X POST http://localhost:3000/api/track \
  -H "Content-Type: application/json" \
  -d '{
    "timezone": "America/New_York",
    "screenResolution": "1920x1080",
    "platform": "MacIntel"
  }'
```

Expected response:
```json
{
  "success": true,
  "timestamp": "2025-10-09T12:00:00.000Z"
}
```

### Check MongoDB:

```bash
# Connect to MongoDB
mongosh

# Switch to database
use visitor-forensics

# View collected data
db.visitorlogs.find().pretty()

# View anomalies
db.anomalies.find().pretty()

# Count visitors
db.visitorlogs.countDocuments()
```

## Frontend Integration

Update your website's HTML:

```html
<script>
  // Collect forensic data
  const forensicData = {
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    timezoneOffset: new Date().getTimezoneOffset(),
    screenResolution: `${window.screen.width}x${window.screen.height}`,
    platform: navigator.platform,
    clientTimestamp: new Date().toISOString(),
  };

  // Send to your server
  fetch('http://localhost:3000/api/track', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(forensicData)
  });
</script>
```

## Troubleshooting

### "MongoDB connection error"
- Check MongoDB is running: `mongosh` should connect
- Verify connection string in `.env`
- Try `mongodb://127.0.0.1:27017/visitor-forensics` instead of `localhost`

### "Module not found"
```bash
npm install
```

### "CORS error in browser"
- Add your frontend URL to `ALLOWED_ORIGINS` in `.env`
- Restart server after changing `.env`

### "Geolocation lookup failed"
- Check IPStack API key is valid
- Free tier: 100 requests/month
- Works only with public IPs (not localhost)

### Rate limiting blocks you
```javascript
// In src/middleware/security_middleware.js, temporarily increase:
max: 100,  // from 50
```

## Tips

1. **For testing**: Use `http://localhost:3000` in `ALLOWED_ORIGINS`
2. **Geolocation**: Won't work on localhost (needs public IP)
3. **MongoDB**: Use MongoDB Compass for visual database browsing
4. **Logs**: Check console output for debugging
5. **Development**: Use `npm run dev` for auto-restart

## View Your Data

### Using MongoDB Compass (GUI):
1. Download [MongoDB Compass](https://www.mongodb.com/products/compass)
2. Connect to `mongodb://localhost:27017`
3. Browse `visitor-forensics` database

### Using Command Line:
```bash
mongosh
use visitor-forensics
db.visitorlogs.find().limit(5)
```

## Common Use Cases

### Check recent visitors:
```javascript
db.visitorlogs.find()
  .sort({ "timestamps.serverReceived": -1 })
  .limit(10)
```

### Find suspicious activity:
```javascript
db.anomalies.find({ severity: "HIGH" })
```

### Visitors by country:
```javascript
db.visitorlogs.aggregate([
  { $group: { _id: "$location.country", count: { $sum: 1 } } },
  { $sort: { count: -1 } }
])
```
