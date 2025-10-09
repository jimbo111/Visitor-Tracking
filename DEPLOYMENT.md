# Deployment Guide

## Deploying to Production

### Option 1: Traditional Server (VPS, AWS EC2, etc.)

#### 1. Prerequisites
- Node.js 18+ installed
- MongoDB instance (local or MongoDB Atlas)
- Domain name (optional but recommended)
- SSL certificate (Let's Encrypt recommended)

#### 2. Server Setup

```bash
# Clone your repository
git clone https://github.com/yourusername/visitor-forensics-tracker.git
cd visitor-forensics-tracker

# Install dependencies
npm install --production

# Create .env file
cp .env.example .env
nano .env  # Edit with your configuration
```

#### 3. Environment Configuration

```env
PORT=3000
NODE_ENV=production
MONGODB_URI=mongodb+srv://user:pass@cluster.mongodb.net/forensics
IPSTACK_API_KEY=your_production_api_key
ALLOWED_ORIGINS=https://yourdomain.com,https://www.yourdomain.com
TRUSTED_IPS=your_office_ip
```

#### 4. Process Management (PM2)

```bash
# Install PM2 globally
npm install -g pm2

# Start the application
pm2 start src/index.js --name visitor-forensics

# Save PM2 configuration
pm2 save

# Setup PM2 to start on system boot
pm2 startup
```

#### 5. Nginx Reverse Proxy

```nginx
server {
    listen 80;
    server_name api.yourdomain.com;
    
    location / {
        return 301 https://$server_name$request_uri;
    }
}

server {
    listen 443 ssl http2;
    server_name api.yourdomain.com;
    
    ssl_certificate /etc/letsencrypt/live/api.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.yourdomain.com/privkey.pem;
    
    location / {
        proxy_pass http://localhost:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
    }
}
```

### Option 2: Docker Deployment

#### 1. Create Dockerfile

```dockerfile
FROM node:18-alpine

WORKDIR /app

COPY package*.json ./
RUN npm install --production

COPY src ./src

EXPOSE 3000

CMD ["node", "src/index.js"]
```

#### 2. Create docker-compose.yml

```yaml
version: '3.8'

services:
  app:
    build: .
    ports:
      - "3000:3000"
    environment:
      - NODE_ENV=production
      - PORT=3000
      - MONGODB_URI=mongodb://mongo:27017/visitor-forensics
      - IPSTACK_API_KEY=${IPSTACK_API_KEY}
      - ALLOWED_ORIGINS=${ALLOWED_ORIGINS}
    depends_on:
      - mongo
    restart: unless-stopped

  mongo:
    image: mongo:7
    volumes:
      - mongo-data:/data/db
    restart: unless-stopped

volumes:
  mongo-data:
```

#### 3. Deploy with Docker Compose

```bash
# Create .env file with your API keys
echo "IPSTACK_API_KEY=your_key" > .env
echo "ALLOWED_ORIGINS=https://yourdomain.com" >> .env

# Start services
docker-compose up -d

# View logs
docker-compose logs -f

# Stop services
docker-compose down
```

### Option 3: Heroku Deployment

#### 1. Create Procfile

```
web: node src/index.js
```

#### 2. Deploy to Heroku

```bash
# Login to Heroku
heroku login

# Create new app
heroku create your-app-name

# Add MongoDB addon
heroku addons:create mongolab:sandbox

# Set environment variables
heroku config:set IPSTACK_API_KEY=your_key
heroku config:set ALLOWED_ORIGINS=https://yourdomain.com
heroku config:set NODE_ENV=production

# Deploy
git push heroku main

# View logs
heroku logs --tail
```

### Option 4: Railway/Render Deployment

Both Railway and Render support GitHub integration:

1. Connect your GitHub repository
2. Set environment variables in the dashboard
3. Deploy automatically on git push

**Environment variables to set:**
- `MONGODB_URI`
- `IPSTACK_API_KEY`
- `ALLOWED_ORIGINS`
- `NODE_ENV=production`

## MongoDB Setup Options

### Option A: MongoDB Atlas (Recommended for Production)

1. Go to [mongodb.com/cloud/atlas](https://www.mongodb.com/cloud/atlas)
2. Create a free cluster
3. Create a database user
4. Whitelist your server IP (or 0.0.0.0/0 for testing)
5. Get connection string: `mongodb+srv://user:pass@cluster.mongodb.net/forensics`

### Option B: Self-Hosted MongoDB

```bash
# Install MongoDB on Ubuntu
wget -qO - https://www.mongodb.org/static/pgp/server-7.0.asc | sudo apt-key add -
echo "deb [ arch=amd64,arm64 ] https://repo.mongodb.org/apt/ubuntu jammy/mongodb-org/7.0 multiverse" | sudo tee /etc/apt/sources.list.d/mongodb-org-7.0.list
sudo apt-get update
sudo apt-get install -y mongodb-org

# Start MongoDB
sudo systemctl start mongod
sudo systemctl enable mongod

# Connection string
mongodb://localhost:27017/visitor-forensics
```

## Security Checklist

- [ ] Change all default passwords
- [ ] Use strong MongoDB credentials
- [ ] Enable MongoDB authentication
- [ ] Whitelist only necessary IPs in MongoDB
- [ ] Use HTTPS/SSL for all connections
- [ ] Set secure `ALLOWED_ORIGINS` (no wildcards in production)
- [ ] Keep dependencies updated (`npm audit`)
- [ ] Use environment variables for secrets (never commit .env)
- [ ] Enable MongoDB backups
- [ ] Set up monitoring and alerts
- [ ] Implement log rotation
- [ ] Review rate limiting settings

## Monitoring & Logging

### PM2 Monitoring

```bash
# View app status
pm2 status

# View logs
pm2 logs visitor-forensics

# Monitor resources
pm2 monit
```

### Application Logging

The app logs to console. In production, configure log aggregation:

- **PM2**: Built-in log management
- **Winston**: Popular logging library
- **Papertrail/Loggly**: External log services

### Database Monitoring

```javascript
// Add to src/index.js for monitoring
mongoose.connection.on('connected', () => {
  console.log('MongoDB connected');
});

mongoose.connection.on('error', (err) => {
  console.error('MongoDB error:', err);
});

mongoose.connection.on('disconnected', () => {
  console.warn('MongoDB disconnected');
});
```

## Testing Before Production

```bash
# Test environment variables
node -e "require('dotenv').config(); console.log(process.env.MONGODB_URI)"

# Test MongoDB connection
node -e "require('mongoose').connect(process.env.MONGODB_URI).then(() => console.log(' MongoDB OK')).catch(console.error)"

# Test with curl
curl -X POST http://localhost:3000/api/track \
  -H "Content-Type: application/json" \
  -d '{"timezone":"America/New_York","screenResolution":"1920x1080"}'
```

##  Updating the Application

```bash
# Pull latest changes
git pull origin main

# Install new dependencies
npm install

# Restart with PM2
pm2 restart visitor-forensics

# Or with Docker
docker-compose pull
docker-compose up -d
```

##  Scaling Considerations

### Horizontal Scaling

If you need to handle more traffic:

1. **Load Balancer**: Use nginx or AWS ELB
2. **Multiple Instances**: Run multiple app instances
3. **Session Management**: Use MongoDB for session store
4. **Cache Layer**: Add Redis for geolocation caching

### Database Optimization

```javascript
// Add indexes for common queries
visitorLogSchema.index({ 'timestamps.serverReceived': -1 });
visitorLogSchema.index({ 'location.country': 1 });
visitorLogSchema.index({ fingerprint: 1 });

// Use MongoDB aggregation for analytics
```

### Rate Limiting Adjustments

For high traffic, consider:
- Redis-backed rate limiting
- Per-route rate limits
- Authenticated user exemptions

##  Troubleshooting

### Common Issues

**MongoDB Connection Errors:**
```bash
# Check MongoDB is running
sudo systemctl status mongod

# Check connection string format
# Should be: mongodb://user:pass@host:port/database
```

**Rate Limiting Too Aggressive:**
```javascript
// Adjust in security_middleware.js
max: 100,  // Increase this
windowMs: 15 * 60 * 1000  // Or increase time window
```

**CORS Errors:**
- Check `ALLOWED_ORIGINS` includes your frontend domain
- Ensure protocol (http/https) matches
- Check browser console for specific error

**High Memory Usage:**
```bash
# Check PM2 memory
pm2 monit

# Restart if needed
pm2 restart visitor-forensics
```
