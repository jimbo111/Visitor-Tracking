# Visitor Forensics Tracker - Project Structure

## File Organization

```
visitor-forensics-tracker/
├── src/
│   ├── index.js                      # Main server entry point
│   ├── controllers/
│   │   └── visitor_controller.js     # Handles /api/track endpoint
│   ├── services/
│   │   ├── forensic_service.js       # Core forensic data collection logic
│   │   └── geolocation_service.js    # IP geolocation via IPStack API
│   ├── models/
│   │   ├── visitor_model.js          # MongoDB schema for visitor logs
│   │   └── anomaly_model.js          # MongoDB schema for anomalies
│   ├── utils/
│   │   ├── fingerprint_util.js       # Browser fingerprint generation
│   │   └── ip_util.js                # IP extraction and normalization
│   └── middleware/
│       └── security_middleware.js    # Rate limiting & origin validation
├── examples/
│   └── tracking-example.html         # Frontend integration demo
├── .env.example                      # Environment variables template
├── .gitignore                        # Git ignore patterns
├── package.json                      # Dependencies and scripts
├── README.md                         # Main documentation
├── CONTRIBUTING.md                   # Contribution guidelines
└── LICENSE                           # MIT License
```
