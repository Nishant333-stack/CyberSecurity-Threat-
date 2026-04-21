# 🛡️ Cybersecurity Threat Detection System - QUICK START

## System Status ✅
- ✅ MySQL Database: **READY** (cybersecurity_threat_db)
- ✅ Database Tables: **CREATED** (8 tables with indexes)
- ✅ Sample Data: **LOADED** (9 logs, 5 users, 4 alerts)
- ✅ Node Dependencies: **INSTALLED**
- ✅ Environment Config: **SET** (.env file ready)

---

## 🚀 To Run the System

### Terminal 1: Start Backend Server
```bash
cd "/Users/nishant/Desktop/untitled folder 2"
npm start
```

**Expected Output:**
```
🛡️  Cybersecurity Threat Detection Server
📡 Server running on http://localhost:5000
📊 Database: cybersecurity_threat_db
```

### Terminal 2: Open Frontend
Once the server starts, open the frontend in your browser:

```bash
open "/Users/nishant/Desktop/untitled folder 2/cyber-threat-dashboard.jsx"
```

Or simply open this URL in your browser:
```
http://localhost:5000/frontend
```

---

## 📊 Available API Endpoints

### Test the API (curl commands):

```bash
# Get all logs
curl http://localhost:5000/api/logs

# Get threats only
curl http://localhost:5000/api/threats

# Get threat statistics
curl http://localhost:5000/api/threats/statistics

# Get critical alerts
curl http://localhost:5000/api/threats/critical

# Get dashboard stats
curl http://localhost:5000/api/stats/dashboard

# Health check
curl http://localhost:5000/api/health
```

---

## 📁 Project Structure

```
cybersecurity-threat-detection/
├── server/
│   ├── server.js          # Main Express server with API endpoints
│   ├── db.js              # MySQL connection pool
│   └── config.js          # Configuration
├── database/
│   ├── schema.sql         # Database schema (all DBMS concepts)
│   └── seed.sql           # Sample data
├── cyber-threat-dashboard.jsx  # React frontend component
├── .env                   # Environment variables (DB credentials)
├── package.json           # Node.js dependencies
└── README.md              # Full documentation
```

---

## 🎯 DBMS Concepts Demonstrated

✅ **Normalization (3NF)**
- Separate tables for users, IPs, threat types, log sources, severity
- security_logs as main fact table with foreign keys

✅ **Indexes for Query Optimization**
- idx_threat_score, idx_threat_detected, idx_timestamp
- Composite index: (threat_detected, timestamp, severity_id)

✅ **Foreign Keys & Referential Integrity**
- security_logs → ip_addresses, users, threat_types, log_sources, severity_levels

✅ **Triggers (Auto-actions)**
- security_logs_audit_insert: Auto-log all insertions
- auto_blacklist_critical_ip: Auto-block IPs with 3+ critical threats

✅ **Views (Data Abstraction)**
- v_recent_threats
- v_critical_alerts
- v_threat_stats_hourly
- v_blacklisted_ips
- v_user_activity_summary

✅ **Stored Procedures**
- log_security_event() - Insert with auto-categorization
- get_threat_statistics() - Aggregate threat data
- block_ip_address() - Manual IP blocking
- get_high_risk_ips() - Risk analysis

✅ **ACID Transactions**
- Stored procedures use START TRANSACTION/COMMIT

✅ **Audit Logging**
- audit_logs table tracks all changes
- threat_alerts table tracks threat patterns

---

## 📊 Database Schema Overview

### Core Tables:
1. **users** - System users
2. **ip_addresses** - Network IPs with blacklist status
3. **threat_types** - Threat classifications
4. **log_sources** - Log origin sources
5. **severity_levels** - Severity scale (Low, Medium, High, Critical)
6. **security_logs** - Main event logs (fact table)
7. **threat_alerts** - Alert records
8. **audit_logs** - Change tracking

### Key Relationships:
```
security_logs
  ├── ip_addresses (many-to-one)
  ├── users (many-to-one)
  ├── threat_types (many-to-one)
  ├── log_sources (many-to-one)
  └── severity_levels (many-to-one)

threat_alerts
  └── security_logs (many-to-one)
```

---

## 🔍 Sample Data Included

- **9 Security Logs** with varying threat scores
- **5 Users**: admin, john_doe, jane_smith, security_team, system_monitor
- **8 IP Addresses** from different countries
- **4 Threat Alerts** for critical and warning events
- **5 Threat Types**: Brute Force, Port Scan, Suspicious IP, Abnormal Login, Malware Activity
- **5 Log Sources**: Firewall, Server, Router, Auth System, Web App

---

## 🧪 Testing the System

### 1. Check Backend Health
```bash
curl http://localhost:5000/api/health
```

### 2. View Dashboard Stats
```bash
curl http://localhost:5000/api/stats/dashboard | jq
```

### 3. Add New Security Log via API
```bash
curl -X POST http://localhost:5000/api/logs \
  -H "Content-Type: application/json" \
  -d '{
    "ipAddress": "192.168.1.105",
    "username": "test_user",
    "threatType": "Port Scan",
    "sourceName": "Firewall",
    "logType": "Network Activity",
    "status": "failed",
    "threatScore": 0.85,
    "confidence": 90,
    "failedLogins": 0
  }'
```

---

## ⚠️ Troubleshooting

### MySQL Connection Error
```bash
# Check if MySQL is running
brew services list | grep mysql

# Start MySQL if needed
brew services start mysql
```

### Port 5000 Already in Use
```bash
# Find process using port 5000
lsof -i :5000

# Kill the process
kill -9 <PID>
```

### Database Issues
```bash
# Connect to MySQL
mysql -u root -p

# Check database
USE cybersecurity_threat_db;
SHOW TABLES;
SELECT COUNT(*) FROM security_logs;
```

---

## 📚 Frontend Features

The React dashboard includes:
- 📊 Real-time threat statistics
- 📈 Timeline charts (hourly threat activity)
- 🎯 Threat type radar chart
- 📊 Severity distribution pie chart
- 🔴 Critical alerts monitoring
- 📋 Live security log table with filtering
- 🔍 Detailed threat analysis reports
- ⚡ AI scan simulation

---

## 🎓 Learning Outcomes

By studying this project, you'll understand:
- How to design normalized database schemas
- Using indexes for query optimization
- Foreign key relationships and referential integrity
- Creating views for simplified data access
- Writing stored procedures for business logic
- Implementing triggers for automated actions
- Audit logging and change tracking
- Building REST APIs with Node.js/Express
- Connecting to MySQL with connection pooling

---

## 💡 Next Steps

1. **Explore the Database:**
   ```bash
   mysql -u root -p cybersecurity_threat_db
   ```

2. **View Stored Procedures:**
   ```sql
   SHOW PROCEDURE STATUS WHERE Db='cybersecurity_threat_db';
   ```

3. **Check Indexes:**
   ```sql
   SHOW INDEXES FROM security_logs;
   ```

4. **Test Views:**
   ```sql
   SELECT * FROM v_recent_threats;
   SELECT * FROM v_critical_alerts;
   ```

---

## 📞 Support

Check the following files for more details:
- `README.md` - Full documentation
- `database/schema.sql` - Database design with comments
- `server/server.js` - API endpoint definitions
- `.env` - Configuration variables

---

**Happy Learning! 🚀**
