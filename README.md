# 🛡️ Cybersecurity Threat Log Detection System - DBMS Mini Project

A comprehensive database management system project for detecting, analyzing, and managing cybersecurity threats using advanced DBMS concepts.

## 📋 Project Overview

This is a complete DBMS mini-project that demonstrates enterprise-level database design and implementation for a cybersecurity threat detection platform. It includes a React frontend dashboard, Node.js/Express backend, and a fully normalized MySQL database with advanced features.

---

## 🎯 Key DBMS Concepts Implemented

### 1. **Normalization (1NF, 2NF, 3NF)**
   - **Tables are in 3rd Normal Form (3NF)**
   - Separate tables for: `users`, `ip_addresses`, `threat_types`, `log_sources`, `severity_levels`
   - Main fact table: `security_logs` with foreign key relationships
   - Eliminates data redundancy and anomalies
   - Example: Threat type stored once in `threat_types` table, referenced via `threat_type_id` in `security_logs`

### 2. **Entity-Relationship Model (ERD)**
   ```
   users ──────┐
              │
              ├─→ security_logs ←─┬── ip_addresses
              │                   ├── threat_types
              ├─→ audit_logs      ├── log_sources
              │                   └── severity_levels
              └─→ threat_alerts
   ```

### 3. **Referential Integrity (Foreign Keys)**
   - Primary keys in all tables
   - Foreign key constraints with CASCADE/RESTRICT options
   - Example: `security_logs.ip_id` references `ip_addresses.ip_id`
   - Prevents orphaned records and maintains data consistency

### 4. **Data Constraints**
   - **Domain Constraints**: `ENUM` for status, severity, alert levels
   - **CHECK Constraints**: `threat_score BETWEEN 0 AND 1`, `confidence BETWEEN 0 AND 100`
   - **UNIQUE Constraints**: `ip_address`, `username`, `threat_name`
   - **NOT NULL Constraints**: Critical fields marked as mandatory

### 5. **Indexing & Query Optimization**
   ```sql
   -- Single column indexes
   INDEX idx_threat_score (threat_score)
   INDEX idx_timestamp (timestamp)
   INDEX idx_ip_id (ip_id)
   
   -- Composite indexes for common queries
   INDEX idx_threat_status_time (threat_detected, timestamp DESC)
   INDEX idx_severity_threat (severity_id, threat_detected)
   
   -- Full-text search indexes
   FULLTEXT INDEX ft_description (description)
   FULLTEXT INDEX ft_message (alert_message)
   ```

### 6. **Stored Procedures (Business Logic Encapsulation)**

#### a. `log_security_event()` - Main logging procedure
   - Takes security event parameters
   - Uses **TRANSACTIONS** (START TRANSACTION, COMMIT)
   - Demonstrates **ACID properties**:
     - **Atomicity**: All-or-nothing transaction
     - **Consistency**: Data remains valid
     - **Isolation**: Independent execution
     - **Durability**: Committed data persists
   - Features:
     - Get or create IP address
     - Get or create user
     - Determine threat severity
     - Create threat alerts
     - Automatic audit logging

#### b. `get_threat_statistics()` - Analytics procedure
   - Aggregates threat data by severity
   - Calculates average and max threat scores
   - Parameterized by time period

#### c. `block_ip_address()` - IP management procedure
   - Updates blacklist status
   - Logs action to audit trail
   - Single source of truth for business logic

#### d. `get_high_risk_ips()` - Risk analysis procedure
   - Identifies dangerous IP addresses
   - Groups and counts threats
   - Orders by threat frequency

### 7. **Triggers (Automatic Actions)**

#### a. `security_logs_audit_insert` - Audit trigger
   - Fires AFTER INSERT on security_logs
   - Automatically logs all new security events to `audit_logs`
   - Captures threat_score and threat_detected status
   - Demonstrates **automatic audit trail generation**

#### b. `auto_blacklist_critical_ip` - Auto-blocking trigger
   - Fires AFTER INSERT on security_logs
   - Detects if threat_score > 0.75 (critical)
   - Counts critical threats from same IP in last 1 hour
   - Auto-blacklists IP if 3+ critical threats detected
   - Demonstrates **automatic reactive security measures**

### 8. **Views (Data Abstraction & Security)**

#### a. `v_recent_threats` - Threat summary view
   ```sql
   SELECT ip_address, username, threat_name, severity_name, confidence, timestamp
   FROM security_logs (with JOINs)
   WHERE threat_detected = TRUE
   ```
   - Abstracts complex JOINs
   - Simplifies querying for frontend
   - Can apply row-level security (in enterprise systems)

#### b. `v_critical_alerts` - Critical incidents view
   - Filters only critical-level alerts
   - Combines threat context with alert details
   - Used for emergency response dashboard

#### c. `v_threat_stats_hourly` - Time-series statistics
   - Groups threats by hour
   - Shows severity distribution over time
   - Used for trend analysis

#### d. `v_blacklisted_ips` - IP reputation view
   - Lists blacklisted IPs with context
   - Shows total threats per IP
   - Last threat timestamp

#### e. `v_user_activity_summary` - User behavior view
   - Tracks user activity patterns
   - Identifies potentially compromised accounts
   - Shows threat exposure per user

### 9. **Transactions (ACID Properties)**
   - Stored procedures use explicit transactions
   - Ensures data consistency across multiple operations
   - Rollback capability on errors
   - Example: Creating a log with automatic alert generation

### 10. **Query Optimization Techniques**
   - **Composite indexes** for multi-column WHERE clauses
   - **Covering indexes** to avoid table lookups
   - **Proper JOIN ordering** for optimal execution
   - **Pagination** support in API endpoints
   - **Connection pooling** in backend (10 concurrent connections)

---

## 📁 Project Structure

```
cyber-threat-detection/
├── database/
│   └── schema.sql                 # Complete database schema with all DBMS concepts
├── server/
│   ├── server.js                  # Express.js API server
│   ├── db.js                      # Database connection pool
│   └── config.js                  # Configuration
├── frontend/
│   └── src/
│       └── cyber-threat-dashboard.jsx  # React dashboard component
├── .env                           # Environment variables
├── package.json                   # Node.js dependencies
└── README.md                      # This file
```

---

## 🚀 Setup & Installation

### Prerequisites
- **MySQL 5.7+** or **MariaDB 10.3+**
- **Node.js 14+** and **npm**
- **React 18+** (for frontend)

### Step 1: Database Setup

1. **Start MySQL server**:
   ```bash
   # macOS (if installed via Homebrew)
   brew services start mysql
   
   # Or start MySQL directly
   mysql.server start
   ```

2. **Create database and tables**:
   ```bash
   mysql -u root -p < database/schema.sql
   ```
   - Press Enter when prompted for password (if no password set)
   - This creates the database and all tables, procedures, triggers, and views

3. **Verify installation**:
   ```bash
   mysql -u root -p
   > USE cybersecurity_threat_db;
   > SHOW TABLES;
   > SHOW TRIGGERS;
   > SHOW PROCEDURES;
   ```

### Step 2: Backend Setup

1. **Install dependencies**:
   ```bash
   npm install
   ```

2. **Update .env file** (if needed):
   ```env
   DB_HOST=localhost
   DB_USER=root
   DB_PASSWORD=
   DB_NAME=cybersecurity_threat_db
   PORT=5000
   ```

3. **Start backend server**:
   ```bash
   node server/server.js
   ```
   - Server will run on `http://localhost:5000`
   - All API endpoints will be available

### Step 3: Frontend Setup (React)

1. **Install React dependencies** (if not already installed):
   ```bash
   npm install react recharts
   ```

2. **Update package.json scripts**:
   ```json
   {
     "scripts": {
       "start": "node server/server.js"
     }
   }
   ```

3. **Use the React component** with your React setup (Vite, Create React App, etc.)

---

## 📊 API Endpoints

### Security Logs
- **GET** `/api/logs` - Get all logs with pagination
- **POST** `/api/logs` - Create new security log (calls stored procedure)

### Threats
- **GET** `/api/threats` - Get all detected threats
- **GET** `/api/threats/statistics` - Get threat statistics
- **GET** `/api/threats/critical` - Get critical alerts only

### IP Management
- **GET** `/api/ips/high-risk` - Get high-risk IPs
- **GET** `/api/ips/blacklisted` - Get blacklisted IPs
- **POST** `/api/ips/block` - Block an IP address

### Statistics & Analytics
- **GET** `/api/stats/dashboard` - Dashboard statistics
- **GET** `/api/stats/hourly` - Hourly threat trends
- **GET** `/api/stats/user-activity` - User activity summary

### Audit & Alerts
- **GET** `/api/audit-logs` - Audit trail
- **POST** `/api/alerts/acknowledge` - Acknowledge alert

### Health
- **GET** `/api/health` - Server health check

---

## 📚 Database Schema Details

### Core Tables

#### 1. **users**
   - Stores user information
   - Primary Key: `user_id`
   - Unique: `username`, `email`

#### 2. **ip_addresses**
   - IP information and blacklist status
   - Primary Key: `ip_id`
   - Unique: `ip_address`
   - Fields: `country`, `is_blacklisted`, `blacklist_reason`

#### 3. **threat_types** (Reference Table)
   - Predefined threat categories
   - Primary Key: `threat_type_id`
   - Fields: `threat_name`, `description`, `severity_level`, `recommendations`

#### 4. **log_sources** (Reference Table)
   - Where logs originate from
   - Primary Key: `source_id`
   - Fields: `source_name`, `source_type` (ENUM)

#### 5. **severity_levels** (Reference Table)
   - Severity classification system
   - Primary Key: `severity_id`
   - Fields: `severity_name`, `severity_score`, `color_code`, `description`

#### 6. **security_logs** (Fact Table)
   - Main event log table
   - Primary Key: `log_id`
   - Foreign Keys: `ip_id`, `user_id`, `threat_type_id`, `source_id`, `severity_id`
   - Contains: `threat_score`, `threat_detected`, `confidence`, `timestamp`

#### 7. **audit_logs** (Audit Table)
   - Transaction audit trail
   - Captures all changes: `old_values`, `new_values` (JSON)
   - Populated by triggers

#### 8. **threat_alerts** (Alert Table)
   - Threat notifications
   - Foreign Key: `log_id` (CASCADE DELETE)
   - Fields: `alert_level`, `alert_message`, `is_acknowledged`

---

## 🔍 Example Queries

### 1. Get recent threats with all context
```sql
SELECT * FROM v_recent_threats LIMIT 10;
```

### 2. Get high-risk IPs (3+ threats)
```sql
CALL get_high_risk_ips(3);
```

### 3. Get threat statistics for last 24 hours
```sql
CALL get_threat_statistics(24);
```

### 4. Get hourly threat distribution
```sql
SELECT * FROM v_threat_stats_hourly;
```

### 5. Get user activity summary
```sql
SELECT * FROM v_user_activity_summary ORDER BY threat_count DESC;
```

### 6. Block an IP address
```sql
CALL block_ip_address('192.168.1.100', 'Multiple critical threats detected');
```

### 7. Check audit trail for security_logs table
```sql
SELECT * FROM audit_logs 
WHERE table_name = 'security_logs' 
ORDER BY changed_at DESC 
LIMIT 20;
```

---

## 💡 DBMS Concepts Demonstrated

| Concept | Implementation | Purpose |
|---------|-----------------|---------|
| **Normalization** | 3NF design across 8 tables | Eliminate redundancy, prevent anomalies |
| **PKs & FKs** | All tables have PKs, FK relationships defined | Ensure referential integrity |
| **Indexes** | Single, composite, full-text indexes | Query optimization |
| **Stored Procedures** | 4 procedures with complex logic | Business logic encapsulation |
| **Triggers** | 2 automatic triggers | Audit logging, auto-blocking |
| **Views** | 5 abstract views | Data abstraction, simplified querying |
| **Transactions** | ACID-compliant procedures | Data consistency |
| **Constraints** | Domain, UNIQUE, NOT NULL, CHECK | Data validation |
| **JSON Support** | audit_logs stores JSON data | Flexible audit trails |
| **ENUM Types** | status, severity, alert_level | Domain constraints |

---

## 🧪 Testing the System

### 1. Insert test data using stored procedure:
```bash
# Via API
curl -X POST http://localhost:5000/api/logs \
  -H "Content-Type: application/json" \
  -d '{
    "ipAddress": "192.168.1.100",
    "username": "testuser",
    "threatType": "Brute Force",
    "sourceName": "Auth System",
    "logType": "Login Attempt",
    "status": "failed",
    "threatScore": 0.85,
    "confidence": 92,
    "failedLogins": 5
  }'
```

### 2. Check dashboard statistics:
```bash
curl http://localhost:5000/api/stats/dashboard
```

### 3. Get threats:
```bash
curl http://localhost:5000/api/threats
```

### 4. Get high-risk IPs:
```bash
curl http://localhost:5000/api/ips/high-risk?threshold=2
```

---

## 📈 Performance Considerations

1. **Indexes**: Composite indexes on frequently queried columns
2. **Connection Pooling**: 10 concurrent connections to reduce overhead
3. **Pagination**: Limits data transfer to frontend
4. **View-based Queries**: Pre-optimized complex joins
5. **Audit Logging**: Async via triggers (non-blocking)

---

## 🔐 Security Features

1. **Referential Integrity**: Foreign keys prevent invalid data
2. **Audit Trail**: All changes logged automatically
3. **Data Validation**: CHECK constraints, ENUM types
4. **IP Blacklisting**: Automatic threat-based blocking
5. **Read-only Views**: Data abstraction prevents direct table access

---

## 📝 Notes for DBMS Project Submission

This project demonstrates all essential DBMS concepts required for academic evaluation:

✅ **Database Design**: Normalized schema with proper relationships
✅ **Referential Integrity**: Foreign keys with cascading options
✅ **Indexing**: Multiple index strategies for query optimization
✅ **Stored Procedures**: Complex business logic encapsulation
✅ **Triggers**: Automatic actions and audit logging
✅ **Views**: Data abstraction and simplified querying
✅ **Transactions**: ACID-compliant operations
✅ **Constraints**: Domain, entity, and referential constraints
✅ **Practical Application**: Real-world cybersecurity use case
✅ **Full Stack**: Database + Backend API + Frontend

---

## 🛠️ Troubleshooting

### MySQL Connection Failed
- Ensure MySQL is running: `mysql.server status`
- Check credentials in `.env` file
- Verify database exists: `SHOW DATABASES;`

### Stored Procedures Not Found
- Run schema.sql completely: `mysql -u root < database/schema.sql`
- Check triggers: `SHOW TRIGGERS;`
- Verify procedures: `SHOW PROCEDURES;`

### API Endpoints Not Working
- Check backend is running: `curl http://localhost:5000/api/health`
- Review server logs for errors
- Ensure .env file has correct DB credentials

---

## 📞 Support

For questions about specific DBMS concepts or implementation, refer to:
- Database Schema: `database/schema.sql`
- API Endpoints: `server/server.js`
- Frontend: `cyber-threat-dashboard.jsx`

---

**Created for DBMS Mini Project - Cybersecurity Threat Detection**
