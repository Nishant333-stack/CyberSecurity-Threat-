const path = require('path');
const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const mysql = require('mysql2/promise');
require('dotenv').config();

const app = express();

// Middleware
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// Database Connection Pool
const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'cybersecurity_threat_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
});

// ========================================

// Serve static files from parent directory
app.use(express.static(path.join(__dirname, '../')));

// Root route - serve index.html
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '../index.html'));
});

// API ENDPOINTS - Security Logs
// ========================================

/**
 * GET /api/logs - Retrieve all security logs with pagination
 * Query params: page (default 1), limit (default 30)
 */
app.get('/api/logs', async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 30;
        const offset = (page - 1) * limit;

        const connection = await pool.getConnection();

        // Get total count
        const [countResult] = await connection.query(
            'SELECT COUNT(*) as total FROM security_logs'
        );
        const total = countResult[0].total;

        // Get paginated logs with joined data
        const [logs] = await connection.query(`
            SELECT 
                sl.log_id,
                ia.ip_address,
                u.username,
                tt.threat_name,
                ls.source_name,
                sv.severity_name,
                sl.log_type,
                sl.status,
                sl.threat_score,
                sl.threat_detected,
                sl.confidence,
                sl.failed_logins,
                sl.timestamp
            FROM security_logs sl
            JOIN ip_addresses ia ON sl.ip_id = ia.ip_id
            JOIN users u ON sl.user_id = u.user_id
            LEFT JOIN threat_types tt ON sl.threat_type_id = tt.threat_type_id
            JOIN log_sources ls ON sl.source_id = ls.source_id
            JOIN severity_levels sv ON sl.severity_id = sv.severity_id
            ORDER BY sl.timestamp DESC
            LIMIT ? OFFSET ?
        `, [limit, offset]);

        connection.release();

        res.json({
            success: true,
            data: logs,
            pagination: {
                page,
                limit,
                total,
                pages: Math.ceil(total / limit),
            },
        });
    } catch (error) {
        console.error('Error fetching logs:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * POST /api/logs - Create a new security log (uses Stored Procedure)
 * Body: { ipAddress, username, threatType, sourceName, logType, status, threatScore, confidence, failedLogins }
 */
app.post('/api/logs', async (req, res) => {
    try {
        const {
            ipAddress,
            username,
            threatType,
            sourceName,
            logType,
            status,
            threatScore,
            confidence,
            failedLogins,
        } = req.body;

        const connection = await pool.getConnection();

        // Call stored procedure
        const [result] = await connection.query(
            'CALL log_security_event(?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                ipAddress,
                username,
                threatType,
                sourceName,
                logType,
                status,
                threatScore,
                confidence,
                failedLogins || 0,
            ]
        );

        connection.release();

        res.json({
            success: true,
            message: 'Security log created successfully',
            logId: result[0][0].log_id,
        });
    } catch (error) {
        console.error('Error creating log:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// ========================================
// API ENDPOINTS - Threats
// ========================================

/**
 * GET /api/threats - Get all detected threats with filtering
 */
app.get('/api/threats', async (req, res) => {
    try {
        const severity = req.query.severity;
        const connection = await pool.getConnection();

        let query = `
            SELECT * FROM v_recent_threats
        `;
        const params = [];

        if (severity) {
            query += ' WHERE severity_name = ?';
            params.push(severity);
        }

        query += ' LIMIT 100';

        const [threats] = await connection.query(query, params);
        connection.release();

        res.json({ success: true, data: threats });
    } catch (error) {
        console.error('Error fetching threats:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * GET /api/threats/statistics - Get threat statistics for the last N hours
 */
app.get('/api/threats/statistics', async (req, res) => {
    try {
        const hours = parseInt(req.query.hours) || 24;
        const connection = await pool.getConnection();

        // Call stored procedure
        const [stats] = await connection.query(
            'CALL get_threat_statistics(?)',
            [hours]
        );

        connection.release();

        res.json({ success: true, data: stats[0] });
    } catch (error) {
        console.error('Error fetching threat statistics:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * GET /api/threats/critical - Get all critical alerts
 */
app.get('/api/threats/critical', async (req, res) => {
    try {
        const connection = await pool.getConnection();
        const limit = parseInt(req.query.limit) || 50;
        const [alerts] = await connection.query('SELECT * FROM v_critical_alerts LIMIT ?', [limit]);
        connection.release();

        res.json({ success: true, data: alerts });
    } catch (error) {
        console.error('Error fetching critical alerts:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// ========================================
// API ENDPOINTS - IP Management
// ========================================

/**
 * GET /api/ips/high-risk - Get high-risk IP addresses
 */
app.get('/api/ips/high-risk', async (req, res) => {
    try {
        const threshold = parseInt(req.query.threshold) || 3;
        const connection = await pool.getConnection();

        const [ips] = await connection.query(
            'CALL get_high_risk_ips(?)',
            [threshold]
        );

        connection.release();

        res.json({ success: true, data: ips[0] });
    } catch (error) {
        console.error('Error fetching high-risk IPs:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * GET /api/ips/blacklisted - Get blacklisted IPs
 */
app.get('/api/ips/blacklisted', async (req, res) => {
    try {
        const connection = await pool.getConnection();
        const [ips] = await connection.query('SELECT * FROM v_blacklisted_ips');
        connection.release();

        res.json({ success: true, data: ips });
    } catch (error) {
        console.error('Error fetching blacklisted IPs:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * POST /api/ips/block - Block an IP address
 * Body: { ipAddress, reason }
 */
app.post('/api/ips/block', async (req, res) => {
    try {
        const { ipAddress, reason } = req.body;
        const connection = await pool.getConnection();

        await connection.query(
            'CALL block_ip_address(?, ?)',
            [ipAddress, reason || 'Manual blocking']
        );

        connection.release();

        res.json({ success: true, message: `IP ${ipAddress} has been blocked` });
    } catch (error) {
        console.error('Error blocking IP:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// ========================================
// API ENDPOINTS - Statistics & Analytics
// ========================================

/**
 * GET /api/stats/dashboard - Get dashboard statistics
 */
app.get('/api/stats/dashboard', async (req, res) => {
    try {
        const connection = await pool.getConnection();

        // Total logs
        const [totalLogs] = await connection.query(
            'SELECT COUNT(*) as total FROM security_logs'
        );

        // Threats detected
        const [threats] = await connection.query(
            'SELECT COUNT(*) as total FROM security_logs WHERE threat_detected = TRUE'
        );

        // Severity breakdown
        const [severityBreakdown] = await connection.query(`
            SELECT sv.severity_name, COUNT(*) as count
            FROM security_logs sl
            JOIN severity_levels sv ON sl.severity_id = sv.severity_id
            GROUP BY sv.severity_id
            ORDER BY sv.severity_score DESC
        `);

        // Threat type distribution
        const [threatTypes] = await connection.query(`
            SELECT tt.threat_name, COUNT(*) as count
            FROM security_logs sl
            JOIN threat_types tt ON sl.threat_type_id = tt.threat_type_id
            WHERE sl.threat_detected = TRUE
            GROUP BY tt.threat_type_id
            ORDER BY count DESC
        `);

        // Average threat score
        const [avgScore] = await connection.query(
            'SELECT ROUND(AVG(threat_score), 4) as avg_score FROM security_logs'
        );

        const [criticalAlerts] = await connection.query(`
            SELECT COUNT(*) as total
            FROM threat_alerts
            WHERE alert_level = 'Critical' AND is_acknowledged = FALSE
        `);

        const [recentEvents] = await connection.query(`
            SELECT COUNT(*) as total
            FROM security_logs
            WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)
        `);

        connection.release();

        res.json({
            success: true,
            data: {
                totalLogs: totalLogs[0].total,
                threatsDetected: threats[0].total,
                criticalAlerts: criticalAlerts[0].total,
                recentEvents: recentEvents[0].total,
                severityBreakdown,
                threatTypes,
                avgThreatScore: avgScore[0].avg_score,
            },
        });
    } catch (error) {
        console.error('Error fetching dashboard stats:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * GET /api/meta/options - Dynamic form options
 */
app.get('/api/meta/options', async (req, res) => {
    try {
        const connection = await pool.getConnection();

        const [threatTypes] = await connection.query(`
            SELECT threat_name, recommendations
            FROM threat_types
            ORDER BY threat_name
        `);
        const [sources] = await connection.query(`
            SELECT source_name
            FROM log_sources
            ORDER BY source_name
        `);

        connection.release();

        res.json({
            success: true,
            data: {
                threatTypes,
                sources: sources.map((source) => source.source_name),
            },
        });
    } catch (error) {
        console.error('Error fetching options metadata:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * GET /api/stats/hourly - Get threat statistics by hour
 */
app.get('/api/stats/hourly', async (req, res) => {
    try {
        const connection = await pool.getConnection();
        const [stats] = await connection.query('SELECT * FROM v_threat_stats_hourly');
        connection.release();

        res.json({ success: true, data: stats });
    } catch (error) {
        console.error('Error fetching hourly stats:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * GET /api/stats/user-activity - Get user activity summary
 */
app.get('/api/stats/user-activity', async (req, res) => {
    try {
        const connection = await pool.getConnection();
        const [activity] = await connection.query('SELECT * FROM v_user_activity_summary');
        connection.release();

        res.json({ success: true, data: activity });
    } catch (error) {
        console.error('Error fetching user activity:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// ========================================
// API ENDPOINTS - Audit & History
// ========================================

/**
 * GET /api/audit-logs - Get audit trail
 */
app.get('/api/audit-logs', async (req, res) => {
    try {
        const limit = parseInt(req.query.limit) || 50;
        const connection = await pool.getConnection();

        const [auditLogs] = await connection.query(`
            SELECT * FROM audit_logs
            ORDER BY changed_at DESC
            LIMIT ?
        `, [limit]);

        connection.release();

        res.json({ success: true, data: auditLogs });
    } catch (error) {
        console.error('Error fetching audit logs:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

/**
 * POST /api/alerts/acknowledge - Acknowledge a threat alert
 */
app.post('/api/alerts/acknowledge', async (req, res) => {
    try {
        const { alertId, acknowledgedBy } = req.body;
        const connection = await pool.getConnection();

        await connection.query(`
            UPDATE threat_alerts
            SET is_acknowledged = TRUE, acknowledged_by = ?, acknowledged_at = NOW()
            WHERE alert_id = ?
        `, [acknowledgedBy || 'System', alertId]);

        connection.release();

        res.json({ success: true, message: 'Alert acknowledged' });
    } catch (error) {
        console.error('Error acknowledging alert:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// ========================================
// HEALTH CHECK
// ========================================

app.get('/api/health', async (req, res) => {
    try {
        const connection = await pool.getConnection();
        const [result] = await connection.query('SELECT 1');
        connection.release();

        res.json({ success: true, message: 'Server is healthy', database: 'connected' });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Database connection failed', error: error.message });
    }
});

// ========================================
// Start Server
// ========================================

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`\n🛡️  Cybersecurity Threat Detection Server`);
    console.log(`📡 Server running on http://localhost:${PORT}`);
    console.log(`📊 Database: ${process.env.DB_NAME || 'cybersecurity_threat_db'}`);
    console.log(`\nAvailable endpoints:`);
    console.log(`  GET  /api/logs`);
    console.log(`  POST /api/logs`);
    console.log(`  GET  /api/threats`);
    console.log(`  GET  /api/threats/statistics`);
    console.log(`  GET  /api/threats/critical`);
    console.log(`  GET  /api/ips/high-risk`);
    console.log(`  GET  /api/ips/blacklisted`);
    console.log(`  POST /api/ips/block`);
    console.log(`  GET  /api/stats/dashboard`);
    console.log(`  GET  /api/stats/hourly`);
    console.log(`  GET  /api/stats/user-activity`);
    console.log(`  GET  /api/audit-logs`);
    console.log(`  POST /api/alerts/acknowledge\n`);
});

module.exports = app;
