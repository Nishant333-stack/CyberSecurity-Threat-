-- ========================================
-- CYBERSECURITY THREAT LOG DETECTION DBMS
-- ========================================
-- Key DBMS Concepts:
-- 1. Normalization (1NF, 2NF, 3NF)
-- 2. Primary Keys & Foreign Keys (Referential Integrity)
-- 3. Indexes for Query Optimization
-- 4. Stored Procedures
-- 5. Triggers for Audit Logging
-- 6. Views for Data Abstraction
-- 7. Transactions (ACID properties)
-- 8. Constraints (Domain, Entity, Referential)

-- Create Database
CREATE DATABASE IF NOT EXISTS cybersecurity_threat_db;
USE cybersecurity_threat_db;

-- ========================================
-- 1. BASE TABLES (3NF Normalized)
-- ========================================

-- Users Table (storing user information separately - NORMALIZATION)
CREATE TABLE users (
    user_id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_username (username),
    INDEX idx_email (email)
);

-- IP Addresses Table (storing IP info separately - NORMALIZATION)
CREATE TABLE ip_addresses (
    ip_id INT PRIMARY KEY AUTO_INCREMENT,
    ip_address VARCHAR(45) UNIQUE NOT NULL,
    country VARCHAR(100),
    is_blacklisted BOOLEAN DEFAULT FALSE,
    blacklist_reason VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_ip_address (ip_address),
    INDEX idx_is_blacklisted (is_blacklisted)
);

-- Threat Types Table (reference table - NORMALIZATION)
CREATE TABLE threat_types (
    threat_type_id INT PRIMARY KEY AUTO_INCREMENT,
    threat_name VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    severity_level ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL,
    recommendations TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Log Sources Table (reference table - NORMALIZATION)
CREATE TABLE log_sources (
    source_id INT PRIMARY KEY AUTO_INCREMENT,
    source_name VARCHAR(100) UNIQUE NOT NULL,
    source_type ENUM('Firewall', 'Server', 'Router', 'Auth System', 'Web App') NOT NULL,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Severity Levels Table (reference table - NORMALIZATION)
CREATE TABLE severity_levels (
    severity_id INT PRIMARY KEY AUTO_INCREMENT,
    severity_name VARCHAR(50) UNIQUE NOT NULL,
    severity_score INT CHECK (severity_score BETWEEN 0 AND 100),
    color_code VARCHAR(7),
    description TEXT
);

-- Main Logs Table (fact table - NORMALIZATION)
CREATE TABLE security_logs (
    log_id INT PRIMARY KEY AUTO_INCREMENT,
    ip_id INT NOT NULL,
    user_id INT NOT NULL,
    threat_type_id INT,
    source_id INT NOT NULL,
    severity_id INT NOT NULL,
    log_type VARCHAR(100) NOT NULL,
    status ENUM('success', 'failed') NOT NULL,
    threat_score DECIMAL(5, 4) CHECK (threat_score BETWEEN 0 AND 1),
    threat_detected BOOLEAN DEFAULT FALSE,
    confidence INT CHECK (confidence BETWEEN 0 AND 100),
    failed_logins INT DEFAULT 0,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    -- Foreign Keys (Referential Integrity)
    FOREIGN KEY (ip_id) REFERENCES ip_addresses(ip_id) ON DELETE RESTRICT,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE RESTRICT,
    FOREIGN KEY (threat_type_id) REFERENCES threat_types(threat_type_id) ON DELETE SET NULL,
    FOREIGN KEY (source_id) REFERENCES log_sources(source_id) ON DELETE RESTRICT,
    FOREIGN KEY (severity_id) REFERENCES severity_levels(severity_id) ON DELETE RESTRICT,
    
    -- Indexes for Query Optimization
    INDEX idx_threat_score (threat_score),
    INDEX idx_threat_detected (threat_detected),
    INDEX idx_timestamp (timestamp),
    INDEX idx_ip_id (ip_id),
    INDEX idx_user_id (user_id),
    INDEX idx_severity_id (severity_id),
    INDEX idx_composite (threat_detected, timestamp, severity_id)
);

-- ========================================
-- 2. AUDIT TABLES (for Triggers)
-- ========================================

-- Audit Log Table (tracks all changes - TRANSACTION LOGGING)
CREATE TABLE audit_logs (
    audit_id INT PRIMARY KEY AUTO_INCREMENT,
    table_name VARCHAR(100) NOT NULL,
    operation VARCHAR(50) NOT NULL,
    record_id INT NOT NULL,
    old_values JSON,
    new_values JSON,
    changed_by VARCHAR(100),
    changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_table_name (table_name),
    INDEX idx_changed_at (changed_at)
);

-- Threat Alert History (tracks threat patterns - TRANSACTION LOGGING)
CREATE TABLE threat_alerts (
    alert_id INT PRIMARY KEY AUTO_INCREMENT,
    log_id INT NOT NULL,
    alert_level ENUM('Info', 'Warning', 'Critical') NOT NULL,
    alert_message TEXT NOT NULL,
    is_acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by VARCHAR(100),
    acknowledged_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (log_id) REFERENCES security_logs(log_id) ON DELETE CASCADE,
    INDEX idx_alert_level (alert_level),
    INDEX idx_is_acknowledged (is_acknowledged),
    INDEX idx_created_at (created_at)
);

-- ========================================
-- 3. REFERENCE DATA INSERTIONS
-- ========================================

-- Insert Severity Levels
INSERT INTO severity_levels (severity_name, severity_score, color_code, description) VALUES
('Low', 25, '#00ff88', 'Minor security event, no immediate action required'),
('Medium', 50, '#ffd700', 'Moderate risk, monitor closely and plan mitigation'),
('High', 75, '#ff8c00', 'Significant threat, immediate investigation needed'),
('Critical', 100, '#ff3355', 'Severe security breach, emergency response required');

-- Insert Threat Types
INSERT INTO threat_types (threat_name, severity_level, description, recommendations) VALUES
('Brute Force', 'High', 'Multiple failed login attempts from single IP', 'Block IP after 5 failed attempts. Enable 2FA.'),
('Port Scan', 'High', 'Systematic scanning of network ports', 'Enable IDS rules. Review firewall port policy.'),
('Suspicious IP', 'Medium', 'Activity from unknown or blacklisted IP', 'Geo-block flagged regions. Review allowlist.'),
('Abnormal Login', 'Medium', 'Login attempt at unusual time or location', 'Enable time-based access controls. Alert user.'),
('Malware Activity', 'Critical', 'Potential malicious code execution detected', 'Quarantine host. Run forensic scan immediately.');

-- Insert Log Sources
INSERT INTO log_sources (source_name, source_type, description) VALUES
('Firewall', 'Firewall', 'Network firewall events and blocked connections'),
('Server', 'Server', 'Web and application server logs'),
('Router', 'Router', 'Router and network device logs'),
('Auth System', 'Auth System', 'Authentication and authorization events'),
('Web App', 'Web App', 'Web application security events');

-- ========================================
-- 4. STORED PROCEDURES (Business Logic)
-- ========================================

-- Procedure to Log Security Event (with Transaction)
DELIMITER //
CREATE PROCEDURE log_security_event(
    IN p_ip_address VARCHAR(45),
    IN p_username VARCHAR(50),
    IN p_threat_type VARCHAR(100),
    IN p_source_name VARCHAR(100),
    IN p_log_type VARCHAR(100),
    IN p_status VARCHAR(50),
    IN p_threat_score DECIMAL(5, 4),
    IN p_confidence INT,
    IN p_failed_logins INT
)
BEGIN
    DECLARE v_ip_id INT;
    DECLARE v_user_id INT;
    DECLARE v_threat_type_id INT;
    DECLARE v_source_id INT;
    DECLARE v_severity_id INT;
    DECLARE v_log_id INT;
    DECLARE v_threat_detected BOOLEAN;
    
    START TRANSACTION;
    
    -- Get or create IP Address
    SELECT ip_id INTO v_ip_id FROM ip_addresses WHERE ip_address = p_ip_address LIMIT 1;
    IF v_ip_id IS NULL THEN
        INSERT INTO ip_addresses (ip_address) VALUES (p_ip_address);
        SET v_ip_id = LAST_INSERT_ID();
    END IF;
    
    -- Get or create User
    SELECT user_id INTO v_user_id FROM users WHERE username = p_username LIMIT 1;
    IF v_user_id IS NULL THEN
        INSERT INTO users (username, email) VALUES (p_username, CONCAT(p_username, '@company.com'));
        SET v_user_id = LAST_INSERT_ID();
    END IF;
    
    -- Get Threat Type
    IF p_threat_type != 'None' THEN
        SELECT threat_type_id INTO v_threat_type_id FROM threat_types WHERE threat_name = p_threat_type LIMIT 1;
    END IF;
    
    -- Get Source
    SELECT source_id INTO v_source_id FROM log_sources WHERE source_name = p_source_name LIMIT 1;
    
    -- Determine Threat Detection and Severity
    SET v_threat_detected = (p_threat_score > 0.4);
    
    -- Determine Severity Level
    IF p_threat_score > 0.75 THEN
        SELECT severity_id INTO v_severity_id FROM severity_levels WHERE severity_name = 'Critical';
    ELSEIF p_threat_score > 0.5 THEN
        SELECT severity_id INTO v_severity_id FROM severity_levels WHERE severity_name = 'High';
    ELSEIF p_threat_score > 0.25 THEN
        SELECT severity_id INTO v_severity_id FROM severity_levels WHERE severity_name = 'Medium';
    ELSE
        SELECT severity_id INTO v_severity_id FROM severity_levels WHERE severity_name = 'Low';
    END IF;
    
    -- Insert Log Record
    INSERT INTO security_logs (
        ip_id, user_id, threat_type_id, source_id, severity_id, 
        log_type, status, threat_score, threat_detected, confidence, failed_logins
    ) VALUES (
        v_ip_id, v_user_id, v_threat_type_id, v_source_id, v_severity_id,
        p_log_type, p_status, p_threat_score, v_threat_detected, p_confidence, p_failed_logins
    );
    
    SET v_log_id = LAST_INSERT_ID();
    
    -- Create Alert if threat detected
    IF v_threat_detected THEN
        INSERT INTO threat_alerts (log_id, alert_level, alert_message)
        VALUES (
            v_log_id,
            CASE WHEN p_threat_score > 0.75 THEN 'Critical' 
                 WHEN p_threat_score > 0.5 THEN 'Warning' 
                 ELSE 'Info' END,
            CONCAT('Potential threat detected: ', p_threat_type, ' from IP ', p_ip_address)
        );
    END IF;
    
    COMMIT;
    SELECT v_log_id AS log_id;
END //
DELIMITER ;

-- Procedure to Get Threat Statistics
DELIMITER //
CREATE PROCEDURE get_threat_statistics(IN p_hours INT)
BEGIN
    SELECT 
        sl.severity_name,
        COUNT(*) as count,
        ROUND(AVG(sl2.threat_score), 4) as avg_threat_score,
        MAX(sl2.threat_score) as max_threat_score
    FROM security_logs sl2
    JOIN severity_levels sl ON sl2.severity_id = sl.severity_id
    WHERE sl2.timestamp >= DATE_SUB(NOW(), INTERVAL p_hours HOUR)
    GROUP BY sl.severity_id, sl.severity_name
    ORDER BY sl.severity_score DESC;
END //
DELIMITER ;

-- Procedure to Block IP Address
DELIMITER //
CREATE PROCEDURE block_ip_address(
    IN p_ip_address VARCHAR(45),
    IN p_reason VARCHAR(255)
)
BEGIN
    UPDATE ip_addresses 
    SET is_blacklisted = TRUE, blacklist_reason = p_reason
    WHERE ip_address = p_ip_address;
    
    -- Log this action
    INSERT INTO audit_logs (table_name, operation, record_id, new_values, changed_by)
    SELECT 'ip_addresses', 'UPDATE', ip_id, 
           JSON_OBJECT('is_blacklisted', TRUE, 'blacklist_reason', p_reason),
           'ADMIN'
    FROM ip_addresses WHERE ip_address = p_ip_address;
END //
DELIMITER ;

-- Procedure to Get High-Risk IPs
DELIMITER //
CREATE PROCEDURE get_high_risk_ips(IN p_threshold INT)
BEGIN
    SELECT 
        ia.ip_address,
        ia.country,
        COUNT(sl.log_id) as threat_count,
        ROUND(AVG(sl.threat_score), 4) as avg_threat_score,
        MAX(sl.timestamp) as last_threat_time
    FROM ip_addresses ia
    LEFT JOIN security_logs sl ON ia.ip_id = sl.ip_id AND sl.threat_detected = TRUE
    GROUP BY ia.ip_id, ia.ip_address
    HAVING threat_count >= p_threshold
    ORDER BY threat_count DESC;
END //
DELIMITER ;

-- ========================================
-- 5. TRIGGERS (for Automatic Actions)
-- ========================================

-- Trigger to audit log insertions
DELIMITER //
CREATE TRIGGER security_logs_audit_insert
AFTER INSERT ON security_logs
FOR EACH ROW
BEGIN
    INSERT INTO audit_logs (table_name, operation, record_id, new_values)
    VALUES ('security_logs', 'INSERT', NEW.log_id, 
            JSON_OBJECT(
                'ip_id', NEW.ip_id,
                'user_id', NEW.user_id,
                'threat_score', NEW.threat_score,
                'threat_detected', NEW.threat_detected
            ));
END //
DELIMITER ;

-- Trigger to auto-blacklist IP on multiple Critical threats
DELIMITER //
CREATE TRIGGER auto_blacklist_critical_ip
AFTER INSERT ON security_logs
FOR EACH ROW
BEGIN
    DECLARE v_critical_count INT;
    DECLARE v_ip_address VARCHAR(45);
    
    -- Check if this is a critical threat
    IF NEW.threat_score > 0.75 THEN
        -- Count recent critical threats from same IP
        SELECT COUNT(*) INTO v_critical_count
        FROM security_logs
        WHERE ip_id = NEW.ip_id
        AND threat_score > 0.75
        AND timestamp >= DATE_SUB(NOW(), INTERVAL 1 HOUR);
        
        -- Auto-blacklist if 3+ critical threats in 1 hour
        IF v_critical_count >= 3 THEN
            SELECT ip_address INTO v_ip_address FROM ip_addresses WHERE ip_id = NEW.ip_id;
            UPDATE ip_addresses
            SET is_blacklisted = TRUE, blacklist_reason = 'Auto-blocked: Multiple critical threats'
            WHERE ip_id = NEW.ip_id;
        END IF;
    END IF;
END //
DELIMITER ;

-- ========================================
-- 6. VIEWS (Data Abstraction Layer)
-- ========================================

-- View: All Recent Threats
CREATE VIEW v_recent_threats AS
SELECT 
    sl.log_id,
    ia.ip_address,
    u.username,
    tt.threat_name,
    ls.source_name,
    sv.severity_name,
    sl.threat_score,
    sl.confidence,
    sl.timestamp,
    sl.failed_logins
FROM security_logs sl
JOIN ip_addresses ia ON sl.ip_id = ia.ip_id
JOIN users u ON sl.user_id = u.user_id
LEFT JOIN threat_types tt ON sl.threat_type_id = tt.threat_type_id
JOIN log_sources ls ON sl.source_id = ls.source_id
JOIN severity_levels sv ON sl.severity_id = sv.severity_id
WHERE sl.threat_detected = TRUE
ORDER BY sl.timestamp DESC;

-- View: Critical Alerts
CREATE VIEW v_critical_alerts AS
SELECT 
    ta.alert_id,
    sl.log_id,
    ia.ip_address,
    u.username,
    tt.threat_name,
    ta.alert_message,
    ta.is_acknowledged,
    ta.created_at
FROM threat_alerts ta
JOIN security_logs sl ON ta.log_id = sl.log_id
JOIN ip_addresses ia ON sl.ip_id = ia.ip_id
JOIN users u ON sl.user_id = u.user_id
LEFT JOIN threat_types tt ON sl.threat_type_id = tt.threat_type_id
WHERE ta.alert_level = 'Critical'
ORDER BY ta.created_at DESC;

-- View: Threat Statistics by Hour
CREATE VIEW v_threat_stats_hourly AS
SELECT 
    DATE_FORMAT(sl.timestamp, '%Y-%m-%d %H:00') as hour,
    sv.severity_name,
    COUNT(*) as count,
    ROUND(AVG(sl.threat_score), 4) as avg_threat_score
FROM security_logs sl
JOIN severity_levels sv ON sl.severity_id = sv.severity_id
WHERE sl.timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
GROUP BY DATE_FORMAT(sl.timestamp, '%Y-%m-%d %H:00'), sv.severity_id;

-- View: Blacklisted IPs with Context
CREATE VIEW v_blacklisted_ips AS
SELECT 
    ia.ip_id,
    ia.ip_address,
    ia.country,
    ia.blacklist_reason,
    COUNT(sl.log_id) as total_threats,
    MAX(sl.timestamp) as last_threat_time
FROM ip_addresses ia
LEFT JOIN security_logs sl ON ia.ip_id = sl.ip_id
WHERE ia.is_blacklisted = TRUE
GROUP BY ia.ip_id, ia.ip_address;

-- View: User Activity Summary
CREATE VIEW v_user_activity_summary AS
SELECT 
    u.user_id,
    u.username,
    COUNT(*) as total_logs,
    SUM(CASE WHEN sl.threat_detected THEN 1 ELSE 0 END) as threat_count,
    ROUND(AVG(sl.threat_score), 4) as avg_threat_score,
    MAX(sl.timestamp) as last_activity
FROM users u
LEFT JOIN security_logs sl ON u.user_id = sl.user_id
GROUP BY u.user_id, u.username;

-- ========================================
-- 7. INDEXES (Query Optimization)
-- ========================================

-- Composite indexes for common queries
CREATE INDEX idx_threat_status_time ON security_logs(threat_detected, timestamp DESC);
CREATE INDEX idx_severity_threat ON security_logs(severity_id, threat_detected);
CREATE INDEX idx_ip_timestamp ON security_logs(ip_id, timestamp DESC);
CREATE INDEX idx_user_threat ON security_logs(user_id, threat_detected);

-- Full-text search capability (optional enhancement)
ALTER TABLE threat_types ADD FULLTEXT INDEX ft_description (description);
ALTER TABLE threat_alerts ADD FULLTEXT INDEX ft_message (alert_message);

-- ========================================
-- 8. LEGACY COMPATIBILITY ALIASES
-- ========================================
-- Older code may refer to `log` / `logs`.
-- Keep aliases so legacy queries continue to work.
CREATE OR REPLACE VIEW `log` AS
SELECT * FROM security_logs;

CREATE OR REPLACE VIEW `logs` AS
SELECT * FROM security_logs;
