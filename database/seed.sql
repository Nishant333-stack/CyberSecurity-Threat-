-- ========================================
-- SAMPLE DATA FOR TESTING
-- ========================================

USE cybersecurity_threat_db;

-- Insert Sample Users
INSERT INTO users (username, email) VALUES
('admin', 'admin@company.com'),
('john_doe', 'john.doe@company.com'),
('jane_smith', 'jane.smith@company.com'),
('security_team', 'security@company.com'),
('system_monitor', 'monitor@company.com');

-- Insert Sample IP Addresses
INSERT INTO ip_addresses (ip_address, country) VALUES
('192.168.1.100', 'United States'),
('192.168.1.101', 'United States'),
('203.0.113.45', 'Unknown'),
('198.51.100.50', 'China'),
('192.0.2.100', 'Russia'),
('10.0.0.50', 'United States'),
('172.16.0.100', 'India'),
('8.8.8.8', 'United States');

-- Insert Sample Security Logs
INSERT INTO security_logs (ip_id, user_id, threat_type_id, source_id, severity_id, log_type, status, threat_score, threat_detected, confidence, failed_logins) VALUES
(1, 1, 1, 2, 4, 'Login Attempt', 'success', 0.95, TRUE, 98, 7),
(2, 2, 2, 1, 3, 'Network Scan', 'failed', 0.78, TRUE, 85, 0),
(3, 3, 3, 4, 2, 'Authentication', 'failed', 0.45, TRUE, 65, 3),
(4, 4, 4, 5, 2, 'Web Request', 'success', 0.35, FALSE, 50, 0),
(5, 5, 5, 2, 4, 'File Access', 'failed', 0.88, TRUE, 92, 0),
(1, 1, 1, 1, 3, 'Port Scan', 'failed', 0.72, TRUE, 80, 5),
(6, 2, 2, 3, 2, 'DNS Query', 'success', 0.25, FALSE, 40, 0),
(7, 3, NULL, 4, 2, 'API Call', 'failed', 0.55, TRUE, 70, 2),
(8, 4, 3, 1, 1, 'Firewall Log', 'success', 0.15, FALSE, 30, 0);

-- Insert Sample Threat Alerts
INSERT INTO threat_alerts (log_id, alert_level, alert_message) VALUES
(1, 'Critical', 'Critical threat detected: Brute Force from IP 192.168.1.100'),
(2, 'Warning', 'High-risk activity: Port Scan from IP 192.168.1.101'),
(3, 'Warning', 'Suspicious login attempt from IP 203.0.113.45'),
(5, 'Critical', 'Critical threat: Malware Activity detected from IP 192.0.2.100');

