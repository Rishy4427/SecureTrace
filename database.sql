-- ============================================================
--  SecureTrace (G9) — Database Setup Script
--  Run this entire file once in MySQL Workbench or CLI
-- ============================================================

CREATE DATABASE IF NOT EXISTS securetrace;
USE securetrace;

-- ============================================================
-- TABLE 1: users (login + RBAC)
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role ENUM('user', 'auditor') NOT NULL DEFAULT 'user',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- TABLE 2: records (main operations data)
-- ============================================================
CREATE TABLE IF NOT EXISTS records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(100) NOT NULL,
    amount DECIMAL(10,2) NOT NULL,
    description TEXT,
    is_active TINYINT(1) DEFAULT 1,
    created_by INT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- ============================================================
-- TABLE 3: audit_logs (forensic trail — never deleted)
-- ============================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    action_type VARCHAR(50) NOT NULL,
    table_name VARCHAR(50) NOT NULL,
    record_id INT,
    old_value TEXT,
    new_value TEXT,
    performed_by INT,
    risk_level ENUM('LOW', 'MEDIUM', 'CRITICAL') DEFAULT 'LOW',
    logged_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================
-- SEED DATA: Default users
-- ============================================================
INSERT INTO users (username, password, role) VALUES
('operator1', 'op123', 'user'),
('auditor1',  'aud123', 'auditor');

-- ============================================================
-- TRIGGER 1: BEFORE INSERT on records
-- ============================================================
DELIMITER $$

CREATE TRIGGER before_record_insert
BEFORE INSERT ON records
FOR EACH ROW
BEGIN
    INSERT INTO audit_logs (
        action_type, table_name, record_id,
        old_value, new_value, performed_by, risk_level
    )
    VALUES (
        'INSERT', 'records', NEW.id,
        NULL,
        CONCAT('title=', NEW.title, ' | amount=', NEW.amount, ' | desc=', IFNULL(NEW.description,'')),
        NEW.created_by,
        'LOW'
    );
END$$

-- ============================================================
-- TRIGGER 2: BEFORE UPDATE on records
-- ============================================================
CREATE TRIGGER before_record_update
BEFORE UPDATE ON records
FOR EACH ROW
BEGIN
    DECLARE v_risk ENUM('LOW','MEDIUM','CRITICAL') DEFAULT 'LOW';
    DECLARE v_action VARCHAR(50) DEFAULT 'UPDATE';

    IF OLD.is_active = 1 AND NEW.is_active = 0 THEN
        SET v_risk = 'CRITICAL';
        SET v_action = 'DELETION ATTEMPT';
    ELSEIF OLD.id != NEW.id THEN
        SET v_risk = 'CRITICAL';
        SET v_action = 'ID TAMPER';
    ELSEIF OLD.amount != NEW.amount THEN
        SET v_risk = 'CRITICAL';
        SET v_action = 'AMOUNT MODIFIED';
    ELSE
        SET v_risk = 'LOW';
        SET v_action = 'UPDATE';
    END IF;

    INSERT INTO audit_logs (
        action_type, table_name, record_id,
        old_value, new_value, performed_by, risk_level
    )
    VALUES (
        v_action, 'records', OLD.id,
        CONCAT('title=', OLD.title, ' | amount=', OLD.amount, ' | active=', OLD.is_active),
        CONCAT('title=', NEW.title, ' | amount=', NEW.amount, ' | active=', NEW.is_active),
        NEW.created_by,
        v_risk
    );
END$$

DELIMITER ;
