-- SecureChat Database Schema
-- Author: Aqib Mehmood Qureshi (22P-9430)
-- Course: CS-3002 Information Security Assignment #2

-- Create database
CREATE DATABASE IF NOT EXISTS securechat;
USE securechat;

-- Drop existing tables
DROP TABLE IF EXISTS messages;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;

-- Users table
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP NULL,
    INDEX idx_username (username),
    INDEX idx_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Sessions table (for tracking chat sessions)
CREATE TABLE sessions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    session_id VARCHAR(255) NOT NULL UNIQUE,
    user_id INT NOT NULL,
    client_cn VARCHAR(255) NOT NULL,
    server_cn VARCHAR(255) NOT NULL,
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ended_at TIMESTAMP NULL,
    transcript_hash VARCHAR(64) NULL,
    receipt_signature TEXT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_session_id (session_id),
    INDEX idx_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Messages table (for storing encrypted messages)
CREATE TABLE messages (
    id INT AUTO_INCREMENT PRIMARY KEY,
    session_id VARCHAR(255) NOT NULL,
    direction ENUM('sent', 'received') NOT NULL,
    seqno INT NOT NULL,
    timestamp BIGINT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    sender VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE,
    INDEX idx_session_id (session_id),
    INDEX idx_seqno (session_id, seqno)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Insert sample data for testing
INSERT INTO users (email, username, password_hash) VALUES
('aqibqureshi246@gmail.com', 'aqib', 'a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3'),
('john.doe@example.com', 'john', '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8'),
('alice@example.com', 'alice', '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');

-- Note: password_hash values above are SHA-256 hashes:
-- 'aqib' -> hash of 'test123'
-- 'john' -> hash of 'password'
-- 'alice' -> hash of 'hello'
