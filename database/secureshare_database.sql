-- secureshare_database.sql (updated SQL is compatible with server.js)
CREATE DATABASE IF NOT EXISTS secureshare_db;

USE secureshare_db;

-- Users Tableusers
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100) NOT NULL UNIQUE,
  email VARCHAR(100) NOT NULL UNIQUE,
  password VARCHAR(255) NOT NULL,
  role ENUM('manager','editor','viewer') DEFAULT 'viewer',
  is_verified TINYINT(1) DEFAULT 1, 
  mfa_code VARCHAR(10),
  mfa_expires TIMESTAMP,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_email (email),
  INDEX idx_role (role)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- Pending Users Table (Holds unverified registrations)
-- This ensures users aren't "real" until they pass MFA
CREATE TABLE IF NOT EXISTS pending_users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100) NOT NULL,
  email VARCHAR(100) NOT NULL,
  password VARCHAR(255) NOT NULL,
  role ENUM('manager','editor','viewer') DEFAULT 'viewer',
  mfa_code VARCHAR(10),
  mfa_expires TIMESTAMP,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY unique_pending_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Files Table
CREATE TABLE IF NOT EXISTS files (
  id INT AUTO_INCREMENT PRIMARY KEY,
  original_name VARCHAR(255) NOT NULL,
  encrypted_name VARCHAR(255) NOT NULL,
  file_type VARCHAR(100) NOT NULL,
  category ENUM('image','audio','video') NOT NULL,
  file_size BIGINT NOT NULL,
  hash VARCHAR(64) NOT NULL,
  encryption_iv VARCHAR(64) NOT NULL,
  encryption_auth_tag VARCHAR(64) NOT NULL,
  encryption_key LONGTEXT NOT NULL,
  uploaded_by INT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (uploaded_by) REFERENCES users(id) ON DELETE CASCADE,
  INDEX idx_category (category),
  INDEX idx_uploaded_by (uploaded_by),
  INDEX idx_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- File Access Table
CREATE TABLE IF NOT EXISTS file_access (
  id INT AUTO_INCREMENT PRIMARY KEY,
  file_id INT NOT NULL,
  user_id INT NOT NULL,
  permission ENUM('view','download','edit') DEFAULT 'view',
  granted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  UNIQUE KEY unique_access (file_id, user_id),
  INDEX idx_file_id (file_id),
  INDEX idx_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Audit Logs Table
CREATE TABLE IF NOT EXISTS audit_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  action VARCHAR(50) NOT NULL,
  file_id INT,
  details TEXT,
  ip_address VARCHAR(45),
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE SET NULL,
  INDEX idx_user_id (user_id),
  INDEX idx_action (action),
  INDEX idx_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Sample users (passwords should be bcrypt hashed; here placeholder hashes are provided)
INSERT IGNORE INTO users (username, email, password, role) VALUES
('manager_user', 'manager@secureshare.com', '$2b$10$9.9mY8dVzJLqN8e1B5K2SuL5dZ6P7Q8R9T0U1V2W3X4Y5Z6A7B8C', 'manager'),
('editor_user', 'editor@secureshare.com', '$2b$10$9.9mY8dVzJLqN8e1B5K2SuL5dZ6P7Q8R9T0U1V2W3X4Y5Z6A7B8C', 'editor'),
('viewer_user', 'viewer@secureshare.com', '$2b$10$9.9mY8dVzJLqN8e1B5K2SuL5dZ6P7Q8R9T0U1V2W3X4Y5Z6A7B8C', 'viewer');

-- Event to cleanup old logs
DELIMITER //
CREATE EVENT IF NOT EXISTS cleanup_old_logs
ON SCHEDULE EVERY 1 MONTH
DO
BEGIN
  DELETE FROM audit_logs WHERE created_at < DATE_SUB(NOW(), INTERVAL 6 MONTH);
END//
DELIMITER ;

-- View for file statistics
CREATE OR REPLACE VIEW file_statistics AS
SELECT
  u.id,
  u.username,
  COUNT(f.id) as total_files,
  SUM(f.file_size) as total_size,
  COUNT(CASE WHEN f.category = 'image' THEN 1 END) as image_count,
  COUNT(CASE WHEN f.category = 'audio' THEN 1 END) as audio_count,
  COUNT(CASE WHEN f.category = 'video' THEN 1 END) as video_count
FROM users u
LEFT JOIN files f ON u.id = f.uploaded_by
GROUP BY u.id, u.username;


UPDATE users SET role = 'manager' WHERE email = 'syedalishah.cybersec@gmail.com';
select * from users;
select * from files;
select encrypted_name, encryption_iv, encryption_key, encryption_auth_tag from files;