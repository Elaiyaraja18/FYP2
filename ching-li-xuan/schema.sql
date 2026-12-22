CREATE DATABASE IF NOT EXISTS securegrade_db;
USE securegrade_db;

-- Login accounts (Admin, Lecturer, Student personas only — not every dataset student)
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    hashed_password VARCHAR(255) NOT NULL,
    must_change_password TINYINT(1) NOT NULL DEFAULT 0,  -- 1 = change initial password at next login (migrations/005)
    role ENUM('admin', 'lecturer', 'student') NOT NULL,
    mfa_secret VARBINARY(255) NULL,          -- AES-256-GCM ciphertext of the TOTP secret (migrations/002)
    mfa_nonce BINARY(12) NULL,
    mfa_tag BINARY(16) NULL,
    student_id VARCHAR(20) NULL UNIQUE,      -- matric ID, e.g. 201310-001053; set only when role='student'
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- The 22 module-presentations (Section 9)
CREATE TABLE courses (
    course_code VARCHAR(10) PRIMARY KEY,     -- e.g. BCS1513
    course_name VARCHAR(100) NOT NULL,
    level TINYINT NOT NULL,                  -- 1 fundamental, 2 moderate, 3 advanced
    credits TINYINT NOT NULL,
    intake CHAR(6) NOT NULL                  -- e.g. 201310
);

-- Which lecturer can access which course (Section 10). Intake comes from courses.
-- (migrations/001: linked by users.id, replacing the earlier lecturer_code string)
CREATE TABLE lecturer_assignments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    lecturer_id INT NOT NULL,
    course_code VARCHAR(10) NOT NULL,
    FOREIGN KEY (course_code) REFERENCES courses(course_code),
    CONSTRAINT fk_assignment_lecturer FOREIGN KEY (lecturer_id) REFERENCES users(id),
    UNIQUE KEY uq_lecturer_course (lecturer_id, course_code)
);

-- Grade records — student_id is a plain matric-ID string, NOT a FK to users
CREATE TABLE grades (
    id INT AUTO_INCREMENT PRIMARY KEY,
    student_id VARCHAR(20) NOT NULL,         -- matric ID; most have no matching users row
    course_code VARCHAR(10) NOT NULL,        -- renamed from course_id (migrations/003); VARCHAR(10) like courses.course_code (004)
    encrypted_grade VARBINARY(255) NOT NULL, -- AES-256-GCM ciphertext of {"grade","mark"} (migrations/002)
    nonce BINARY(12) NOT NULL,
    tag BINARY(16) NOT NULL,
    data_hash CHAR(64) NOT NULL,             -- SHA-256 hex of the canonical plaintext
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_grade_course FOREIGN KEY (course_code) REFERENCES courses(course_code),
    UNIQUE KEY uq_student_course (student_id, course_code)
);

-- Hash-chained audit log — FK to users is fine here, since only logged-in accounts perform loggable actions
CREATE TABLE audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    action VARCHAR(100) NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    entry_hash VARCHAR(255) NOT NULL,
    previous_hash VARCHAR(255) NULL,
    data_hash VARCHAR(255) NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);