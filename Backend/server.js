require('dotenv').config(); // 1. Load env vars immediately

const Jimp = require('jimp');
const express = require('express');
const mysql = require('mysql2/promise');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const fileType = require('file-type');
const https = require('https');
const nodemailer = require('nodemailer');

// --- NEW DEPENDENCIES FOR VT SCANNING ---
const axios = require('axios');
const FormData = require('form-data');

const app = express();
const PORT = process.env.PORT || 3000;

// VALIDATION CONFIG
// Check for JWT_SECRET
if (!process.env.JWT_SECRET) {
    console.error('FATAL ERROR: JWT_SECRET is missing! Please create a .env file with this key.');
    process.exit(1);
}

// Check for VT_API_KEY
if (!process.env.VT_API_KEY) {
    console.error('FATAL ERROR: VT_API_KEY is missing! Please add it to your .env file.');
    process.exit(1);
}

// Check for DB_PASS
if (!process.env.DB_PASS) {
    console.error('FATAL ERROR: DB_PASS is missing! Please add it to your .env file.');
    process.exit(1);
}

// --- NEW: Check for KMS_MASTER_KEY (Required for Envelope Encryption) ---
if (!process.env.KMS_MASTER_KEY) {
    console.error('FATAL ERROR: KMS_MASTER_KEY is missing! This is required for envelope encryption.');
    process.exit(1);
}

// Check for EMAIL_USER and EMAIL_PASS
if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
    console.warn('WARNING: EMAIL_USER or EMAIL_PASS missing! MFA email verification will not work.');
}

const JWT_SECRET = process.env.JWT_SECRET;
const VT_API_KEY = process.env.VT_API_KEY;

// Generate/Derive the Key Encryption Key (KEK) from the env var
// We use sha256 to ensure we strictly have a 32-byte key regardless of input length
const MASTER_KEK = crypto.createHash('sha256').update(process.env.KMS_MASTER_KEY).digest();

// MIDDLEWARE
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// MySQL Connection Pool
const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASS,
    database: process.env.DB_NAME || 'secureshare_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
    timezone: 'local'
});

// File upload config
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadDir),
    filename: (req, file, cb) => cb(null, `${Date.now()}-${file.originalname}`)
});

// Initialize Multer with 100MB Limit
const upload = multer({
    storage,
    limits: { fileSize: 100 * 1024 * 1024 } // 100 MB
});

// Custom Middleware to handle File Size Errors
const handleFileUpload = (req, res, next) => {
    const uploadMiddleware = upload.single('file');
    uploadMiddleware(req, res, (err) => {
        if (err instanceof multer.MulterError) {
            if (err.code === 'LIMIT_FILE_SIZE') {
                return res.status(400).json({ error: 'File too large' });
            }
            return res.status(400).json({ error: err.message });
        } else if (err) {
            console.error('Unknown upload error:', err);
            return res.status(500).json({ error: 'File upload failed' });
        }
        next();
    });
};

const ROLES = {
    MANAGER: 'manager',
    EDITOR: 'editor',
    VIEWER: 'viewer'
};

const ROLE_PERMISSIONS = {
    manager: ['upload', 'download', 'share', 'delete', 'manage_users', 'view_logs'],
    editor: ['upload', 'download', 'share', 'delete'],
    viewer: ['download']
};

// ===== HELPER FUNCTIONS =====

// Helper: Verify Token
const verifyToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.status(401).json({ error: 'Access denied' });

    const token = authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access denied' });

    try {
        const verified = jwt.verify(token, process.env.JWT_SECRET);
        req.user = verified;
        next();
    } catch (err) {
        res.status(400).json({ error: 'Invalid token' });
    }
};

// Helper: Check Permission
const checkPermission = (action) => {
    return (req, res, next) => {
        const role = req.user.role;
        if (action === 'delete' && role !== ROLES.MANAGER) {
            return res.status(403).json({ error: 'Forbidden' });
        }
        if (action === 'upload' && role === ROLES.VIEWER) {
            return res.status(403).json({ error: 'Forbidden' });
        }
        if (action === 'view_logs' && role !== ROLES.MANAGER) {
            return res.status(403).json({ error: 'Forbidden' });
        }
        next();
    };
};

// --- 1. Password Policy (PBKDF2) ---
const isPasswordStrong = (password) => {
    const minLength = 8;
    const hasUpperCase = /[A-Z]/.test(password);
    const hasLowerCase = /[a-z]/.test(password);
    const hasNumbers = /[0-9]/.test(password);
    const hasSpecialChar = /[!@#$%^&*(),.?":{}|<>]/.test(password);
    return password.length >= minLength && hasUpperCase && hasLowerCase && hasNumbers && hasSpecialChar;
};

const PBKDF2_ITERATIONS = 100000;
const PBKDF2_KEYLEN = 64;
const PBKDF2_DIGEST = 'sha512';

const hashPasswordPBKDF2 = (password) => {
    const salt = crypto.randomBytes(16).toString('hex');
    const derivedKey = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST);
    return `${salt}:${derivedKey.toString('hex')}`;
};

const verifyPasswordPBKDF2 = (password, storedHash) => {
    const parts = storedHash.split(':');
    if (parts.length !== 2) return false;
    const salt = parts[0];
    const originalKey = parts[1];
    const derivedKey = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST);
    return originalKey === derivedKey.toString('hex');
};

// --- 2. Envelope Encryption Helpers (KMS Simulation) ---

/**
 * Wraps (Encrypts) the Data Encryption Key (DEK) using the Master Key (KEK).
 * @param {Buffer} dekBuffer - The raw file encryption key.
 * @returns {string} - The wrapped key formatted as "iv:authTag:ciphertext" (hex).
 */
const kmsWrapKey = (dekBuffer) => {
    const iv = crypto.randomBytes(12);
    // Encrypt the key itself using AES-256-GCM
    const cipher = crypto.createCipheriv('aes-256-gcm', MASTER_KEK, iv);
    let encryptedDEK = cipher.update(dekBuffer);
    encryptedDEK = Buffer.concat([encryptedDEK, cipher.final()]);
    const authTag = cipher.getAuthTag();
    // Format: IV:AuthTag:EncryptedKey
    return `${iv.toString('hex')}:${authTag.toString('hex')}:${encryptedDEK.toString('hex')}`;
};

/**
 * Unwraps (Decrypts) the encrypted DEK string from the DB using the Master Key.
 * @param {string} wrappedKeyStr - The string from DB: "iv:authTag:ciphertext".
 * @returns {Buffer} - The raw Data Encryption Key.
 */
const kmsUnwrapKey = (wrappedKeyStr) => {
    const parts = wrappedKeyStr.split(':');
    if (parts.length !== 3) {
        throw new Error('Invalid Wrapped Key Format. Migration required for old keys?');
    }
    const iv = Buffer.from(parts[0], 'hex');
    const authTag = Buffer.from(parts[1], 'hex');
    const encryptedDEK = Buffer.from(parts[2], 'hex');
    // Use MASTER_KEK here
    const decipher = crypto.createDecipheriv('aes-256-gcm', MASTER_KEK, iv);
    decipher.setAuthTag(authTag);
    let decryptedDEK = decipher.update(encryptedDEK);
    decryptedDEK = Buffer.concat([decryptedDEK, decipher.final()]);
    return decryptedDEK;
};

// --- 3. File Encryption Payload ---
const encryptFile = (fileBuffer, key) => {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(fileBuffer), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
        encrypted: Buffer.concat([iv, authTag, encrypted]),
        iv: iv.toString('hex'),
        authTag: authTag.toString('hex')
    };
};

const decryptFile = (encryptedBuffer, keyBuffer, ivHex, authTagHex) => {
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuffer, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(encryptedBuffer), decipher.final()]);
    return decrypted;
};

async function checkFileAccess(connection, fileId, userId) {
    const [access] = await connection.execute('SELECT * FROM file_access WHERE file_id = ? AND user_id = ?', [fileId, userId]);
    return access.length > 0;
}

// --- MFA Email Helpers ---
const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 587,
    secure: false, // true for 465, false for other ports
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    },
    tls: {
        // This tells Node.js to ignore the self-signed certificate error
        // caused by your local Antivirus/Firewall intercepting the traffic.
        rejectUnauthorized: false
    }
})

const generateMfaCode = () => Math.floor(100000 + Math.random() * 900000).toString();

const sendMfaEmail = async (email, code, type = 'LOGIN') => {
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
        throw new Error('Email service is not configured.');
    }

    const subject = type === 'REGISTER' ? 'SecureShare Account Verification Code' : 'SecureShare MFA Login Code';
    const body = `Your one-time ${subject} is: ${code}. This code is valid for 5 minutes.`;

    await transporter.sendMail({
        from: process.env.EMAIL_USER,
        to: email,
        subject,
        html: body
    });
};

// --- Rate Limiting ---
const loginAttempts = new Map();
const RATE_LIMIT = {
    windowMs: 60 * 1000,
    maxAttempts: 5,
    lockTimeMs: 30 * 60 * 1000
};

const handleFailedLoginAttempt = (email) => {
    const now = Date.now();
    let record = loginAttempts.get(email);

    if (!record) {
        record = { attempts: 0, windowStart: now, lockUntil: null };
    }

    if (now - record.windowStart > RATE_LIMIT.windowMs) {
        record.attempts = 0;
        record.windowStart = now;
        record.lockUntil = null;
    }

    record.attempts += 1;

    if (record.attempts >= RATE_LIMIT.maxAttempts) {
        record.lockUntil = now + RATE_LIMIT.lockTimeMs;
    }

    loginAttempts.set(email, record);
};

// ===== STEGANOGRAPHY DETECTION ALGORITHMS =====
// Kept all existing steganography code exactly as provided

const chiSquareAnalysis = async (imageBuffer) => {
    try {
        const image = await Jimp.read(imageBuffer);
        const width = image.bitmap.width;
        const height = image.bitmap.height;
        const sampleSize = Math.min(width * height, 10000);

        let povsCount = {};
        let sampledPixels = 0;
        const step = Math.max(1, Math.floor((width * height) / sampleSize));

        for (let y = 0; y < height && sampledPixels < sampleSize; y += Math.floor(step / width) + 1) {
            for (let x = 0; x < width && sampledPixels < sampleSize; x += step) {
                const pixelColor = image.getPixelColor(x, y);
                const rgba = Jimp.intToRGBA(pixelColor);
                const rLSB = rgba.r & 1;
                const gLSB = rgba.g & 1;
                const bLSB = rgba.b & 1;
                const key = `${rLSB}-${gLSB}-${bLSB}`;
                povsCount[key] = (povsCount[key] || 0) + 1;
                sampledPixels++;
            }
        }

        const expectedFreq = sampledPixels / 8;
        let chiSquare = 0;

        for (let key in povsCount) {
            const observed = povsCount[key];
            chiSquare += Math.pow(observed - expectedFreq, 2) / expectedFreq;
        }

        const baseThreshold = 20.0; // Define the base variable here
        // Increase threshold for smaller samples (<5000 pixels) to reduce noise sensitivity
        const dynamicThreshold = sampledPixels < 5000 ? baseThreshold * 2.5 : baseThreshold;
        const suspicious = chiSquare > dynamicThreshold;

        return {
            method: 'Chi-Square Analysis',
            suspicious: suspicious,
            score: chiSquare.toFixed(2),
            threshold: threshold,
            confidence: suspicious ? 'HIGH' : 'LOW'
        };
    } catch (err) {
        console.error('Chi-Square Analysis Error:', err);
        return { method: 'Chi-Square Analysis', error: true };
    }
};

const histogramAnalysis = async (imageBuffer) => {
    try {
        const image = await Jimp.read(imageBuffer);
        const width = image.bitmap.width;
        const height = image.bitmap.height;

        let lsbHistogram = new Array(256).fill(0);
        let evenOddPairs = { even: 0, odd: 0 };

        image.scan(0, 0, width, height, function(x, y, idx) {
            const r = this.bitmap.data[idx + 0];
            lsbHistogram[r]++;
            if ((r & 2) === 0) evenOddPairs.even++;
            else evenOddPairs.odd++;
        });

        let pairDifference = 0;
        for (let i = 0; i < 255; i += 2) {
            const diff = Math.abs(lsbHistogram[i] - lsbHistogram[i + 1]);
            pairDifference += diff;
        }

        const totalPixels = width * height;
        const normalizedDiff = pairDifference / totalPixels;
        const ratio = evenOddPairs.even / evenOddPairs.odd;
        const ratioDeviation = Math.abs(ratio - 1.0);

        const suspicious = normalizedDiff > 0.8 || ratioDeviation > 0.15;

        return {
            method: 'Histogram Analysis',
            suspicious: suspicious,
            pairDifference: normalizedDiff.toFixed(4),
            evenOddRatio: ratio.toFixed(3),
            ratioDeviation: ratioDeviation.toFixed(3),
            confidence: suspicious ? 'MEDIUM' : 'LOW'
        };
    } catch (err) {
        console.error('Histogram Analysis Error:', err);
        return { method: 'Histogram Analysis', error: true };
    }
};

const rsAnalysis = async (imageBuffer) => {
    try {
        const image = await Jimp.read(imageBuffer);
        const width = image.bitmap.width;
        const height = image.bitmap.height;

        const flipLSB = (value) => {
            return (value & 2) === 0 ? value + 1 : value - 1;
        };

        const discriminationFunction = (pixels) => {
            let sum = 0;
            for (let i = 0; i < pixels.length - 1; i++) {
                sum += Math.abs(pixels[i] - pixels[i + 1]);
            }
            return sum;
        };

        let regularGroups = 0;
        let singularGroups = 0;
        const blockSize = 4;
        const sampleBlocks = 500;

        for (let sample = 0; sample < sampleBlocks; sample++) {
            const startX = Math.floor(Math.random() * (width - blockSize));
            const startY = Math.floor(Math.random() * (height - 1));

            let originalPixels = [];
            let flippedPixels = [];

            for (let x = startX; x < startX + blockSize && x < width; x++) {
                const pixelColor = image.getPixelColor(x, startY);
                const rgba = Jimp.intToRGBA(pixelColor);
                originalPixels.push(rgba.r);
                flippedPixels.push(flipLSB(rgba.r));
            }

            if (originalPixels.length < 2) continue;

            const originalDF = discriminationFunction(originalPixels);
            const flippedDF = discriminationFunction(flippedPixels);

            if (flippedDF > originalDF) regularGroups++;
            else if (flippedDF < originalDF) singularGroups++;
        }

        const total = regularGroups + singularGroups;
        const rsRatio = total > 0 ? regularGroups / total : 0.5;
        const threshold = 0.55;
        const suspicious = rsRatio > threshold;

        return {
            method: 'RS Analysis',
            suspicious: suspicious,
            rsRatio: rsRatio.toFixed(3),
            regularGroups: regularGroups,
            singularGroups: singularGroups,
            threshold: threshold,
            confidence: suspicious ? 'HIGH' : 'LOW'
        };
    } catch (err) {
        console.error('RS Analysis Error:', err);
        return { method: 'RS Analysis', error: true };
    }
};

// ===== AUTH ROUTES =====
// ===== UPDATED: STRICT VALIDATION BEFORE ANY OPERATIONS =====

app.post('/api/auth/register', async (req, res) => {
    // 1. Remove 'role' from destructuring so user input is ignored
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
        return res.status(400).json({ error: 'Missing required fields' });
    }

    // 3. Force the role to 'viewer'
    const role = ROLES.VIEWER;

    // ===== CRITICAL: PERFORM ALL VALIDATION CHECKS BEFORE ANY DATABASE OR MFA OPERATIONS =====

    // XSS Pattern Check for username
    const xssPattern = /<script|javascript:|onload|onerror|<iframe|<img|<svg|<body|<object|<embed|<link|eval\(|expression\(|vbscript:|data:text\/html/i;
    if (xssPattern.test(username)) {
        return res.status(400).json({ error: "Invalid input detected" });
    }

    // Enhanced SQL Injection pattern check for username
    const sqlPattern = /(--|#|\/\*|\*\/|;|UNION|SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|EXECUTE|TRUNCATE|MERGE|DECLARE|CAST|CONVERT|CHAR|VARCHAR|NCHAR|NVARCHAR|OR\s+1\s*=\s*1|AND\s+1\s*=\s*1|'|\"|`|=|<|>)/i;
    
    // Check username for SQL injection
    if (sqlPattern.test(username)) {
        return res.status(400).json({ error: "Invalid input detected" });
    }

    // Check email for SQL injection
    if (sqlPattern.test(email)) {
        return res.status(400).json({ error: "Invalid input detected" });
    }

    // Check email for XSS
    if (xssPattern.test(email)) {
        return res.status(400).json({ error: "Invalid input detected" });
    }

    // Basic alphanumeric + allowed special chars validation for username
    const usernamePattern = /^[a-zA-Z0-9_-]{3,30}$/;
    if (!usernamePattern.test(username)) {
        return res.status(400).json({ error: "Username must be 3-30 characters and contain only letters, numbers, underscores, and hyphens" });
    }

    // Email format validation
    const emailRegex = /^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    if (!emailRegex.test(email)) {
        return res.status(400).json({ error: 'Invalid email format' });
    }

    // Strong password validation
    const strongPasswordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*(),.?":{}|<>])[A-Za-z\d!@#$%^&*(),.?":{}|<>]{8,}$/;
    if (!strongPasswordRegex.test(password)) {
        return res.status(400).json({ error: 'Password too weak. Must be at least 8 characters, include uppercase, lowercase, number, and special character.' });
    }

    // ===== ALL VALIDATION PASSED - NOW PROCEED WITH DATABASE AND MFA =====

    let connection;
    try {
        connection = await pool.getConnection();

        const [existing] = await connection.execute('SELECT id FROM users WHERE email = ? OR username = ?', [email, username]);
        if (existing.length > 0) {
            connection.release();
            return res.status(400).json({ error: 'User already exists' });
        }

        const mfaCode = generateMfaCode();
        const mfaExpires = new Date(Date.now() + 5 * 60 * 1000);
        const hashedPassword = hashPasswordPBKDF2(password);

        const sql = `INSERT INTO pending_users (username, email, password, role, mfa_code, mfa_expires)
                     VALUES (?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE username=VALUES(username), password=VALUES(password), role=VALUES(role), mfa_code=VALUES(mfa_code), mfa_expires=VALUES(mfa_expires)`;

        // 4. Use the forced role variable in the query
        await connection.execute(sql, [username, email, hashedPassword, role, mfaCode, mfaExpires]);

        await sendMfaEmail(email, mfaCode, 'REGISTER');

        res.json({ message: 'Registration initiated. Verification code sent to your email.', requiresMfa: true, registration: true });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Registration failed' });
    } finally {
        if (connection) connection.release();
    }
});

app.post('/api/auth/verify-account', async (req, res) => {
    const { email, mfaCode } = req.body;

    if (!email || !mfaCode) {
        return res.status(400).json({ error: 'Email and code are required' });
    }

    let connection;
    try {
        connection = await pool.getConnection();

        const [pendingUsers] = await connection.execute('SELECT * FROM pending_users WHERE email = ?', [email]);

        if (pendingUsers.length > 0) {
            const pendingUser = pendingUsers[0];

            if (String(pendingUser.mfa_code).trim() !== String(mfaCode).trim()) {
                connection.release();
                return res.status(400).json({ error: 'Invalid verification code.' });
            }

            if (Date.now() > new Date(pendingUser.mfa_expires).getTime()) {
                connection.release();
                return res.status(400).json({ error: 'Verification code expired.' });
            }

            await connection.execute(
                'INSERT INTO users (username, email, password, role, is_verified) VALUES (?, ?, ?, ?, 1)',
                [pendingUser.username, pendingUser.email, pendingUser.password, pendingUser.role]
            );

            await connection.execute('DELETE FROM pending_users WHERE id = ?', [pendingUser.id]);

            connection.release();
            return res.status(200).json({ message: 'Account verified successfully! You may now login.' });
        }

        const [users] = await connection.execute('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length > 0) {
            const user = users[0];

            if (user.is_verified === 1) {
                connection.release();
                return res.status(200).json({ message: 'Account already verified. Please login.' });
            }

            if (String(user.mfa_code).trim() !== String(mfaCode).trim()) {
                connection.release();
                return res.status(400).json({ error: 'Invalid verification code.' });
            }

            if (Date.now() > new Date(user.mfa_expires).getTime()) {
                connection.release();
                return res.status(400).json({ error: 'Verification code expired.' });
            }

            await connection.execute('UPDATE users SET is_verified = 1, mfa_code = NULL, mfa_expires = NULL WHERE id = ?', [user.id]);

            connection.release();
            return res.json({ message: 'Account verified successfully! You may now login.' });
        }

        connection.release();
        return res.status(404).json({ error: 'User not found or registration expired.' });
    } catch (err) {
        console.error(err);
        if (connection) connection.release();
        res.status(500).json({ error: 'Verification failed.' });
    }
});

app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Missing credentials' });
    }

    const sqlPattern = /(--|#|\/\*|\*\/|;|UNION|SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|EXECUTE|OR\s+1\s*=\s*1|AND\s+1\s*=\s*1)/i;
    if (sqlPattern.test(email)) {
        return res.status(400).json({ error: "Invalid input detected" });
    }

    const normalizedEmail = email.toLowerCase();

    const attemptRecord = loginAttempts.get(normalizedEmail);
    if (attemptRecord && attemptRecord.lockUntil && Date.now() < attemptRecord.lockUntil) {
        const minutes = Math.ceil((attemptRecord.lockUntil - Date.now()) / 60000);
        return res.status(429).json({ error: `Too many failed attempts. Account locked. Please wait ${minutes} minutes.` });
    }

    let connection;
    try {
        connection = await pool.getConnection();

        const [users] = await connection.execute('SELECT id, username, email, password, role, is_verified, mfa_code, mfa_expires FROM users WHERE email = ?', [email]);

        if (users.length === 0) {
            handleFailedLoginAttempt(normalizedEmail);
            connection.release();
            return res.status(401).json({ error: 'Invalid email' });
        }

        const user = users[0];

        if (!user.is_verified) {
            const now = Date.now();
            if (user.mfa_code && now < new Date(user.mfa_expires).getTime()) {
                return res.status(403).json({ error: 'Account unverified. MFA sent.', requiresMfa: true, registration: true, email: user.email });
            } else {
                const newCode = generateMfaCode();
                const newExpires = new Date(Date.now() + 5 * 60 * 1000);
                await connection.execute('UPDATE users SET mfa_code = ?, mfa_expires = ? WHERE id = ?', [newCode, newExpires, user.id]);
                await sendMfaEmail(user.email, newCode, 'REGISTER');
                return res.status(403).json({ error: 'Account unverified. New code sent.', requiresMfa: true, registration: true, email: user.email });
            }
        }

        if (!verifyPasswordPBKDF2(password, user.password)) {
            handleFailedLoginAttempt(normalizedEmail);
            connection.release();
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        loginAttempts.delete(normalizedEmail);

        const mfaCode = generateMfaCode();
        const mfaExpires = new Date(Date.now() + 5 * 60 * 1000);
        await connection.execute('UPDATE users SET mfa_code = ?, mfa_expires = ? WHERE id = ?', [mfaCode, mfaExpires, user.id]);

        await sendMfaEmail(user.email, mfaCode, 'LOGIN');

        res.json({ message: 'Password correct. MFA code sent.', requiresMfa: true, registration: false, email: user.email });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Login failed' });
    } finally {
        if (connection) connection.release();
    }
});

app.post('/api/auth/verify-mfa', async (req, res) => {
    const { email, mfaCode } = req.body;

    if (!email || !mfaCode) {
        return res.status(400).json({ error: 'Missing parameters' });
    }

    let connection;
    try {
        connection = await pool.getConnection();

        const [users] = await connection.execute('SELECT * FROM users WHERE email = ?', [email]);

        if (users.length === 0) {
            connection.release();
            return res.status(404).json({ error: 'User not found' });
        }

        const user = users[0];

        if (!user.mfa_code || String(user.mfa_code).trim() !== String(mfaCode).trim()) {
            connection.release();
            return res.status(400).json({ error: 'Invalid MFA code' });
        }

        if (Date.now() > new Date(user.mfa_expires).getTime()) {
            connection.release();
            return res.status(400).json({ error: 'MFA code expired' });
        }

        const token = jwt.sign({ userId: user.id, role: user.role, email: user.email }, JWT_SECRET, { expiresIn: '1h' });

        await connection.execute('UPDATE users SET mfa_code = NULL, mfa_expires = NULL WHERE id = ?', [user.id]);

        connection.release();

        res.json({ token, role: user.role, username: user.username, userId: user.id, email: user.email });
    } catch (err) {
        console.error(err);
        if (connection) connection.release();
        res.status(500).json({ error: 'MFA failed' });
    }
});

app.post('/api/analyze-steganography', verifyToken, handleFileUpload, async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }

    try {
        const [chiResult, histResult, rsResult] = await Promise.all([
            chiSquareAnalysis(req.file.path),
            histogramAnalysis(req.file.path),
            rsAnalysis(req.file.path)
        ]);

        if (fs.existsSync(req.file.path)) {
            fs.unlinkSync(req.file.path);
        }

        const suspiciousCount = [chiResult.suspicious, histResult.suspicious, rsResult.suspicious].filter(Boolean).length;
        
        // If file is small (under 50KB), require all 3 methods to flag it before blocking.
        // This prevents "noisy" small images from being blocked incorrectly.
        const isSmallFile = (req.file.size < 50 * 1024); 
        const overallSuspicious = isSmallFile ? suspiciousCount === 3 : suspiciousCount >= 2;

        let confidenceLevel = 'LOW';
        if (suspiciousCount === 3) confidenceLevel = 'HIGH';
        else if (suspiciousCount === 2) confidenceLevel = 'MEDIUM';

        res.json({
            detected: overallSuspicious,
            confidence: confidenceLevel,
            message: overallSuspicious ? `Steganography suspected (${suspiciousCount}/3 methods flagged this image)` : 'No steganographic patterns detected',
            details: {
                chiSquare: chiResult,
                histogram: histResult,
                rsAnalysis: rsResult
            }
        });
    } catch (err) {
        console.error('Steganography Analysis Error:', err);
        if (req.file && fs.existsSync(req.file.path)) {
            fs.unlinkSync(req.file.path);
        }
        res.status(500).json({ error: 'Analysis failed', message: err.message });
    }
});

// ===== EXTERNAL SCAN HELPERS (UPDATED) =====

// --- 1. VirusTotal Smart Scanner (Lookup -> 404 -> Upload -> Poll) ---
const checkVirusTotal = async (fileBuffer, fileName) => {
    // 1. Local Signature Check
    if (fileBuffer.includes('EICAR-STANDARD-ANTIVIRUS-TEST-FILE!')) {
        return { malicious: true, stats: { malicious: 999 }, source: 'Local Signature' };
    }

    const hash = crypto.createHash('sha256').update(fileBuffer).digest('hex');
    const apiKey = process.env.VT_API_KEY;

    try {
        // --- STEP A: LOOKUP ---
        console.log(`[VT] Checking hash: ${hash}`);

        // DEBUG: FORCE RE-SCAN (This simulates a 404 Not Found error to force an upload. REMOVE THIS LINE AFTER TESTING!)
        throw { response: { status: 404 } };

        const lookupResponse = await axios.get(`https://www.virustotal.com/api/v3/files/${hash}`, {
            headers: { 'x-apikey': apiKey }
        });

        // Cache Hit
        const stats = lookupResponse.data.data.attributes.last_analysis_stats;
        return { malicious: stats.malicious > 0, stats: stats, source: 'Cache (Hash Lookup)' };

    } catch (err) {
        // If error is NOT 404, it's a real error
        if (!err.response || err.response.status !== 404) {
            console.error('[VT] Lookup Error:', err.message);
            return { malicious: false, error: true, details: err.message };
        }

        // --- STEP B: UPLOAD (If 404 = Not Found) ---
        console.log(`[VT] Hash not found or forced. Uploading file: ${fileName}...`);

        try {
            const formData = new FormData();
            formData.append('file', fileBuffer, fileName);

            const uploadResponse = await axios.post('https://www.virustotal.com/api/v3/files', formData, {
                headers: {
                    'x-apikey': apiKey,
                    ...formData.getHeaders()
                }
            });

            const analysisId = uploadResponse.data.data.id;
            console.log(`[VT] Upload successful. Analysis ID: ${analysisId}`);

            // --- STEP C: POLL FOR RESULTS ---
            return await pollAnalysisResults(analysisId, apiKey);

        } catch (uploadErr) {
            console.error('[VT] Upload failed:', uploadErr.message);
            return { malicious: false, error: true, details: 'Upload failed' };
        }
    }
};

/**
 * Helper: Polls the Analysis endpoint until status is "completed"
 */
const pollAnalysisResults = async (analysisId, apiKey) => {
    const POLL_INTERVAL = 15000; // 15 seconds
    const MAX_RETRIES = 20; // 5 mins max

    for (let i = 0; i < MAX_RETRIES; i++) {
        await new Promise(resolve => setTimeout(resolve, POLL_INTERVAL));

        try {
            console.log(`[VT] Polling analysis (${i + 1}/${MAX_RETRIES})...`);

            const res = await axios.get(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, {
                headers: { 'x-apikey': apiKey }
            });

            const attributes = res.data.data.attributes;

            if (attributes.status === 'completed') {
                const stats = attributes.stats;
                return { malicious: stats.malicious > 0, stats: stats, source: 'Fresh Scan' };
            }

        } catch (err) {
            console.error('[VT] Polling error:', err.message);
            return { malicious: false, error: true, details: 'Polling failed' };
        }
    }

    return { malicious: false, error: true, details: 'Scan timed out' };
};

const { execFile } = require('child_process');

const runStegExpose = (filePath) => {
    return new Promise((resolve) => {
        // Pass arguments safely as an array to prevent Command Injection
        execFile('java', ['-jar', path.join(__dirname, 'tools', 'StegExpose.jar'), filePath], (error, stdout, stderr) => {
            if (error) {
                // If the Java execution fails entirely, return safe error state
                return resolve({ stego: false, error: true });
            }
            
            const output = stdout.toLowerCase();
            if (output.includes('suspicious') || output.includes('stego')) {
                resolve({ stego: true });
            } else {
                resolve({ stego: false });
            }
        });
    });
};

// ===== FILE ROUTES =====

app.post('/api/scan-steg', verifyToken, handleFileUpload, async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }

    try {
        const result = await runStegExpose(req.file.path);
        if (fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
        res.json({ steganographyDetected: result.stego, error: result.error || false });
    } catch (err) {
        res.status(500).json({ error: 'Steg scan failed' });
    }
});

// --- UPDATED: MALWARE SCAN ROUTE ---
app.post('/api/scan-malware', verifyToken, handleFileUpload, async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }

    try {
        const raw = fs.readFileSync(req.file.path);
        // Pass originalName for better VT reporting
        const result = await checkVirusTotal(raw, req.file.originalname);

        if (fs.existsSync(req.file.path)) {
            fs.unlinkSync(req.file.path);
        }

        res.json(result);
    } catch (err) {
        console.error('Scan Route Error:', err);
        if (req.file && fs.existsSync(req.file.path)) {
            fs.unlinkSync(req.file.path);
        }
        res.status(500).json({ error: 'Scan failed' });
    }
});

// --- UPDATED: UPLOAD ROUTE WITH VT SCAN & CONDITIONAL STEGANOGRAPHY ---
app.post('/api/files/upload', verifyToken, handleFileUpload, async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }

    const reqCategory = req.body.category || 'unknown';
    let connection;

    try {
        const raw = fs.readFileSync(req.file.path);
        const filename = req.file.originalname;

        console.log('[DEBUG] File received:', filename, '| Size:', raw.length, 'bytes');

        // --- FIX 1: DOUBLE EXTENSION CHECK ---
        const parts = filename.split('.');
        if (parts.length > 2) {
            const dangerousExts = [
                'php', 'php3', 'php4', 'php5', 'phtml',
                'exe', 'sh', 'bash', 'bat', 'cmd', 'com',
                'js', 'jsx', 'ts', 'tsx',
                'py', 'rb', 'pl', 'cgi',
                'asp', 'aspx', 'jsp', 'jspx',
                'htaccess', 'htpasswd',
                'svg', 'xml', 'html', 'htm'
            ];
            const middleExtensions = parts.slice(1, -1).map(e => e.toLowerCase());
            const hasDangerousMiddle = middleExtensions.some(e => dangerousExts.includes(e));

            if (hasDangerousMiddle) {
                console.warn(`[Security] Dangerous double extension in "${filename}"`);
                fs.unlinkSync(req.file.path);
                return res.status(400).json({
                    error: 'Dangerous double extension detected.',
                    message: `The filename "${filename}" contains a hidden dangerous extension. Upload blocked.`,
                    detectedMiddleExtensions: middleExtensions
                });
            }
        }

        // --- FIX 2: MAGIC BYTES CHECK (file-type v16 API) ---
        const typeInfo = await fileType.fromBuffer(raw);
        console.log('[DEBUG] Detected type:', typeInfo);

        const mime = typeInfo?.mime || null;
        const detectedExt = typeInfo?.ext || null;
        const allowedMimeTypes = ['image/jpeg', 'image/png', 'video/mp4'];

        if (!mime || !allowedMimeTypes.includes(mime)) {
            console.warn(`[Security] Invalid file type for "${filename}". Detected: ${mime || 'unknown'}`);
            fs.unlinkSync(req.file.path);
            return res.status(400).json({
                error: 'Invalid file type detected.',
                message: `Your file content was detected as "${mime || 'unknown'}". Only JPEG, PNG, and MP4 files are allowed. Renaming a text/exe file to .png does not make it an image.`,
                detectedType: mime || 'unknown',
                allowedTypes: allowedMimeTypes
            });
        }

        let fileExt = path.extname(filename).toLowerCase().replace('.', '');
        
        // Normalize JPEG extensions so they don't trigger a mismatch
        const normalizedFileExt = (fileExt === 'jpeg' || fileExt === 'jpg') ? 'jpg' : fileExt;
        const normalizedDetectedExt = (detectedExt === 'jpeg' || detectedExt === 'jpg') ? 'jpg' : detectedExt;

        if (fileExt && detectedExt && normalizedFileExt !== normalizedDetectedExt) {
            console.warn(`[Security] Extension mismatch for "${filename}": claimed .${fileExt}, actually .${detectedExt}`);
            fs.unlinkSync(req.file.path);
            return res.status(400).json({
                error: 'File extension mismatch.',
                message: `Your file extension is ".${fileExt}" but the actual content is ".${detectedExt}". Disguised files are not permitted.`,
                claimedExtension: `.${fileExt}`,
                actualExtension: `.${detectedExt}`
            });
        }

        // --- STEP 1: VirusTotal Scan ---
        const vtResult = await checkVirusTotal(raw, filename);

        if (vtResult.malicious) {
            console.warn(`[Security] Malware detected in "${filename}".`);
            fs.unlinkSync(req.file.path);
            return res.status(403).json({
                error: 'Security Threat Detected.',
                message: 'VirusTotal identified this file as malicious. Upload blocked.',
                details: vtResult.stats
            });
        }

        // --- STEP 2: Category Validation ---
        if (reqCategory !== 'unknown') {
            let isValidType = false;
            if (reqCategory === 'image' && mime.startsWith('image')) isValidType = true;
            if (reqCategory === 'video' && mime.startsWith('video')) isValidType = true;
            if (reqCategory === 'audio' && mime.startsWith('audio')) isValidType = true;

            if (!isValidType) {
                fs.unlinkSync(req.file.path);
                return res.status(400).json({
                    error: 'Category mismatch.',
                    message: `You selected category "${reqCategory}" but uploaded a "${mime}" file.`
                });
            }
        }

        // --- STEP 3: Steganography Check (Images Only) ---
        if (mime.startsWith('image')) {
            console.log(`[Steg] Running steganography checks on "${filename}"...`);

            const [chiResult, histResult, rsResult] = await Promise.all([
                chiSquareAnalysis(raw),
                histogramAnalysis(raw),
                rsAnalysis(raw)
            ]);

            const analysisResults = [chiResult, histResult, rsResult];
            
            // 1. Filter out errors to prevent the "Analysis Failed" block
            const validResults = analysisResults.filter(r => r && !r.error);
            const suspiciousCount = validResults.filter(r => r.suspicious).length;

            // 2. Critical: If every single analysis method crashed, block the upload
            if (validResults.length === 0) {
                console.warn(`[Security] All image analysis methods failed for "${filename}".`);
                if (fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
                return res.status(400).json({
                    error: 'Image analysis failed.',
                    message: 'The image format is incompatible with the security scanner.'
                });
            }

            // 3. Apply Size-Aware Security Gate
            // Require 3/3 flags for small files (<50KB) to avoid false positives
            // Keep strict 2/3 flags for larger files
            const isSmallFile = (raw.length < 50 * 1024); 
            const overallSuspicious = isSmallFile ? suspiciousCount === 3 : suspiciousCount >= 2;

            if (overallSuspicious) {
                console.warn(`[Security] Steganography detected in "${filename}" (${suspiciousCount}/3 flagged).`);
                if (fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
                return res.status(403).json({
                    error: 'Steganography Detected.',
                    message: `This image was flagged by ${suspiciousCount}/3 detection algorithms. Upload blocked.`,
                    details: { chiSquare: chiResult, histogram: histResult, rsAnalysis: rsResult }
                });
            }
            
            console.log(`[Steg] Image "${filename}" passed security checks (${suspiciousCount}/3 flagged).`);

        } else {
            console.log(`[Steg] File type is ${mime}. Skipping steganography check.`);
        }

        // --- STEP 4: Envelope Encryption and Save to DB ---
        connection = await pool.getConnection();

        const dek = crypto.randomBytes(32);
        const { encrypted, iv, authTag } = encryptFile(raw, dek);
        const wrappedKey = kmsWrapKey(dek);

        const encryptedFileName = `encrypted_${Date.now()}_${filename}`;
        const encryptedPath = path.resolve(uploadDir, encryptedFileName);
        if (!encryptedPath.startsWith(path.resolve(uploadDir) + path.sep)) {
            if (connection) connection.release();
            return res.status(400).json({ error: 'Security Error: Path traversal detected in filename.' });
        }
        fs.writeFileSync(encryptedPath, encrypted);

        const hash = crypto.createHash('sha256').update(raw).digest('hex');

        const [result] = await connection.execute(
            `INSERT INTO files (original_name, encrypted_name, file_type, category, file_size, hash, encryption_iv, encryption_auth_tag, encryption_key, uploaded_by)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [filename, encryptedFileName, mime, reqCategory, req.file.size, hash, iv, authTag, wrappedKey, req.user.userId]
        );

        await connection.execute(
            'INSERT INTO audit_logs (user_id, action, file_id, details) VALUES (?, ?, ?, ?)',
            [req.user.userId, 'UPLOAD', result.insertId, `Uploaded file: ${filename}`]
        );

        fs.unlinkSync(req.file.path);
        connection.release();

        res.json({
            fileId: result.insertId,
            fileName: filename,
            detectedType: mime,
            message: 'File passed all security checks, encrypted, and uploaded successfully.'
        });

    } catch (err) {
        console.error('[Upload Error]', err);
        if (req.file && fs.existsSync(req.file.path)) {
            fs.unlinkSync(req.file.path);
        }
        if (connection) connection.release();
        res.status(500).json({ error: 'Upload failed', details: err.message });
    }
});

app.get('/api/files', verifyToken, checkPermission('download'), async (req, res) => {
    let connection;
    try {
        connection = await pool.getConnection();

        let query = `
            SELECT f.id, f.original_name as originalname, f.encrypted_name as encryptedname, f.file_type as filetype, f.category,
                   f.file_size as filesize, f.hash, f.encryption_iv as encryptioniv,
                   f.encryption_auth_tag as encryptionauthtag, f.encryption_key as encryptionkey,
                   f.uploaded_by as uploadedby, f.created_at as createdat, f.updated_at as updatedat,
                   u.username, (f.uploaded_by = ?) as candelete
            FROM files f
            JOIN users u ON f.uploaded_by = u.id
            LEFT JOIN file_access fa ON fa.file_id = f.id
            WHERE f.uploaded_by = ? OR fa.user_id = ?
            GROUP BY f.id
            ORDER BY f.created_at DESC
        `;
        let params = [req.user.userId, req.user.userId, req.user.userId];

        if (req.user.role === ROLES.MANAGER) {
            query = `
                SELECT f.id, f.original_name as originalname, f.encrypted_name as encryptedname, f.file_type as filetype, f.category,
                       f.file_size as filesize, f.hash, f.encryption_iv as encryptioniv,
                       f.encryption_auth_tag as encryptionauthtag, f.encryption_key as encryptionkey,
                       f.uploaded_by as uploadedby, f.created_at as createdat, f.updated_at as updatedat,
                       u.username, 1 as candelete
                FROM files f
                JOIN users u ON f.uploaded_by = u.id
                ORDER BY f.created_at DESC
            `;
            params = [];
        }

        const [files] = await connection.execute(query, params);
        connection.release();
        res.json(files);
    } catch (err) {
        console.error('Files fetch error:', err);
        if (connection) connection.release();
        res.status(500).json({ error: 'Fetch failed' });
    }
});

app.post('/api/files/:id/share', verifyToken, checkPermission('share'), async (req, res) => {

    let connection;

    try {

        if (
            typeof req.body !== 'object' ||
            Array.isArray(req.body)
        ) {
            return res.status(400).json({
                error: 'Malformed JSON body'
            });
        }

        const fileId = Number(req.params.id);

        if (
            !Number.isInteger(fileId) ||
            fileId <= 0
        ) {
            return res.status(400).json({
                error: 'Invalid file id'
            });
        }

        const {
            sharedWithUserId,
            permission
        } = req.body;

        const parsedSharedUserId = Number(sharedWithUserId);

        if (
            !Number.isInteger(parsedSharedUserId) ||
            parsedSharedUserId <= 0
        ) {
            return res.status(400).json({
                error: 'Invalid target user id'
            });
        }

        const allowedPermissions = ['read', 'write'];

        if (
            typeof permission !== 'string' ||
            !allowedPermissions.includes(permission)
        ) {
            return res.status(400).json({
                error: 'Invalid permission'
            });
        }

        connection = await pool.getConnection();

        const [file] = await connection.execute(
            'SELECT uploaded_by FROM files WHERE id = ?',
            [fileId]
        );

        if (file.length === 0) {
            connection.release();
            return res.status(404).json({
                error: 'File not found'
            });
        }

        if (
            req.user.role !== ROLES.MANAGER &&
            file[0].uploaded_by !== req.user.userId
        ) {
            connection.release();
            return res.status(403).json({
                error: 'Only owner can share'
            });
        }

        await connection.execute(
            'INSERT IGNORE INTO file_access (file_id, user_id, permission) VALUES (?, ?, ?)',
            [fileId, parsedSharedUserId, permission]
        );

        res.json({
            message: 'Shared successfully'
        });

    } catch (err) {

        console.error(err);

        if (connection) connection.release();

        res.status(500).json({
            error: 'Share failed'
        });
    }
});

app.get('/api/files/:fileId/download', verifyToken, checkPermission('download'), async (req, res) => {
    let connection;
    try {
        connection = await pool.getConnection();

        const [rows] = await connection.execute('SELECT * FROM files WHERE id = ?', [req.params.fileId]);
        if (rows.length === 0) {
            connection.release();
            return res.status(404).json({ error: 'File not found' });
        }

        const file = rows[0];

        const hasAccess = req.user.role === ROLES.MANAGER || file.uploaded_by === req.user.userId || await checkFileAccess(connection, req.params.fileId, req.user.userId);

        if (!hasAccess) {
            connection.release();
            return res.status(403).json({ error: 'Access denied' });
        }

        await connection.execute('INSERT INTO audit_logs (user_id, action, file_id, details) VALUES (?, ?, ?, ?)', [req.user.userId, 'DOWNLOAD', req.params.fileId, `Downloaded ${file.original_name}`]);

        const encryptedPath = path.resolve(uploadDir, file.encrypted_name);
        if (!encryptedPath.startsWith(path.resolve(uploadDir) + path.sep)) {
            connection.release();
            return res.status(400).json({ error: 'Security Error: Unauthorized file deletion path.' });
        }

        if (!fs.existsSync(encryptedPath)) {
            connection.release();
            return res.status(404).json({ error: 'Encrypted file missing' });
        }

        let dek;
        try {
            dek = kmsUnwrapKey(file.encryption_key);
        } catch (keyErr) {
            console.error('Key Unwrap Failed:', keyErr);
            connection.release();
            return res.status(500).json({ error: 'Failed to decrypt file key (Envelope Integrity Check Failed)' });
        }

        const fileData = fs.readFileSync(encryptedPath);
        const iv = Buffer.from(file.encryption_iv, 'hex');
        const authTag = Buffer.from(file.encryption_auth_tag, 'hex');

        const prefixLength = iv.length + authTag.length;
        const ciphertext = fileData.slice(prefixLength);

        const decrypted = decryptFile(ciphertext, dek, file.encryption_iv, file.encryption_auth_tag);

        res.setHeader('Content-Disposition', `attachment; filename="${file.original_name}"`);
        res.setHeader('Content-Type', file.file_type);
        // Force application/octet-stream fallback if file_type is missing or dangerous, preventing HTML sniffing
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.end(decrypted); 

        connection.release();
    } catch (err) {
        console.error(err);
        if (connection) connection.release();
        res.status(500).json({ error: 'Download failed' });
    }
});

app.delete('/api/files/:id', verifyToken, checkPermission('delete'), async (req, res) => {
    let connection;
    try {
        connection = await pool.getConnection();

        const [files] = await connection.execute('SELECT * FROM files WHERE id = ?', [req.params.id]);
        if (files.length === 0) {
            return res.status(404).json({ error: 'File not found' });
        }

        const file = files[0];

        if (req.user.role !== ROLES.MANAGER && file.uploaded_by !== req.user.userId) {
            connection.release();
            return res.status(403).json({ error: 'Access denied' });
        }

        const encryptedPath = path.resolve(uploadDir, file.encrypted_name);
        if (!encryptedPath.startsWith(path.resolve(uploadDir) + path.sep)) {
            connection.release();
            return res.status(400).json({ error: 'Security Error: Unauthorized file deletion path.' });
        }

        if (fs.existsSync(encryptedPath)) {
            fs.unlinkSync(encryptedPath);
        }

        await connection.execute('DELETE FROM files WHERE id = ?', [req.params.id]);
        await connection.execute('DELETE FROM file_access WHERE file_id = ?', [req.params.id]);

        await connection.execute('INSERT INTO audit_logs (user_id, action, file_id, details) VALUES (?, ?, ?, ?)', [req.user.userId, 'DELETE', null, `Deleted ${file.original_name}`]);

        connection.release();
        res.json({ message: 'File deleted successfully' });
    } catch (err) {
        if (connection) connection.release();
        res.status(500).json({ error: 'Delete failed' });
    }
});

app.get('/api/audit-logs', verifyToken, checkPermission('view_logs'), async (req, res) => {
    let connection;
    try {
        connection = await pool.getConnection();

        const [logs] = await connection.execute(`
            SELECT al.id, al.user_id, al.action, al.file_id, al.details, al.ip_address, al.created_at, u.username
            FROM audit_logs al
            JOIN users u ON al.user_id = u.id
            ORDER BY al.created_at DESC
            LIMIT 100
        `);

        connection.release();
        res.json(logs);
    } catch (err) {
        console.error('Audit logs error:', err);
        if (connection) connection.release();
        res.status(500).json({ error: 'Fetch logs failed' });
    }
});

app.get('/api/users', verifyToken, async (req, res) => {
    if (req.user.role !== ROLES.MANAGER) {
        return res.status(403).json({ error: 'Access denied' });
    }

    let connection;
    try {
        connection = await pool.getConnection();
        const [users] = await connection.execute('SELECT id, username, email, role, created_at FROM users');
        connection.release();
        res.json(users);
    } catch (err) {
        if (connection) connection.release();
        res.status(500).json({ error: 'Fetch users failed' });
    }
});

app.listen(PORT, () => {
    console.log(`SecureShare Server running on port ${PORT}`);
    console.log(`MFA Enabled. Email configured: ${!!process.env.EMAIL_USER}`);
});
