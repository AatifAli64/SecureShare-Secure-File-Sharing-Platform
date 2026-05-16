# SecureShare - VT Edition

## Description
SecureShare is a robust and secure file-sharing application featuring advanced security mechanisms, Role-Based Access Control (RBAC), Envelope Encryption, and real-time malware analysis using VirusTotal and Steganography Detection algorithms.

## Security Features Implemented
* **Multi-Factor Authentication (MFA):** Email-based OTP verification for login and registration.
* **Password Security:** Strong password policies and PBKDF2 key derivation function (SHA-512) for secure hashing.
* **Data Encryption:** Envelope Encryption simulating a KMS for encrypting files at rest with unique Data Encryption Keys (DEK) wrapped by a Master Key (KEK).
* **Malware Analysis:** Integration with VirusTotal API to scan all uploaded files for known malware signatures and threats.
* **Steganography Detection:** Deep image analysis using Chi-Square, Histogram Analysis, and RS Analysis to detect hidden payloads.
* **Role-Based Access Control (RBAC):** Strict permission segregation among Manager, Editor, and Viewer roles with Zero-Trust role forcing.
* **Input Validation & Sanitization:** Strict regex protection against SQL Injection and Cross-Site Scripting (XSS) patterns, plus true MIME type verification via magic bytes.
* **Rate Limiting & Account Lockout:** Protection against brute-force credential stuffing attacks during the login process.
* **Authentication & Authorization:** Secure, stateless JWT (JSON Web Token) implementation for managing user sessions.
* **Security Headers:** Helmet.js integration to secure Express apps by setting various HTTP headers.

## Dependencies
The backend is built with Node.js and relies on the following primary packages:
* `express` - Web server framework
* `mysql2` - Promise-based MySQL client
* `crypto` - Native Node.js cryptography and PBKDF2 hashing
* `jsonwebtoken` - Stateless session token management
* `multer` - File upload handling and memory stream limits
* `file-type` - Magic byte verification for secure file uploads
* `nodemailer` - Email transport for MFA
* `jimp` - Image processing for steganography detection
* `axios` & `form-data` - HTTP clients for VirusTotal integration
* `helmet` - Security headers
* `dotenv` - Environment variable management

## Environment Variables
Create a `.env` file in the `Backend` directory with the following variables:
```env
# Application Secrets
JWT_SECRET="your_secure_jwt_secret_here"
VT_API_KEY="your_virustotal_api_key_here"
KMS_MASTER_KEY="your_kms_master_key_for_envelope_encryption"

# Database Configuration
DB_HOST="localhost"
DB_USER="root"
DB_PASS="your_mysql_database_password"
DB_NAME="secureshare_db"

# MFA Email Configuration
EMAIL_USER="your_email@gmail.com"
EMAIL_PASS="your_app_password"
```

## Setup Instructions
1.  Ensure you have **Node.js** and **MySQL** installed on your system.
2.  Open your terminal and navigate to the `Backend` directory of the project.
3.  Install the required dependencies:
    ```bash
    npm install
    ```
4.  Set up the MySQL database by importing the provided `secureshare_database.sql` script into your local MySQL server.
5.  Create and configure the `.env` file in the `Backend` directory as detailed above.

## How to Run Project
1.  Ensure your MySQL server is running and the database is properly set up.
2.  In the terminal, navigate to the `Backend` directory.
3.  Start the Node.js server by running:
    ```bash
    node server.js
    ```
    *(Alternatively, use `npm start` or `npm run dev` if nodemon is installed).*
4.  Once the server states `SecureShare Server running on port 3000`, open a web browser and navigate to:
    ```text
    http://localhost:3000
    ```
