# Secure Student Management System 🛡️🎓

A secure web-based application built with **Python (Flask)** and **SQLite**, designed to manage student grades while implementing core cybersecurity principles.

## 🎯 Project Objectives & Security Features
This project was developed to demonstrate practical implementation of application security, focusing on three main pillars:

1. **Authentication & Password Hashing:** 
   - User passwords are not stored as plain text. We use `Werkzeug.security` to hash passwords securely before saving them to the database.
   
2. **Role-Based Access Control (RBAC):**
   - The system defines specific roles (`admin` and `student`). 
   - Students can only view their own grades. Admins have a dedicated dashboard to assign grades. Unauthorized access attempts are actively blocked and redirected.

3. **Data Encryption (Cryptography):**
   - Sensitive data (Student Grades) are encrypted before being stored in the database using the `cryptography.fernet` library (AES algorithm).
   - The grades are decrypted dynamically only when an authorized user requests to view them.

## 🛠️ Tech Stack
- **Backend:** Python, Flask
- **Database:** SQLite
- **Security:** Werkzeug (Hashing), Cryptography/Fernet (Encryption)
- **Frontend:** HTML, CSS

## 🚀 How to Run
1. Install required libraries: `pip install flask werkzeug cryptography`
2. Run the server: `python app.py`
