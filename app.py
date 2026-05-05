import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

app = Flask(__name__)
app.secret_key = 'your_super_secret_key_here'  # Required to secure user sessions

# ==========================================
# 1. ENCRYPTION SETUP (Cryptography/Fernet)
# ==========================================
KEY_FILE = 'encryption.key'
# Generate a secret key if it doesn't exist
if not os.path.exists(KEY_FILE):
    with open(KEY_FILE, 'wb') as f:
        f.write(Fernet.generate_key())

# Load the key to encrypt and decrypt data
with open(KEY_FILE, 'rb') as f:
    key = f.read()

cipher_suite = Fernet(key)

def encrypt_data(data):
    return cipher_suite.encrypt(data.encode('utf-8')).decode('utf-8')

def decrypt_data(encrypted_data):
    return cipher_suite.decrypt(encrypted_data.encode('utf-8')).decode('utf-8')

# ==========================================
# 2. DATABASE SETUP (SQLite)
# ==========================================
def get_db_connection():
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row  # Returns rows as dictionaries
    return conn

def init_db():
    conn = get_db_connection()
    # Create Users table
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    ''')
    # Create Grades table (Stores grades in encrypted format)
    conn.execute('''
        CREATE TABLE IF NOT EXISTS grades (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            subject TEXT NOT NULL,
            encrypted_grade TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    
    # Setup a default Admin account for the project (Username: admin, Password: admin123)
    cursor = conn.execute("SELECT * FROM users WHERE role = 'admin'")
    if cursor.fetchone() is None:
        hashed_pw = generate_password_hash("admin123")
        conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                     ("admin", hashed_pw, "admin"))
        
    conn.commit()
    conn.close()

# Initialize the database every time the app starts
init_db()

# ==========================================
# 3. ROUTES & AUTHENTICATION (Werkzeug)
# ==========================================
@app.route('/')
def home():
    # Redirect users based on login status and role
    if 'user_id' in session:
        if session.get('role') == 'admin':
            return redirect(url_for('admin'))
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # SECURITY: Hash the password before storing it!
        hashed_password = generate_password_hash(password)
        
        conn = get_db_connection()
        try:
            # New users are 'student' by default
            conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, 'student')", 
                         (username, hashed_password))
            conn.commit()
            flash("Registration successful! Please login.")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Username already exists. Please choose a different one.")
        finally:
            conn.close()
            
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        
        # SECURITY: Compare hashed password with user input
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            return redirect(url_for('home'))
        else:
            flash("Invalid username or password.")
            
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ==========================================
# 4. ROLE-BASED ACCESS CONTROL & DASHBOARDS
# ==========================================
@app.route('/dashboard')
def dashboard():
    # RBAC: Protect route. Only logged-in students can view this.
    if 'user_id' not in session or session.get('role') != 'student':
        flash("Access denied. This page is for students only.")
        return redirect(url_for('login'))
        
    conn = get_db_connection()
    # Fetch the logged-in student's encrypted grades
    encrypted_grades = conn.execute("SELECT subject, encrypted_grade FROM grades WHERE user_id = ?", 
                                    (session['user_id'],)).fetchall()
    conn.close()
    
    # SECURITY: Decrypt the grades before showing them on the page
    decrypted_grades = []
    for grade in encrypted_grades:
        decrypted_val = decrypt_data(grade['encrypted_grade'])
        decrypted_grades.append({'subject': grade['subject'], 'grade': decrypted_val})
        
    return render_template('dashboard.html', grades=decrypted_grades)

@app.route('/admin', methods=['GET', 'POST'])
def admin():
    # RBAC: Protect route. Only logged-in admins can view this.
    if 'user_id' not in session or session.get('role') != 'admin':
        flash("Access denied. Admins only.")
        return redirect(url_for('home'))
        
    conn = get_db_connection()
    
    if request.method == 'POST':
        student_id = request.form['student_id']
        subject = request.form['subject']
        grade = request.form['grade']
        
        # SECURITY: Encrypt the grade before putting it in the database
        encrypted_grade = encrypt_data(grade)
        
        conn.execute("INSERT INTO grades (user_id, subject, encrypted_grade) VALUES (?, ?, ?)", 
                     (student_id, subject, encrypted_grade))
        conn.commit()
        flash("Grade added successfully!")
        
    # Fetch all students to display in the dropdown
    students = conn.execute("SELECT id, username FROM users WHERE role = 'student'").fetchall()
    
    # Fetch all grades to display to the admin
    all_grades_query = """
        SELECT u.username, g.subject, g.encrypted_grade 
        FROM grades g
        JOIN users u ON g.user_id = u.id
    """
    all_encrypted_grades = conn.execute(all_grades_query).fetchall()
    conn.close()
    
    # Decrypt all grades for admin visibility
    all_grades = []
    for g in all_encrypted_grades:
        all_grades.append({
            'username': g['username'],
            'subject': g['subject'],
            'grade': decrypt_data(g['encrypted_grade'])
        })
        
    return render_template('admin.html', students=students, grades=all_grades)

if __name__ == '__main__':
    app.run(debug=True)