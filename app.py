from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import sqlite3
import boto3
from botocore.exceptions import ClientError
import os
from datetime import datetime
from functools import wraps
import uuid

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'your-secret-key-here')

# AWS S3 Configuration
# # AWS S3 Configuration
import os

AWS_ACCESS_KEY = os.getenv("AWS_ACCESS_KEY")
AWS_SECRET_KEY = os.getenv("AWS_SECRET_KEY")
AWS_BUCKET_NAME = os.getenv("AWS_BUCKET_NAME")
AWS_REGION = os.getenv("AWS_REGION")

# Initialize S3 client
s3_client = boto3.client(
    's3',
    aws_access_key_id=AWS_ACCESS_KEY,
    aws_secret_access_key=AWS_SECRET_KEY,
    region_name=AWS_REGION
)

ALLOWED_EXTENSIONS = {'pdf', 'docx', 'doc', 'png', 'jpg', 'jpeg', 'gif'}

# Database initialization
def init_db():
    conn = sqlite3.connect('dms.db')
    c = conn.cursor()
    
    # Users table
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT UNIQUE NOT NULL,
                  email TEXT UNIQUE NOT NULL,
                  password TEXT NOT NULL,
                  is_admin INTEGER DEFAULT 0,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    # Documents table
    c.execute('''CREATE TABLE IF NOT EXISTS documents
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER NOT NULL,
                  file_name TEXT NOT NULL,
                  original_name TEXT NOT NULL,
                  s3_key TEXT NOT NULL,
                  s3_url TEXT NOT NULL,
                  file_size INTEGER,
                  file_type TEXT,
                  uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  FOREIGN KEY (user_id) REFERENCES users (id))''')
    
    # Create default admin user (username: admin, password: admin123)
    admin_hash = generate_password_hash('admin123')
    try:
        c.execute("INSERT INTO users (username, email, password, is_admin) VALUES (?, ?, ?, ?)",
                  ('admin', 'admin@dms.com', admin_hash, 1))
    except sqlite3.IntegrityError:
        pass
    
    conn.commit()
    conn.close()

# Login required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Login required'}), 401
        return f(*args, **kwargs)
    return decorated_function

# Admin required decorator
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Login required'}), 401
        
        conn = sqlite3.connect('dms.db')
        c = conn.cursor()
        c.execute("SELECT is_admin FROM users WHERE id = ?", (session['user_id'],))
        user = c.fetchone()
        conn.close()
        
        if not user or user[0] != 1:
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated_function

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# Routes
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    
    if not username or not email or not password:
        return jsonify({'error': 'All fields are required'}), 400
    
    hashed_password = generate_password_hash(password)
    
    try:
        conn = sqlite3.connect('dms.db')
        c = conn.cursor()
        c.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                  (username, email, hashed_password))
        conn.commit()
        conn.close()
        return jsonify({'message': 'Registration successful'}), 201
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Username or email already exists'}), 400

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    conn = sqlite3.connect('dms.db')
    c = conn.cursor()
    c.execute("SELECT id, password, is_admin FROM users WHERE username = ?", (username,))
    user = c.fetchone()
    conn.close()
    
    if user and check_password_hash(user[1], password):
        session['user_id'] = user[0]
        session['username'] = username
        session['is_admin'] = user[2]
        return jsonify({'message': 'Login successful', 'is_admin': user[2]}), 200
    
    return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/admin')
@admin_required
def admin_panel():
    return render_template('admin.html')

@app.route('/upload', methods=['POST'])
def upload_file():
    print('=======+++++++++++++++++=========')
    print(request.files, '========')

    # 1️⃣ Check file existence
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['file']

    # 2️⃣ Check file name
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400

    # 3️⃣ Validate file type
    if not allowed_file(file.filename):
        return jsonify({'error': 'File type not allowed'}), 400

    try:
        # 4️⃣ Generate safe unique filename
        original_name = secure_filename(file.filename)
        file_ext = original_name.rsplit('.', 1)[1].lower()
        unique_filename = f"{uuid.uuid4()}.{file_ext}"
        s3_key = f"documents/{session.get('user_id', 'guest')}/{unique_filename}"

        # 5️⃣ Upload to AWS S3
        s3_client.upload_fileobj(
            file,
            AWS_BUCKET_NAME,
            s3_key,
            ExtraArgs={'ContentType': file.content_type}
        )

        # 6️⃣ Generate File URL
        s3_url = f"https://{AWS_BUCKET_NAME}.s3.{AWS_REGION}.amazonaws.com/{s3_key}"

        # 7️⃣ Save to DB
        conn = sqlite3.connect('dms.db')
        c = conn.cursor()
        c.execute("""INSERT INTO documents 
                     (user_id, file_name, original_name, s3_key, s3_url, file_size, file_type)
                     VALUES (?, ?, ?, ?, ?, ?, ?)""",
                  (session.get('user_id', 0), unique_filename, original_name,
                   s3_key, s3_url, request.content_length, file_ext))
        conn.commit()
        conn.close()

        print(f"✅ Uploaded Successfully → {s3_url}")
        return jsonify({'message': 'File uploaded successfully', 'url': s3_url}), 201

    except Exception as e:
        print('⚠️ Upload error:', e)
        return jsonify({'error': str(e)}), 500
@app.route('/documents', methods=['GET'])
@login_required
def get_documents():
    conn = sqlite3.connect('dms.db')
    c = conn.cursor()
    c.execute("""SELECT id, file_name, original_name, s3_url, file_size, 
                 file_type, uploaded_at FROM documents WHERE user_id = ?
                 ORDER BY uploaded_at DESC""", (session['user_id'],))
    documents = c.fetchall()
    conn.close()
    
    docs_list = []
    for doc in documents:
        docs_list.append({
            'id': doc[0],
            'file_name': doc[1],
            'original_name': doc[2],
            's3_url': doc[3],
            'file_size': doc[4],
            'file_type': doc[5],
            'uploaded_at': doc[6]
        })
    print('=====================',docs_list)
    return jsonify(docs_list), 200

@app.route('/update/<int:doc_id>', methods=['PUT'])
@login_required
def update_document(doc_id):
    data = request.get_json()
    new_name = data.get('new_name')
    
    if not new_name:
        return jsonify({'error': 'New name required'}), 400
    
    conn = sqlite3.connect('dms.db')
    c = conn.cursor()
    c.execute("SELECT user_id FROM documents WHERE id = ?", (doc_id,))
    doc = c.fetchone()
    
    if not doc:
        conn.close()
        return jsonify({'error': 'Document not found'}), 404
    
    if doc[0] != session['user_id']:
        conn.close()
        return jsonify({'error': 'Unauthorized'}), 403
    
    c.execute("UPDATE documents SET original_name = ? WHERE id = ?", (new_name, doc_id))
    conn.commit()
    conn.close()
    
    return jsonify({'message': 'Document renamed successfully'}), 200

@app.route('/delete/<int:doc_id>', methods=['DELETE'])
@login_required
def delete_document(doc_id):
    conn = sqlite3.connect('dms.db')
    c = conn.cursor()
    c.execute("SELECT user_id, s3_key FROM documents WHERE id = ?", (doc_id,))
    doc = c.fetchone()
    
    if not doc:
        conn.close()
        return jsonify({'error': 'Document not found'}), 404
    
    if doc[0] != session['user_id'] and session.get('is_admin') != 1:
        conn.close()
        return jsonify({'error': 'Unauthorized'}), 403
    
    try:
        # Delete from S3
        s3_client.delete_object(Bucket=AWS_BUCKET_NAME, Key=doc[1])
        
        # Delete from database
        c.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
        conn.commit()
        conn.close()
        
        return jsonify({'message': 'Document deleted successfully'}), 200
    except Exception as e:
        conn.close()
        return jsonify({'error': str(e)}), 500

@app.route('/admin/users', methods=['GET'])
@admin_required
def get_all_users():
    conn = sqlite3.connect('dms.db')
    c = conn.cursor()
    c.execute("""SELECT u.id, u.username, u.email, u.created_at, COUNT(d.id) as doc_count
                 FROM users u LEFT JOIN documents d ON u.id = d.user_id
                 WHERE u.is_admin = 0
                 GROUP BY u.id ORDER BY u.created_at DESC""")
    users = c.fetchall()
    conn.close()
    
    users_list = []
    for user in users:
        users_list.append({
            'id': user[0],
            'username': user[1],
            'email': user[2],
            'created_at': user[3],
            'doc_count': user[4]
        })
    
    return jsonify(users_list), 200

@app.route('/admin/documents', methods=['GET'])
@admin_required
def get_all_documents():
    conn = sqlite3.connect('dms.db')
    c = conn.cursor()
    c.execute("""SELECT d.id, d.file_name, d.original_name, d.s3_url, d.file_size,
                 d.file_type, d.uploaded_at, u.username
                 FROM documents d JOIN users u ON d.user_id = u.id
                 ORDER BY d.uploaded_at DESC""")
    documents = c.fetchall()
    conn.close()
    
    docs_list = []
    for doc in documents:
        docs_list.append({
            'id': doc[0],
            'file_name': doc[1],
            'original_name': doc[2],
            's3_url': doc[3],
            'file_size': doc[4],
            'file_type': doc[5],
            'uploaded_at': doc[6],
            'username': doc[7]
        })
    
    return jsonify(docs_list), 200

if __name__ == '__main__':
    init_db()
    app.run(debug=True)