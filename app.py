from flask import Flask, request, jsonify, session, send_from_directory
from flask_cors import CORS
import mysql.connector
import bcrypt
import os
import uuid
from datetime import datetime, timedelta
from werkzeug.utils import secure_filename
import re

app = Flask(__name__, static_folder='static', template_folder='templates')
app.secret_key = 'smartinfra_secret_key_2024'
CORS(app, supports_credentials=True)

# ============================================
# DATABASE CONFIG
# ============================================
DB_CONFIG = {
    'host': '127.0.0.1',
    'port': 3306,
    'user': 'root',
    'password': 'admin123',
    'database': 'smart_infra'
}

# ============================================
# FILE UPLOAD CONFIG
# ============================================
UPLOAD_FOLDER = 'static/uploads'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'mp4', 'mov'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ============================================
# SLA DAYS BY PRIORITY
# ============================================
SLA_DAYS = {
    'low': 14,
    'medium': 7,
    'high': 3,
    'critical': 1
}

# ============================================
# HELPERS
# ============================================
def get_db():
    return mysql.connector.connect(**DB_CONFIG)

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def generate_ticket_id():
    date_str = datetime.now().strftime('%Y%m%d')
    unique = str(uuid.uuid4())[:4].upper()
    return f"TKT-{date_str}-{unique}"

def predict_resolution_days(category_id, priority):
    """
    Rule-based AI prediction:
    - Get average resolution days for this category from resolution_history
    - Apply priority multiplier
    """
    priority_multiplier = {
        'critical': 0.5,
        'high': 0.7,
        'medium': 1.0,
        'low': 1.5
    }
    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)
        # Check resolution history for this category
        cursor.execute("""
            SELECT AVG(days_to_resolve) as avg_days 
            FROM resolution_history 
            WHERE category_id = %s
        """, (category_id,))
        result = cursor.fetchone()
        cursor.close()
        db.close()

        if result and result['avg_days']:
            base_days = float(result['avg_days'])
        else:
            # Fallback to category default
            db2 = get_db()
            cur2 = db2.cursor(dictionary=True)
            cur2.execute("SELECT avg_resolution_days FROM categories WHERE id = %s", (category_id,))
            cat = cur2.fetchone()
            cur2.close()
            db2.close()
            base_days = cat['avg_resolution_days'] if cat else 7

        multiplier = priority_multiplier.get(priority, 1.0)
        predicted_days = max(1, int(base_days * multiplier))
        return predicted_days
    except:
        return 7  # default fallback

def check_and_escalate():
    """Check for complaints past SLA and escalate them"""
    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)
        today = datetime.now().date()
        cursor.execute("""
            UPDATE complaints 
            SET status = 'escalated', is_escalated = TRUE,
                escalation_reason = 'Exceeded SLA deadline'
            WHERE sla_deadline < %s 
            AND status NOT IN ('resolved', 'closed', 'escalated')
        """, (today,))
        db.commit()
        cursor.close()
        db.close()
    except Exception as e:
        print(f"Escalation check error: {e}")

def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Login required'}), 401
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Login required'}), 401
        if session.get('role') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated

# ============================================
# AUTH ROUTES
# ============================================

@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    full_name = data.get('full_name', '').strip()
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')
    phone = data.get('phone', '').strip()

    if not full_name or not email or not password:
        return jsonify({'error': 'All fields are required'}), 400

    if len(password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400

    if not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
        return jsonify({'error': 'Invalid email format'}), 400

    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)

        cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
        if cursor.fetchone():
            return jsonify({'error': 'Email already registered'}), 409

        hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        cursor.execute(
            "INSERT INTO users (full_name, email, password_hash, phone) VALUES (%s, %s, %s, %s)",
            (full_name, email, hashed, phone)
        )
        db.commit()
        user_id = cursor.lastrowid
        cursor.close()
        db.close()

        session['user_id'] = user_id
        session['email'] = email
        session['full_name'] = full_name
        session['role'] = 'user'

        return jsonify({'message': 'Registration successful', 'user': {
            'id': user_id, 'full_name': full_name, 'email': email, 'role': 'user'
        }}), 201

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')

    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400

    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()
        cursor.close()
        db.close()

        if not user:
            return jsonify({'error': 'Invalid email or password'}), 401

        if not bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
            return jsonify({'error': 'Invalid email or password'}), 401

        session['user_id'] = user['id']
        session['email'] = user['email']
        session['full_name'] = user['full_name']
        session['role'] = user['role']

        return jsonify({'message': 'Login successful', 'user': {
            'id': user['id'],
            'full_name': user['full_name'],
            'email': user['email'],
            'role': user['role']
        }})

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'message': 'Logged out successfully'})


@app.route('/api/me', methods=['GET'])
def get_me():
    if 'user_id' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    return jsonify({
        'id': session['user_id'],
        'full_name': session['full_name'],
        'email': session['email'],
        'role': session['role']
    })

# ============================================
# CATEGORIES
# ============================================

@app.route('/api/categories', methods=['GET'])
def get_categories():
    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)
        cursor.execute("SELECT * FROM categories ORDER BY name")
        categories = cursor.fetchall()
        cursor.close()
        db.close()
        return jsonify(categories)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# COMPLAINTS - USER
# ============================================

@app.route('/api/complaints', methods=['POST'])
@login_required
def submit_complaint():
    try:
        title = request.form.get('title', '').strip()
        description = request.form.get('description', '').strip()
        category_id = request.form.get('category_id')
        priority = request.form.get('priority', 'medium')
        latitude = request.form.get('latitude')
        longitude = request.form.get('longitude')
        location_address = request.form.get('location_address', '').strip()

        if not title or not description or not category_id:
            return jsonify({'error': 'Title, description and category are required'}), 400

        # Handle file uploads
        image_path = None
        video_path = None

        if 'image' in request.files:
            image = request.files['image']
            if image and allowed_file(image.filename):
                filename = secure_filename(f"{uuid.uuid4()}_{image.filename}")
                image.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                image_path = f"uploads/{filename}"

        if 'video' in request.files:
            video = request.files['video']
            if video and allowed_file(video.filename):
                filename = secure_filename(f"{uuid.uuid4()}_{video.filename}")
                video.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                video_path = f"uploads/{filename}"

        # AI Prediction
        predicted_days = predict_resolution_days(int(category_id), priority)
        predicted_date = (datetime.now() + timedelta(days=predicted_days)).date()
        sla_deadline = (datetime.now() + timedelta(days=SLA_DAYS.get(priority, 7))).date()

        ticket_id = generate_ticket_id()

        db = get_db()
        cursor = db.cursor(dictionary=True)
        cursor.execute("""
            INSERT INTO complaints 
            (ticket_id, user_id, category_id, title, description, priority, 
             latitude, longitude, location_address, image_path, video_path,
             predicted_resolution_date, sla_deadline)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (ticket_id, session['user_id'], category_id, title, description,
              priority, latitude, longitude, location_address, image_path,
              video_path, predicted_date, sla_deadline))

        complaint_id = cursor.lastrowid

        # Log status history
        cursor.execute("""
            INSERT INTO status_history (complaint_id, new_status, changed_by, comment)
            VALUES (%s, 'submitted', %s, 'Complaint submitted by user')
        """, (complaint_id, session['user_id']))

        # Create notification for user
        cursor.execute("""
            INSERT INTO notifications (user_id, complaint_id, message)
            VALUES (%s, %s, %s)
        """, (session['user_id'], complaint_id,
              f"Your complaint '{title}' has been submitted. Ticket ID: {ticket_id}"))

        db.commit()
        cursor.close()
        db.close()

        return jsonify({
            'message': 'Complaint submitted successfully',
            'ticket_id': ticket_id,
            'predicted_resolution_date': str(predicted_date),
            'sla_deadline': str(sla_deadline)
        }), 201

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/complaints/my', methods=['GET'])
@login_required
def get_my_complaints():
    try:
        check_and_escalate()
        db = get_db()
        cursor = db.cursor(dictionary=True)
        cursor.execute("""
            SELECT c.*, cat.name as category_name
            FROM complaints c
            JOIN categories cat ON c.category_id = cat.id
            WHERE c.user_id = %s
            ORDER BY c.created_at DESC
        """, (session['user_id'],))
        complaints = cursor.fetchall()
        cursor.close()
        db.close()

        for comp in complaints:
            for key in ['created_at', 'updated_at']:
                if comp.get(key):
                    comp[key] = str(comp[key])
            for key in ['predicted_resolution_date', 'sla_deadline', 'actual_resolution_date']:
                if comp.get(key):
                    comp[key] = str(comp[key])

        return jsonify(complaints)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/complaints/track/<ticket_id>', methods=['GET'])
def track_complaint(ticket_id):
    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)
        cursor.execute("""
            SELECT c.*, cat.name as category_name, u.full_name as user_name
            FROM complaints c
            JOIN categories cat ON c.category_id = cat.id
            JOIN users u ON c.user_id = u.id
            WHERE c.ticket_id = %s
        """, (ticket_id,))
        complaint = cursor.fetchone()

        if not complaint:
            return jsonify({'error': 'Ticket not found'}), 404

        # Get status history
        cursor.execute("""
            SELECT sh.*, u.full_name as changed_by_name
            FROM status_history sh
            JOIN users u ON sh.changed_by = u.id
            WHERE sh.complaint_id = %s
            ORDER BY sh.changed_at ASC
        """, (complaint['id'],))
        history = cursor.fetchall()
        cursor.close()
        db.close()

        for key in ['created_at', 'updated_at']:
            if complaint.get(key):
                complaint[key] = str(complaint[key])
        for key in ['predicted_resolution_date', 'sla_deadline', 'actual_resolution_date']:
            if complaint.get(key):
                complaint[key] = str(complaint[key])

        for h in history:
            h['changed_at'] = str(h['changed_at'])

        return jsonify({'complaint': complaint, 'history': history})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# ADMIN ROUTES
# ============================================

@app.route('/api/admin/complaints', methods=['GET'])
@admin_required
def admin_get_complaints():
    try:
        check_and_escalate()
        status_filter = request.args.get('status', '')
        priority_filter = request.args.get('priority', '')
        category_filter = request.args.get('category_id', '')

        db = get_db()
        cursor = db.cursor(dictionary=True)

        query = """
            SELECT c.*, cat.name as category_name, u.full_name as user_name, u.email as user_email
            FROM complaints c
            JOIN categories cat ON c.category_id = cat.id
            JOIN users u ON c.user_id = u.id
            WHERE 1=1
        """
        params = []

        if status_filter:
            query += " AND c.status = %s"
            params.append(status_filter)
        if priority_filter:
            query += " AND c.priority = %s"
            params.append(priority_filter)
        if category_filter:
            query += " AND c.category_id = %s"
            params.append(category_filter)

        query += " ORDER BY c.created_at DESC"
        cursor.execute(query, params)
        complaints = cursor.fetchall()
        cursor.close()
        db.close()

        for comp in complaints:
            for key in ['created_at', 'updated_at']:
                if comp.get(key):
                    comp[key] = str(comp[key])
            for key in ['predicted_resolution_date', 'sla_deadline', 'actual_resolution_date']:
                if comp.get(key):
                    comp[key] = str(comp[key])

        return jsonify(complaints)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/admin/complaints/<int:complaint_id>/status', methods=['PUT'])
@admin_required
def update_complaint_status(complaint_id):
    data = request.json
    new_status = data.get('status')
    comment = data.get('comment', '')

    valid_statuses = ['submitted', 'under_review', 'in_progress', 'resolved', 'closed', 'escalated']
    if new_status not in valid_statuses:
        return jsonify({'error': 'Invalid status'}), 400

    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)

        cursor.execute("SELECT * FROM complaints WHERE id = %s", (complaint_id,))
        complaint = cursor.fetchone()
        if not complaint:
            return jsonify({'error': 'Complaint not found'}), 404

        old_status = complaint['status']

        update_fields = "status = %s, updated_at = NOW()"
        update_params = [new_status]

        if new_status == 'resolved':
            update_fields += ", actual_resolution_date = CURDATE()"
            # Save to resolution history for AI learning
            cursor.execute("""
                SELECT DATEDIFF(CURDATE(), DATE(created_at)) as days_taken
                FROM complaints WHERE id = %s
            """, (complaint_id,))
            days_result = cursor.fetchone()
            if days_result:
                cursor.execute("""
                    INSERT INTO resolution_history (category_id, priority, days_to_resolve)
                    VALUES (%s, %s, %s)
                """, (complaint['category_id'], complaint['priority'], days_result['days_taken']))

        cursor.execute(f"UPDATE complaints SET {update_fields} WHERE id = %s",
                       update_params + [complaint_id])

        # Log status change
        cursor.execute("""
            INSERT INTO status_history (complaint_id, old_status, new_status, changed_by, comment)
            VALUES (%s, %s, %s, %s, %s)
        """, (complaint_id, old_status, new_status, session['user_id'], comment))

        # Notify user
        cursor.execute("""
            INSERT INTO notifications (user_id, complaint_id, message)
            VALUES (%s, %s, %s)
        """, (complaint['user_id'], complaint_id,
              f"Your complaint (Ticket: {complaint['ticket_id']}) status updated to: {new_status.replace('_', ' ').title()}"))

        db.commit()
        cursor.close()
        db.close()

        return jsonify({'message': 'Status updated successfully'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/admin/stats', methods=['GET'])
@admin_required
def admin_stats():
    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)

        # Total complaints by status
        cursor.execute("""
            SELECT status, COUNT(*) as count 
            FROM complaints GROUP BY status
        """)
        status_counts = cursor.fetchall()

        # Total complaints by category
        cursor.execute("""
            SELECT cat.name, COUNT(*) as count
            FROM complaints c
            JOIN categories cat ON c.category_id = cat.id
            GROUP BY cat.name
        """)
        category_counts = cursor.fetchall()

        # Total complaints by priority
        cursor.execute("""
            SELECT priority, COUNT(*) as count 
            FROM complaints GROUP BY priority
        """)
        priority_counts = cursor.fetchall()

        # Escalated complaints
        cursor.execute("SELECT COUNT(*) as count FROM complaints WHERE is_escalated = TRUE AND status != 'resolved'")
        escalated = cursor.fetchone()

        # Recent complaints (last 7 days)
        cursor.execute("""
            SELECT COUNT(*) as count FROM complaints 
            WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
        """)
        recent = cursor.fetchone()

        # Total users
        cursor.execute("SELECT COUNT(*) as count FROM users WHERE role = 'user'")
        total_users = cursor.fetchone()

        cursor.close()
        db.close()

        return jsonify({
            'status_counts': status_counts,
            'category_counts': category_counts,
            'priority_counts': priority_counts,
            'escalated_count': escalated['count'],
            'recent_complaints': recent['count'],
            'total_users': total_users['count']
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/admin/map', methods=['GET'])
@admin_required
def admin_map_data():
    """Get all complaints with geo data for map display"""
    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)
        cursor.execute("""
            SELECT c.id, c.ticket_id, c.title, c.status, c.priority,
                   c.latitude, c.longitude, c.location_address,
                   c.created_at, cat.name as category_name
            FROM complaints c
            JOIN categories cat ON c.category_id = cat.id
            WHERE c.latitude IS NOT NULL AND c.longitude IS NOT NULL
            ORDER BY c.created_at DESC
        """)
        complaints = cursor.fetchall()
        cursor.close()
        db.close()

        for comp in complaints:
            if comp.get('created_at'):
                comp['created_at'] = str(comp['created_at'])
            # Convert Decimal to float for JSON serialization
            if comp.get('latitude'):
                comp['latitude'] = float(comp['latitude'])
            if comp.get('longitude'):
                comp['longitude'] = float(comp['longitude'])

        return jsonify(complaints)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# NOTIFICATIONS
# ============================================

@app.route('/api/notifications', methods=['GET'])
@login_required
def get_notifications():
    try:
        db = get_db()
        cursor = db.cursor(dictionary=True)
        cursor.execute("""
            SELECT * FROM notifications 
            WHERE user_id = %s 
            ORDER BY created_at DESC 
            LIMIT 20
        """, (session['user_id'],))
        notifications = cursor.fetchall()
        cursor.close()
        db.close()

        for n in notifications:
            n['created_at'] = str(n['created_at'])

        return jsonify(notifications)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/notifications/read', methods=['PUT'])
@login_required
def mark_notifications_read():
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("""
            UPDATE notifications SET is_read = TRUE 
            WHERE user_id = %s
        """, (session['user_id'],))
        db.commit()
        cursor.close()
        db.close()
        return jsonify({'message': 'Notifications marked as read'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================
# SERVE FRONTEND
# ============================================

@app.route('/')
def index():
    return send_from_directory('templates', 'index.html')

@app.route('/<path:path>')
def serve_static(path):
    if os.path.exists(os.path.join('templates', path)):
        return send_from_directory('templates', path)
    return send_from_directory('static', path)

# ============================================
# RUN
# ============================================
if __name__ == '__main__':
    app.run(debug=True, port=5000)
