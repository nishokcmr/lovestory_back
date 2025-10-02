from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_mysqldb import MySQL
from config import Config
from models import mysql, User, DiaryEntry
from functools import wraps
import os
import json
import uuid
from werkzeug.utils import secure_filename

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

app = Flask(__name__)
app.config.from_object(Config)
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024  # 2MB max upload size

# Create uploads directory if it doesn't exist
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Initialize MySQL with charset and collation
app.config['MYSQL_DATABASE_CHARSET'] = 'utf8mb4'
app.config['MYSQL_DATABASE_COLLATION'] = 'utf8mb4_unicode_ci'

# Initialize extensions
mysql.init_app(app)
CORS(app)

# Set connection character set for each connection
@app.before_request
def before_request():
    if mysql.connect:
        cursor = mysql.connection.cursor()
        cursor.execute('SET NAMES utf8mb4')
        cursor.execute('SET CHARACTER SET utf8mb4')
        cursor.execute('SET character_set_connection=utf8mb4')
        cursor.close()

def sanitize_text_for_mysql(text):
    """Sanitize text while preserving emojis and special characters"""
    if not text:
        return text
        
    import re
    
    # Only remove control characters and other problematic characters
    # but preserve emojis and other valid Unicode characters
    text = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', text)
    
    # Ensure proper line endings
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    
    # Remove any remaining problematic control characters
    text = re.sub(r'[\x00-\x1F\x7F-\x9F]', '', text)
    
    # Ensure the text is properly encoded in UTF-8
    if isinstance(text, str):
        text = text.encode('utf-8', 'ignore').decode('utf-8')
        
    return text

    return text.strip()

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({'error': 'Token is missing'}), 401
        
        try:
            token = token.split(' ')[1]  # Remove 'Bearer ' prefix
            is_valid, payload = User.verify_token(token)
            if not is_valid:
                return jsonify({'error': payload}), 401
            request.user = payload
        except:
            return jsonify({'error': 'Token is invalid'}), 401
        
        return f(*args, **kwargs)
    return decorated

@app.route('/api/signup', methods=['POST'])
def signup():
    try:
        data = request.get_json()
        
        # Validate required fields
        required_fields = ['couple_name', 'partner1_username', 'email1', 'password1', 
                          'partner2_username', 'email2', 'password2']
        
        for field in required_fields:
            if not data.get(field):
                return jsonify({'error': f'{field} is required'}), 400
        
        partner1_data = {
            'username': data['partner1_username'],
            'email': data['email1'],
            'password': data['password1']
        }
        
        partner2_data = {
            'username': data['partner2_username'],
            'email': data['email2'],
            'password': data['password2']
        }
        
        success, message = User.create_couple_and_users(
            data['couple_name'], partner1_data, partner2_data
        )
        
        if success:
            return jsonify({'message': message}), 201
        else:
            return jsonify({'error': message}), 400
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        login_field = data.get('login_field')
        password = data.get('password')
        
        if not login_field or not password:
            return jsonify({'error': 'Login field and password are required'}), 400
        
        success, result = User.authenticate(login_field, password)
        
        if success:
            return jsonify(result), 200
        else:
            return jsonify({'error': result}), 401
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/diary/entries', methods=['GET'])
@token_required
def get_entries():
    try:
        couple_id = request.user['couple_id']
        success, entries = DiaryEntry.get_entries_by_couple(couple_id)
        
        if success:
            return jsonify({'entries': entries}), 200
        else:
            return jsonify({'error': entries}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/upload', methods=['POST'])
@token_required
def upload_images():
    try:
        if 'images' not in request.files:
            return jsonify({'error': 'No images provided'}), 400

        files = request.files.getlist('images')
        if not files or not any(files):
            return jsonify({'error': 'No files selected'}), 400
            
        image_paths = []
        errors = []

        for file in files:
            if not file or file.filename == '':
                continue
                
            if not allowed_file(file.filename):
                errors.append(f'File type not allowed: {file.filename}')
                continue
                
            try:
                filename = secure_filename(file.filename)
                if not filename:  # In case secure_filename returns empty
                    filename = f"image_{uuid.uuid4().hex}"
                    
                unique_filename = f"{uuid.uuid4().hex}_{filename}"
                file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
                
                # Ensure the upload directory exists
                os.makedirs(os.path.dirname(file_path), exist_ok=True)
                
                file.save(file_path)
                
                # Verify the file was saved
                if os.path.exists(file_path):
                    image_paths.append(unique_filename)
                else:
                    errors.append(f'Failed to save file: {file.filename}')
                    
            except Exception as e:
                errors.append(f'Error processing {file.filename}: {str(e)}')
                continue

        if not image_paths and not errors:
            return jsonify({'error': 'No valid images were uploaded'}), 400
            
        response = {'image_paths': image_paths}
        if errors:
            response['warnings'] = errors
            
        return jsonify(response), 200 if image_paths else 400

    except Exception as e:
        print(f"Upload error: {str(e)}")
        return jsonify({'error': f'Failed to process upload: {str(e)}'}), 500

@app.route('/api/images/<path:filename>')
def get_image(filename):
    try:
        return send_from_directory(app.config['UPLOAD_FOLDER'], filename)
    except Exception as e:
        return jsonify({'error': 'Image not found'}), 404

@app.route('/api/diary/entries', methods=['POST'])
@token_required
def create_entry():
    try:
        data = request.get_json()
        title = data.get('title')
        content = data.get('content')
        memory_date = data.get('memory_date')
        image_paths = data.get('image_paths')
        parent_entry_id = data.get('parent_entry_id')

        if not title or not content or not memory_date:
            return jsonify({'error': 'Title, content, and memory date are required'}), 400

        # Validate memory_date format
        import re
        if not re.match(r'^\d{4}-\d{2}-\d{2}$', memory_date):
            return jsonify({'error': 'Invalid date format. Use YYYY-MM-DD'}), 400

        # Sanitize content to remove emojis and problematic characters
        title = sanitize_text_for_mysql(title)
        content = sanitize_text_for_mysql(content)

        success, message = DiaryEntry.create_entry(
            request.user['couple_id'],
            request.user['user_id'],
            title,
            content,
            memory_date,
            json.dumps(image_paths) if image_paths else None,
            parent_entry_id
        )

        if success:
            return jsonify({'message': message}), 201
        else:
            # Log the error for debugging
            print(f"Diary entry creation failed: {message}")
            return jsonify({'error': message}), 400

    except Exception as e:
        # Log the full error for debugging
        print(f"Exception in create_entry: {str(e)}")
        return jsonify({'error': 'An error occurred while creating the entry'}), 500
        return jsonify({'error': f'Server error: {str(e)}'}), 500

@app.route('/api/diary/entries/<int:entry_id>', methods=['PUT'])
@token_required
def update_entry(entry_id):
    try:
        data = request.get_json()
        title = data.get('title')
        content = data.get('content')
        memory_date = data.get('memory_date')
        image_paths = data.get('image_paths', [])
        
        # Validate required fields
        if not title or not content or not memory_date:
            return jsonify({'error': 'Title, content, and memory date are required'}), 400
            
        # Validate memory_date format
        import re
        if not re.match(r'^\d{4}-\d{2}-\d{2}$', memory_date):
            return jsonify({'error': 'Invalid date format. Use YYYY-MM-DD'}), 400
            
        # Sanitize content
        title = sanitize_text_for_mysql(title)
        content = sanitize_text_for_mysql(content)
        
        success, result = DiaryEntry.update_entry(
            entry_id=entry_id,
            author_id=request.user['user_id'],
            title=title,
            content=content,
            memory_date=memory_date,
            image_paths=json.dumps(image_paths) if image_paths else None
        )

        if success:
            return jsonify({'message': 'Entry updated successfully', 'entry': result}), 200
        else:
            return jsonify({'error': result}), 403

    except Exception as e:
        import traceback
        print(f"Error in update_entry: {str(e)}\n{traceback.format_exc()}")
        return jsonify({'error': 'Failed to update entry. Please try again.'}), 500

@app.route('/api/diary/entries/<int:entry_id>', methods=['DELETE'])
@token_required
def delete_entry(entry_id):
    try:
        # Get entry to delete associated images
        cursor = mysql.connection.cursor()
        cursor.execute("SELECT image_paths FROM diary_entries WHERE entry_id = %s", (entry_id,))
        entry = cursor.fetchone()

        if entry and entry['image_paths']:
            import json
            image_paths = json.loads(entry['image_paths'])
            for image_path in image_paths:
                try:
                    os.remove(os.path.join(app.config['UPLOAD_FOLDER'], image_path))
                except:
                    pass  # File might not exist

        success, message = DiaryEntry.delete_entry(entry_id, request.user['user_id'])

        if success:
            return jsonify({'message': message}), 200
        else:
            return jsonify({'error': message}), 403

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/images/<path:filename>', methods=['DELETE'])
@token_required
def delete_image(filename):
    try:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)

        if os.path.exists(file_path):
            os.remove(file_path)

            # Remove from all diary entries
            cursor = mysql.connection.cursor()
            cursor.execute("SELECT entry_id, image_paths FROM diary_entries WHERE image_paths IS NOT NULL")

            for row in cursor.fetchall():
                try:
                    image_paths = json.loads(row['image_paths'])
                    if filename in image_paths:
                        image_paths.remove(filename)
                        cursor.execute(
                            "UPDATE diary_entries SET image_paths = %s WHERE entry_id = %s",
                            (json.dumps(image_paths) if image_paths else None, row['entry_id'])
                        )
                except:
                    continue

            mysql.connection.commit()
            return jsonify({'message': 'Image deleted successfully'}), 200
        else:
            return jsonify({'error': 'Image not found'}), 404

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/user/profile', methods=['GET'])
@token_required
def get_profile():
    cursor = None
    try:
        cursor = mysql.connection.cursor()
        
        # Get complete user data including couple info
        cursor.execute(
            """SELECT 
                   u.*, 
                   c.couple_name,
                   (SELECT username FROM users WHERE couple_id = u.couple_id AND user_id != %s LIMIT 1) as partner_username
                FROM users u
                JOIN couples c ON u.couple_id = c.couple_id
                WHERE u.user_id = %s""",
            (request.user['user_id'], request.user['user_id'])
        )
        
        user_data = cursor.fetchone()
        if not user_data:
            return jsonify({'error': 'User not found'}), 404
            
        # Convert to dict and add partner_name
        user_dict = {
            'user_id': user_data['user_id'],
            'username': user_data['username'],
            'email': user_data['email'],
            'couple_id': user_data['couple_id'],
            'couple_name': user_data['couple_name'],
            'partner_name': user_data['partner_username'],
            'partner_number': user_data['partner_number']
        }
        
        print(f"Returning user data: {user_dict}")  # Debug log
        return jsonify({'user': user_dict}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()

@app.route('/api/user/change-password', methods=['POST'])
@token_required
def change_password():
    try:
        data = request.get_json() or {}
        old_password = data.get('old_password')
        new_password = data.get('new_password')
        confirm_new_password = data.get('confirm_new_password')

        if not old_password or not new_password or not confirm_new_password:
            return jsonify({'error': 'All fields are required'}), 400

        if new_password != confirm_new_password:
            return jsonify({'error': 'New password and confirm password do not match'}), 400

        if len(new_password) < 6:
            return jsonify({'error': 'New password must be at least 6 characters'}), 400

        user_id = request.user['user_id']
        success, msg = User.change_password(user_id, old_password, new_password)
        if success:
            return jsonify({'message': msg}), 200
        else:
            return jsonify({'error': msg}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/user/change-username', methods=['POST'])
@token_required
def change_username():
    try:
        data = request.get_json() or {}
        new_username = data.get('new_username')

        if not new_username:
            return jsonify({'error': 'New username is required'}), 400

        if len(new_username) < 3:
            return jsonify({'error': 'Username must be at least 3 characters'}), 400

        user_id = request.user['user_id']
        success, message = User.update_username(user_id, new_username)

        if success:
            return jsonify({'message': message}), 200
        else:
            return jsonify({'error': message}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/user/change-email', methods=['POST'])
@token_required
def change_email():
    try:
        data = request.get_json() or {}
        new_email = data.get('new_email')

        if not new_email:
            return jsonify({'error': 'New email is required'}), 400

        import re
        if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', new_email):
            return jsonify({'error': 'Please enter a valid email address'}), 400

        user_id = request.user['user_id']
        success, message = User.update_email(user_id, new_email)

        if success:
            return jsonify({'message': message}), 200
        else:
            return jsonify({'error': message}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/user/change-couple-name', methods=['POST'])
@token_required
def change_couple_name():
    try:
        data = request.get_json() or {}
        new_couple_name = data.get('new_couple_name')

        if not new_couple_name:
            return jsonify({'error': 'New couple name is required'}), 400

        if len(new_couple_name) < 2:
            return jsonify({'error': 'Couple name must be at least 2 characters'}), 400

        couple_id = request.user['couple_id']
        success, message = User.update_couple_name(couple_id, new_couple_name)

        if success:
            return jsonify({'message': message}), 200
        else:
            return jsonify({'error': message}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500
        
if __name__ == '__main__':
    app.run(host='192.168.1.28', debug=True, port=5000)
