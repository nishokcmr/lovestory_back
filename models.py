from flask_mysqldb import MySQL
import bcrypt
import jwt
from datetime import datetime, timedelta
from config import Config

mysql = MySQL()

class User:
    @staticmethod
    def create_couple_and_users(couple_name, partner1_data, partner2_data):
        cursor = mysql.connection.cursor()
        try:
            # Insert couple
            cursor.execute(
                "INSERT INTO couples (couple_name) VALUES (%s)",
                (couple_name,)
            )
            couple_id = cursor.lastrowid
            
            # Hash passwords
            password1_hash = bcrypt.hashpw(partner1_data['password'].encode('utf-8'), bcrypt.gensalt())
            password2_hash = bcrypt.hashpw(partner2_data['password'].encode('utf-8'), bcrypt.gensalt())
            
            # Insert both partners
            cursor.execute(
                """INSERT INTO users (couple_id, username, email, password_hash, partner_number) 
                   VALUES (%s, %s, %s, %s, %s)""",
                (couple_id, partner1_data['username'], partner1_data['email'], password1_hash, 1)
            )
            
            cursor.execute(
                """INSERT INTO users (couple_id, username, email, password_hash, partner_number) 
                   VALUES (%s, %s, %s, %s, %s)""",
                (couple_id, partner2_data['username'], partner2_data['email'], password2_hash, 2)
            )
            
            mysql.connection.commit()
            return True, "Couple registered successfully"
            
        except Exception as e:
            mysql.connection.rollback()
            return False, str(e)
        finally:
            cursor.close()
    
    @staticmethod
    def change_password(user_id, old_password, new_password):
        cursor = mysql.connection.cursor()
        try:
            # Fetch current password hash
            cursor.execute("SELECT password_hash FROM users WHERE user_id = %s", (user_id,))
            user = cursor.fetchone()
            if not user:
                return False, "User not found"

            stored_hash = user['password_hash']
            # Ensure stored_hash is str before encoding
            if isinstance(stored_hash, bytes):
                stored_hash = stored_hash.decode('utf-8')

            # Verify old password
            if not bcrypt.checkpw(old_password.encode('utf-8'), stored_hash.encode('utf-8')):
                return False, "Old password is incorrect"

            # Hash new password and update
            new_hash = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt())
            # Store as utf-8 string to be consistent with authenticate()
            new_hash_str = new_hash.decode('utf-8') if isinstance(new_hash, (bytes, bytearray)) else str(new_hash)

            cursor.execute(
                "UPDATE users SET password_hash = %s WHERE user_id = %s",
                (new_hash_str, user_id)
            )
            mysql.connection.commit()
            return True, "Password updated successfully"
        except Exception as e:
            mysql.connection.rollback()
            return False, str(e)
        finally:
            cursor.close()
    
    @staticmethod
    def authenticate(login_field, password):
        cursor = mysql.connection.cursor()
        try:
            # Check if login_field is email or username
            if '@' in login_field:
                cursor.execute(
                    "SELECT * FROM users u JOIN couples c ON u.couple_id = c.couple_id WHERE u.email = %s",
                    (login_field,)
                )
            else:
                cursor.execute(
                    "SELECT * FROM users u JOIN couples c ON u.couple_id = c.couple_id WHERE u.username = %s",
                    (login_field,)
                )
            
            user = cursor.fetchone()
            
            if user and bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
                # Generate JWT token
                payload = {
                    'user_id': user['user_id'],
                    'couple_id': user['couple_id'],
                    'username': user['username'],
                    'exp': datetime.utcnow() + Config.JWT_EXPIRATION_DELTA
                }
                token = jwt.encode(payload, Config.SECRET_KEY, algorithm='HS256')
                
                return True, {
                    'token': token,
                    'user': {
                        'user_id': user['user_id'],
                        'couple_id': user['couple_id'],
                        'username': user['username'],
                        'email': user['email'],
                        'couple_name': user['couple_name'],
                        'partner_number': user['partner_number']
                    }
                }
            else:
                return False, "Invalid credentials"
                
        except Exception as e:
            return False, str(e)
        finally:
            cursor.close()
    
    @staticmethod
    def verify_token(token):
        try:
            payload = jwt.decode(token, Config.SECRET_KEY, algorithms=['HS256'])
            return True, payload
        except jwt.ExpiredSignatureError:
            return False, "Token expired"
        except jwt.InvalidTokenError:
            return False, "Invalid token"
    @staticmethod
    def update_username(user_id, new_username):
        cursor = mysql.connection.cursor()
        try:
            # Check if username already exists for another user
            cursor.execute("SELECT user_id FROM users WHERE username = %s AND user_id != %s", (new_username, user_id))
            existing_user = cursor.fetchone()

            if existing_user:
                return False, "Username already exists"

            # Update username
            cursor.execute(
                "UPDATE users SET username = %s WHERE user_id = %s",
                (new_username, user_id)
            )
            mysql.connection.commit()
            return True, "Username updated successfully"
        except Exception as e:
            mysql.connection.rollback()
            return False, str(e)
        finally:
            cursor.close()

    @staticmethod
    def update_email(user_id, new_email):
        cursor = mysql.connection.cursor()
        try:
            # Check if email already exists for another user
            cursor.execute("SELECT user_id FROM users WHERE email = %s AND user_id != %s", (new_email, user_id))
            existing_user = cursor.fetchone()

            if existing_user:
                return False, "Email already exists"

            # Update email
            cursor.execute(
                "UPDATE users SET email = %s WHERE user_id = %s",
                (new_email, user_id)
            )
            mysql.connection.commit()
            return True, "Email updated successfully"
        except Exception as e:
            mysql.connection.rollback()
            return False, str(e)
        finally:
            cursor.close()

    @staticmethod
    def update_couple_name(couple_id, new_couple_name):
        cursor = mysql.connection.cursor()
        try:
            # Update couple name
            cursor.execute(
                "UPDATE couples SET couple_name = %s WHERE couple_id = %s",
                (new_couple_name, couple_id)
            )
            mysql.connection.commit()
            return True, "Couple name updated successfully"
        except Exception as e:
            mysql.connection.rollback()
            return False, str(e)
        finally:
            cursor.close()

class DiaryEntry:
    @staticmethod
    def create_entry(couple_id, author_id, title, content, memory_date, image_paths=None, parent_entry_id=None):
        cursor = mysql.connection.cursor()
        try:
            # Validate that couple_id and author_id exist
            cursor.execute("SELECT couple_id FROM couples WHERE couple_id = %s", (couple_id,))
            if not cursor.fetchone():
                return False, "Invalid couple_id"

            cursor.execute("SELECT user_id FROM users WHERE user_id = %s", (author_id,))
            if not cursor.fetchone():
                return False, "Invalid author_id"

            # If parent_entry_id is provided, validate it
            if parent_entry_id:
                cursor.execute(
                    "SELECT entry_id FROM diary_entries WHERE entry_id = %s AND couple_id = %s",
                    (parent_entry_id, couple_id)
                )
                if not cursor.fetchone():
                    return False, "Invalid parent entry ID"

            # Ensure memory_date is in the correct format
            try:
                # Try to parse the date to validate format
                from datetime import datetime
                datetime.strptime(memory_date, '%Y-%m-%d')
            except ValueError:
                return False, "Invalid date format. Use YYYY-MM-DD"

            cursor.execute(
                """INSERT INTO diary_entries 
                   (couple_id, author_id, title, content, memory_date, image_paths, parent_entry_id)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                (couple_id, author_id, title, content, memory_date, image_paths, parent_entry_id)
            )
            mysql.connection.commit()
            return True, "Entry created successfully"
        except Exception as e:
            mysql.connection.rollback()
            return False, f"Database error: {str(e)}"
        finally:
            cursor.close()
    
    @staticmethod
    def get_entries_by_couple(couple_id):
        cursor = mysql.connection.cursor()
        try:
            cursor.execute(
                """SELECT d.*, u.username as author_name
                   FROM diary_entries d
                   JOIN users u ON d.author_id = u.user_id
                   WHERE d.couple_id = %s
                   ORDER BY d.created_at DESC""",
                (couple_id,)
            )
            entries = cursor.fetchall()
            return True, entries
        except Exception as e:
            return False, str(e)
        finally:
            cursor.close()
    
    @staticmethod
    def update_entry(entry_id, author_id, title, content, memory_date, image_paths=None):
        cursor = mysql.connection.cursor()
        try:
            # First, get the couple_id of the author
            cursor.execute("""
                SELECT couple_id FROM users WHERE user_id = %s
            """, (author_id,))
            user_data = cursor.fetchone()
            if not user_data:
                return False, "User not found"
                
            couple_id = user_data['couple_id']
            
            # Update the entry if it belongs to the same couple
            cursor.execute("""
                UPDATE diary_entries de
                JOIN users u ON de.author_id = u.user_id
                SET de.title = %s, 
                    de.content = %s, 
                    de.memory_date = %s, 
                    de.image_paths = %s,
                    de.updated_at = NOW()
                WHERE de.entry_id = %s 
                AND u.couple_id = %s
            """, (title, content, memory_date, image_paths, entry_id, couple_id))
            
            mysql.connection.commit()
            if cursor.rowcount > 0:
                return True, "Entry updated successfully"
            else:
                # Check if entry exists but user doesn't have permission
                cursor.execute("""
                    SELECT 1 FROM diary_entries WHERE entry_id = %s
                """, (entry_id,))
                if cursor.fetchone():
                    return False, "Not authorized to update this entry"
                return False, "Entry not found"
        except Exception as e:
            return False, str(e)
        finally:
            cursor.close()
    
    @staticmethod
    def delete_entry(entry_id, author_id):
        cursor = mysql.connection.cursor()
        try:
            # First, get the couple_id of the author
            cursor.execute("""
                SELECT couple_id FROM users WHERE user_id = %s
            """, (author_id,))
            user_data = cursor.fetchone()
            if not user_data:
                return False, "User not found"
                
            couple_id = user_data['couple_id']
            
            # Delete the entry if it belongs to the same couple
            cursor.execute("""
                DELETE de FROM diary_entries de
                JOIN users u ON de.author_id = u.user_id
                WHERE de.entry_id = %s 
                AND u.couple_id = %s
            """, (entry_id, couple_id))
            
            mysql.connection.commit()
            if cursor.rowcount > 0:
                return True, "Entry deleted successfully"
            else:
                # Check if entry exists but user doesn't have permission
                cursor.execute("""
                    SELECT 1 FROM diary_entries WHERE entry_id = %s
                """, (entry_id,))
                if cursor.fetchone():
                    return False, "Not authorized to delete this entry"
                return False, "Entry not found"
        except Exception as e:
            return False, str(e)
        finally:
            cursor.close()
