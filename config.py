import os
from datetime import timedelta

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'your-secret-key-change-this'
    MYSQL_HOST = os.environ.get('MYSQL_HOST') or '192.168.1.28'
    MYSQL_USER = os.environ.get('MYSQL_USER') or 'root'
    MYSQL_PASSWORD = os.environ.get('MYSQL_PASSWORD') or 'admin'
    MYSQL_DB = os.environ.get('MYSQL_DB') or 'couple_diary'
    MYSQL_CURSORCLASS = 'DictCursor'
    MYSQL_CHARSET = 'utf8mb4'
    MYSQL_COLLATION = 'utf8mb4_unicode_ci'
    JWT_EXPIRATION_DELTA = timedelta(days=7)
