"""MySQL users table + salted hashing (no chat storage)."""
import pymysql
import os
import secrets
from dotenv import load_dotenv
from app.common.utils import sha256_hex

# Load environment variables
load_dotenv()

DB_CONFIG = {
    'host': os.getenv('DB_HOST', '127.0.0.1'),
    'port': int(os.getenv('DB_PORT', 3306)),
    'user': os.getenv('DB_USER', 'scuser'),
    'password': os.getenv('DB_PASSWORD', 'scpass'),
    'database': os.getenv('DB_NAME', 'securechat'),
    'charset': 'utf8mb4'
}


def get_connection():
    """Create and return MySQL connection."""
    return pymysql.connect(**DB_CONFIG)


def init_db():
    """
    Initialize database schema.
    Creates users table if it doesn't exist.
    """
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            # Create users table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    email VARCHAR(255) UNIQUE NOT NULL,
                    username VARCHAR(255) UNIQUE NOT NULL,
                    password_hash VARCHAR(64) NOT NULL,
                    salt VARCHAR(32) NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_username (username),
                    INDEX idx_email (email)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            ''')
            conn.commit()
            print("✓ Database initialized successfully")
            
            # Display table info
            cursor.execute("DESCRIBE users")
            columns = cursor.fetchall()
            print("\nUsers table schema:")
            for col in columns:
                print(f"  {col[0]}: {col[1]}")
                
    finally:
        conn.close()


def register_user(email: str, username: str, password: str) -> dict:
    """
    Register a new user with email, username, and salted password hash.
    
    Args:
        email: User email address
        username: Username
        password: Plain password
        
    Returns:
        dict: {"success": bool, "message": str}
    """
    if not email or not username or not password:
        return {"success": False, "message": "Email, username and password required"}
    
    # Generate random salt (16 bytes = 32 hex chars)
    salt = secrets.token_hex(16)
    
    # Compute salted hash: SHA-256(password + salt)
    password_hash = sha256_hex((password + salt).encode())
    
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            # Check if user already exists
            cursor.execute("SELECT id FROM users WHERE username = %s OR email = %s", (username, email))
            if cursor.fetchone():
                return {"success": False, "message": "USER_EXISTS"}
            
            # Insert new user
            cursor.execute(
                "INSERT INTO users (email, username, password_hash, salt) VALUES (%s, %s, %s, %s)",
                (email, username, password_hash, salt)
            )
            conn.commit()
            return {"success": True, "message": "User registered successfully"}
            
    except Exception as e:
        return {"success": False, "message": f"Database error: {str(e)}"}
    finally:
        conn.close()


def authenticate_user(username: str, password: str) -> dict:
    """
    Authenticate user with password.
    
    Args:
        username: Username
        password: Plain password
        
    Returns:
        dict: {"success": bool, "message": str, "user_id": int or None}
    """
    if not username or not password:
        return {"success": False, "message": "Username and password required", "user_id": None}
    
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            # Fetch user salt and hash
            cursor.execute(
                "SELECT id, password_hash, salt FROM users WHERE username = %s",
                (username,)
            )
            result = cursor.fetchone()
            
            if not result:
                return {"success": False, "message": "AUTH_FAIL", "user_id": None}
            
            user_id, stored_hash, salt = result
            
            # Compute hash of provided password with stored salt
            computed_hash = sha256_hex((password + salt).encode())
            
            # Compare hashes
            if computed_hash == stored_hash:
                return {"success": True, "message": "Authentication successful", "user_id": user_id}
            else:
                return {"success": False, "message": "AUTH_FAIL", "user_id": None}
                
    except Exception as e:
        return {"success": False, "message": f"Database error: {str(e)}", "user_id": None}
    finally:
        conn.close()


def get_user_info(username: str) -> dict:
    """
    Get user information (for debugging).
    
    Args:
        username: Username
        
    Returns:
        dict: User info or None
    """
    conn = get_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id, email, username, created_at FROM users WHERE username = %s",
                (username,)
            )
            result = cursor.fetchone()
            if result:
                return {
                    "id": result[0],
                    "username": result[1],
                    "created_at": result[2]
                }
            return None
    finally:
        conn.close()


# CLI support
if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1 and sys.argv[1] == "--init":
        print("Initializing database...")
        init_db()
    else:
        print("Usage: python -m app.storage.db --init")

