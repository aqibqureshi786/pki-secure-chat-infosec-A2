"""
Export MySQL database schema and sample data.
Creates .sql dump files for submission.
"""
import pymysql
import os
from dotenv import load_dotenv
from app.storage.db import register_user

load_dotenv()

DB_CONFIG = {
    'host': os.getenv('DB_HOST', '127.0.0.1'),
    'port': int(os.getenv('DB_PORT', 3306)),
    'user': os.getenv('DB_USER', 'scuser'),
    'password': os.getenv('DB_PASSWORD', 'scpass'),
    'database': os.getenv('DB_NAME', 'securechat'),
}

def create_sample_users():
    """Create sample users for demonstration."""
    print("Creating sample users...")
    
    sample_users = [
        ("alice@example.com", "alice", "password123"),
        ("bob@example.com", "bob", "securepass456"),
        ("charlie@example.com", "charlie", "mypassword789"),
    ]
    
    for email, username, password in sample_users:
        try:
            result = register_user(email, username, password)
            if result["success"]:
                print(f"  ✓ Created user: {username}")
            else:
                print(f"  ⚠ User {username} already exists")
        except Exception as e:
            print(f"  ✗ Error creating {username}: {e}")

def export_schema():
    """Export database schema to SQL file."""
    print("\nExporting database schema...")
    
    conn = pymysql.connect(**DB_CONFIG)
    try:
        with conn.cursor() as cursor:
            # Get CREATE TABLE statement
            cursor.execute("SHOW CREATE TABLE users")
            result = cursor.fetchone()
            create_table_stmt = result[1]
            
            # Write schema file
            schema_file = "securechat_schema.sql"
            with open(schema_file, 'w', encoding='utf-8') as f:
                f.write("-- SecureChat Database Schema\n")
                f.write("-- Course: CS-3002 Information Security\n")
                f.write("-- Student: Aqib Mehmood Qureshi (22P-9430)\n")
                f.write("-- Date: November 16, 2025\n\n")
                
                f.write("-- Drop database if exists\n")
                f.write("DROP DATABASE IF EXISTS securechat;\n\n")
                
                f.write("-- Create database\n")
                f.write("CREATE DATABASE securechat CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n")
                f.write("USE securechat;\n\n")
                
                f.write("-- Users table\n")
                f.write(create_table_stmt + ";\n\n")
                
                f.write("-- Index information\n")
                f.write("-- idx_username: Index on username for fast login lookups\n")
                f.write("-- idx_email: Index on email for fast email lookups\n\n")
                
                f.write("-- Security Notes:\n")
                f.write("-- 1. Passwords stored as SHA-256(password + salt)\n")
                f.write("-- 2. Each user has unique 16-byte random salt\n")
                f.write("-- 3. Email and username are UNIQUE constraints\n")
                f.write("-- 4. No plaintext passwords ever stored\n")
            
            print(f"  ✓ Schema exported to: {schema_file}")
    finally:
        conn.close()

def export_with_data():
    """Export schema with sample data."""
    print("\nExporting schema with sample data...")
    
    conn = pymysql.connect(**DB_CONFIG)
    try:
        with conn.cursor() as cursor:
            # Get CREATE TABLE statement
            cursor.execute("SHOW CREATE TABLE users")
            result = cursor.fetchone()
            create_table_stmt = result[1]
            
            # Get all users
            cursor.execute("SELECT id, email, username, password_hash, salt, created_at FROM users")
            users = cursor.fetchall()
            
            # Write full dump file
            dump_file = "securechat_full.sql"
            with open(dump_file, 'w', encoding='utf-8') as f:
                f.write("-- SecureChat Database Schema + Sample Data\n")
                f.write("-- Course: CS-3002 Information Security\n")
                f.write("-- Student: Aqib Mehmood Qureshi (22P-9430)\n")
                f.write("-- Date: November 16, 2025\n\n")
                
                f.write("-- Drop database if exists\n")
                f.write("DROP DATABASE IF EXISTS securechat;\n\n")
                
                f.write("-- Create database\n")
                f.write("CREATE DATABASE securechat CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n")
                f.write("USE securechat;\n\n")
                
                f.write("-- Users table\n")
                f.write(create_table_stmt + ";\n\n")
                
                f.write("-- Sample user data\n")
                f.write("-- Note: Passwords are salted SHA-256 hashes, NOT plaintext\n\n")
                
                for user in users:
                    user_id, email, username, pwd_hash, salt, created_at = user
                    f.write(f"INSERT INTO users (id, email, username, password_hash, salt, created_at) VALUES\n")
                    f.write(f"  ({user_id}, '{email}', '{username}', '{pwd_hash}', '{salt}', '{created_at}');\n\n")
                
                f.write("-- End of dump\n")
            
            print(f"  ✓ Full dump exported to: {dump_file}")
            print(f"  ✓ Total users: {len(users)}")
            
            # Show sample users
            print("\n  Sample Users:")
            for user in users[:5]:  # Show first 5
                print(f"    - {user[1]} ({user[2]})")
                
    finally:
        conn.close()

def main():
    print("="*60)
    print("MySQL Database Export Tool")
    print("="*60)
    
    try:
        # Check if database is accessible
        conn = pymysql.connect(**DB_CONFIG)
        conn.close()
        print("✓ Database connection successful\n")
    except Exception as e:
        print(f"✗ Database connection failed: {e}")
        print("\nPlease ensure MySQL is running and credentials in .env are correct.")
        return
    
    # Create sample users if needed
    choice = input("Create sample users first? (y/n): ").strip().lower()
    if choice == 'y':
        create_sample_users()
    
    # Export schema only
    export_schema()
    
    # Export schema + data
    export_with_data()
    
    print("\n" + "="*60)
    print("✓ Export completed successfully!")
    print("="*60)
    print("\nFiles created:")
    print("  1. securechat_schema.sql - Schema only (for documentation)")
    print("  2. securechat_full.sql - Schema + sample data (for testing)")
    print("\nThese files can be included in your assignment submission.")

if __name__ == "__main__":
    main()
