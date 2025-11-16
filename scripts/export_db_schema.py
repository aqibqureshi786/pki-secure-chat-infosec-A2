#!/usr/bin/env python3
"""
Export MySQL database schema and sample data for SecureChat.
Creates two files:
  - securechat_schema.sql: Database schema only
  - securechat_full.sql: Schema + sample data
"""

import pymysql
from dotenv import load_dotenv
import os

# Load environment variables
load_dotenv()

DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_NAME = os.getenv("DB_NAME", "securechat")

def export_schema():
    """Export database schema only."""
    try:
        conn = pymysql.connect(
            host=DB_HOST,
            user=DB_USER,
            password=DB_PASSWORD,
            database=DB_NAME
        )
        cursor = conn.cursor()
        
        print(f"[*] Connected to MySQL database: {DB_NAME}")
        
        # Get CREATE TABLE statements
        cursor.execute("SHOW TABLES")
        tables = cursor.fetchall()
        
        schema_sql = f"-- SecureChat Database Schema\n"
        schema_sql += f"-- Generated: {os.popen('date /t').read().strip()}\n\n"
        schema_sql += f"CREATE DATABASE IF NOT EXISTS {DB_NAME};\n"
        schema_sql += f"USE {DB_NAME};\n\n"
        
        for (table_name,) in tables:
            cursor.execute(f"SHOW CREATE TABLE {table_name}")
            create_table = cursor.fetchone()[1]
            schema_sql += f"-- Table: {table_name}\n"
            schema_sql += f"{create_table};\n\n"
        
        # Save schema-only file
        schema_file = "securechat_schema.sql"
        with open(schema_file, 'w', encoding='utf-8') as f:
            f.write(schema_sql)
        
        print(f"✓ Schema exported to: {schema_file}")
        
        cursor.close()
        conn.close()
        return True
        
    except Exception as e:
        print(f"[!] Error exporting schema: {e}")
        return False

def export_full():
    """Export schema + sample data."""
    try:
        conn = pymysql.connect(
            host=DB_HOST,
            user=DB_USER,
            password=DB_PASSWORD,
            database=DB_NAME
        )
        cursor = conn.cursor()
        
        # Get CREATE TABLE statements
        cursor.execute("SHOW TABLES")
        tables = cursor.fetchall()
        
        full_sql = f"-- SecureChat Database Full Export (Schema + Data)\n"
        full_sql += f"-- Generated: {os.popen('date /t').read().strip()}\n\n"
        full_sql += f"CREATE DATABASE IF NOT EXISTS {DB_NAME};\n"
        full_sql += f"USE {DB_NAME};\n\n"
        
        for (table_name,) in tables:
            # Schema
            cursor.execute(f"SHOW CREATE TABLE {table_name}")
            create_table = cursor.fetchone()[1]
            full_sql += f"-- Table: {table_name}\n"
            full_sql += f"DROP TABLE IF EXISTS {table_name};\n"
            full_sql += f"{create_table};\n\n"
            
            # Data
            cursor.execute(f"SELECT * FROM {table_name}")
            rows = cursor.fetchall()
            
            if rows:
                cursor.execute(f"DESCRIBE {table_name}")
                columns = [col[0] for col in cursor.fetchall()]
                
                full_sql += f"-- Data for table: {table_name}\n"
                for row in rows:
                    values = []
                    for val in row:
                        if val is None:
                            values.append("NULL")
                        elif isinstance(val, str):
                            # Escape single quotes
                            escaped = val.replace("'", "''")
                            values.append(f"'{escaped}'")
                        else:
                            values.append(str(val))
                    
                    cols = ", ".join(columns)
                    vals = ", ".join(values)
                    full_sql += f"INSERT INTO {table_name} ({cols}) VALUES ({vals});\n"
                
                full_sql += "\n"
        
        # Save full export file
        full_file = "securechat_full.sql"
        with open(full_file, 'w', encoding='utf-8') as f:
            f.write(full_sql)
        
        print(f"✓ Full export (schema + data) saved to: {full_file}")
        
        cursor.close()
        conn.close()
        return True
        
    except Exception as e:
        print(f"[!] Error exporting full database: {e}")
        return False

if __name__ == "__main__":
    print("="*60)
    print("SecureChat Database Export Utility")
    print("="*60)
    print()
    
    success = export_schema()
    if success:
        export_full()
    else:
        print("\n[!] MySQL export failed. This is expected if MySQL is not running.")
        print("[!] The application works without a database for testing.")
