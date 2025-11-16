@echo off
REM Import SecureChat database schema into MySQL
REM Make sure MySQL is running first!

echo ============================================================
echo SecureChat Database Setup
echo ============================================================
echo.

REM Check if MySQL is accessible
mysql --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] MySQL command not found in PATH
    echo [!] Please install MySQL or add it to your PATH
    echo.
    echo Common MySQL locations:
    echo   C:\Program Files\MySQL\MySQL Server 8.0\bin
    echo   C:\xampp\mysql\bin
    pause
    exit /b 1
)

echo [*] MySQL found. Attempting to import schema...
echo.

REM Import the schema (will prompt for password)
mysql -u root -p < securechat_schema.sql

if %errorlevel% equ 0 (
    echo.
    echo ============================================================
    echo ✓ Database schema imported successfully!
    echo ============================================================
    echo.
    echo You can now connect with:
    echo   Database: securechat
    echo   Tables: users, sessions, messages
    echo.
) else (
    echo.
    echo [!] Import failed. Make sure MySQL is running.
    echo.
)

pause
