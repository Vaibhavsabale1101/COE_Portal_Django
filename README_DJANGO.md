# COE Website + Training Management Portal (Python Django Edition)

Converted 1:1 from `COE_Portal_1.zip` (PHP + MySQL) into **Python Django**, preserving the exact HTML/CSS layout, images, brochures, URLs, database schema (`coe_portal`), bcrypt password compatibility, business rules, and printable A4 receipts/certificates.

## Quick Start on macOS

1. **Create and activate a virtual environment:**
   ```bash
   cd ~/Desktop/COE_Portal_Django
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Database Connection (`coe_config/settings.py`):**
   - Configured by default to connect to your existing `coe_portal` MySQL database (`127.0.0.1:3306`, user `root`, password `your_mysql_root_password`) with `managed = False` so all existing courses, batches, users, payments, marks, and certificates work immediately without re-importing.
   - If setting up on a fresh machine, create the `coe_portal` database and import `install.sql` first.

3. **Run the Django Server:**
   ```bash
   python manage.py runserver 127.0.0.1:8001
   ```
   - **Public Website:** `http://127.0.0.1:8001/`
   - **Training Portal Login:** `http://127.0.0.1:8001/portal/login.php`
   - **Admin Credentials:** `coegpkolhapur@gmail.com`
   - **Student Credentials:** `vaibhavsabale1101@gmail.com` / `sachinpukale` and `sujpawer08@gmail.com` / `sachinpukale`

## Fresh Setup After Cloning from GitHub

1. Clone the repository and enter the directory:
   ```bash
   git clone https://github.com/Vaibhavsabale1101/COE_Portal_Django.git
   cd COE_Portal_Django
   ```
2. Run the automated database and environment setup script:
   ```bash
   COE_DB_PASSWORD='your_mysql_root_password' ./setup.sh
   ```
3. Start the Django development server:
   ```bash
   source .venv/bin/activate
   export COE_DB_PASSWORD='your_mysql_root_password'
   python manage.py runserver 127.0.0.1:8001
   ```
