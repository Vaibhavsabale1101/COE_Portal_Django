# COE_Portal_Django
COE Portal


## Database Setup

Every developer must create the MySQL database before running the Django application.

### Step 1: Create the database

```sql
CREATE DATABASE coe_portal;
```

### Step 2: Create database tables

Open MySQL Command Line and execute:

```sql
USE coe_portal;
SOURCE database/coe_portal_fresh_schema.sql;
```

Alternatively, run the SQL file using MySQL Workbench.

### Step 3: Run Django migrations

```bash
python manage.py migrate
```

### Step 4: Start the server

```bash
python manage.py runserver
```

**Note:** The SQL file creates the application database structure. Each developer must configure their own MySQL credentials in the Django settings or environment variables.