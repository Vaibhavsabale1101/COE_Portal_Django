#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install -r requirements.txt

export COE_DB_PASSWORD="${COE_DB_PASSWORD:-#vaibhav1101}"

mysql -u root -p"$COE_DB_PASSWORD" -e "CREATE DATABASE IF NOT EXISTS coe_portal CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
mysql -u root -p"$COE_DB_PASSWORD" coe_portal < install.sql

python manage.py migrate --fake-initial
python manage.py check

echo "Setup complete. Run: COE_DB_PASSWORD='$COE_DB_PASSWORD' .venv/bin/python manage.py runserver 127.0.0.1:8001"
