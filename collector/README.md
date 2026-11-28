# Collector

Run in a second terminal (Administrator PowerShell if you want failed-logon detection):

    pip install -r requirements.txt
    $env:SENTINEL_PASSWORD = "<ADMIN_PASSWORD from .env>"
    $env:SENTINEL_CIDR = "192.168.1.0/24"      # your real LAN range
    python collector.py
