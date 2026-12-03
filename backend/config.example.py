# ============================================================================
# Written by: Samip Kafle
# Date: Wed Dec 02 2026
# Description: Example local MariaDB configuration and optional backend AI cap.
# ============================================================================



# Connection settings for the optional self-hosted database.
DATABASE = {
    "host": "YOUR-HOME-SERVER-HOST-OR-IP",
    "port": 3306,
    "user": "wam",
    "password": "CHANGE_ME",
    "database": "wam",
}

# Shared server-side daily cap on optional AI calls. 0 (or less) = no limit.
# Use a positive value to enable the backend worker's daily request cap.
AI_DAILY_LIMIT = 0
