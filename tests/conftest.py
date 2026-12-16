import os

# app.database requires DB settings at import time. The tests never touch a
# real database (they override get_db with in-memory SQLite), so harmless
# defaults let `pytest` run on a fresh checkout without a .env file.
for key, value in {
    "DB_USER": "test",
    "DB_PASSWORD": "test",
    "DB_HOST": "localhost",
    "DB_PORT": "5432",
    "DB_NAME": "test",
}.items():
    os.environ.setdefault(key, value)
