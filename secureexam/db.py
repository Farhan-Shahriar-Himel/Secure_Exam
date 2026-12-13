import sqlite3
from flask import current_app, g

SCHEMA = '''
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('teacher','controller','attacker')),
 rsa_public TEXT, elgamal_public TEXT, key_bits INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS papers (
 id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL,
 sender_id INTEGER NOT NULL REFERENCES users(id), receiver_id INTEGER NOT NULL REFERENCES users(id),
 sha256 TEXT NOT NULL, signature TEXT NOT NULL, elgamal_public TEXT NOT NULL,
 ciphertext TEXT NOT NULL, nonce TEXT NOT NULL, tag TEXT NOT NULL,
 encrypted_aes_key TEXT NOT NULL, controller_n TEXT NOT NULL, controller_e TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Verified','Tampered')),
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS interceptions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, paper_id INTEGER NOT NULL UNIQUE REFERENCES papers(id)
);
'''

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(current_app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db

def init_db(app):
    with app.app_context():
        db = get_db(); db.executescript(SCHEMA); db.commit()
        @app.teardown_appcontext
        def close_db(_error=None):
            db = g.pop('db', None)
            if db is not None: db.close()
