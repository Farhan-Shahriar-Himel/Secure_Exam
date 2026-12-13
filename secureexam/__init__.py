from __future__ import annotations
import json, os, secrets
from functools import wraps
from pathlib import Path
from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from .db import get_db, init_db
from .crypto import (aes_decrypt, aes_encrypt, elgamal_sign, elgamal_verify,
    factor_by_trial_division, generate_elgamal_keypair, generate_rsa_keypair,
    recover_rsa_private, rsa_decrypt_bytes, rsa_encrypt_bytes, sha256_hex)


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32),
        DATABASE=os.environ.get('DATABASE', str(Path(app.instance_path) / 'secureexam.sqlite3')),
        MAX_CONTENT_LENGTH=int(os.environ.get('MAX_CONTENT_LENGTH', 16 * 1024 * 1024)),
    )
    if test_config:
        app.config.update(test_config)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    init_db(app)

    @app.before_request
    def load_user():
        g.user = None
        if session.get('user_id'):
            g.user = get_db().execute('SELECT id, name, role FROM users WHERE id=?', (session['user_id'],)).fetchone()

    def login_required(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not g.user:
                flash('Please sign in to continue.', 'warning')
                return redirect(url_for('login'))
            return fn(*args, **kwargs)
        return wrapped

    def roles_required(*roles):
        def decorator(fn):
            @wraps(fn)
            @login_required
            def wrapped(*args, **kwargs):
                if g.user['role'] not in roles:
                    abort(403)
                return fn(*args, **kwargs)
            return wrapped
        return decorator

    def parse_private_key(upload, expected):
        if not upload or not upload.filename:
            raise ValueError('Select your downloaded private-key JSON file.')
        try:
            data = json.loads(upload.read().decode('utf-8'))
        except Exception as exc:
            raise ValueError('The private-key file is not valid JSON.') from exc
        if data.get('type') != expected:
            raise ValueError(f'This operation requires a {expected} private-key file.')
        return data

    @app.get('/')
    def index():
        if not g.user:
            return render_template('landing.html')
        return redirect(url_for({'teacher':'teacher_dashboard','controller':'controller_dashboard','attacker':'attacker_dashboard'}[g.user['role']]))

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if request.method == 'POST':
            name = request.form.get('name','').strip()
            password = request.form.get('password','')
            role = request.form.get('role','')
            key_size = request.form.get('key_size','2048')
            if len(name) < 2 or len(password) < 8 or role not in ('teacher','controller','attacker'):
                flash('Enter a name, a password of at least 8 characters, and a valid role.', 'danger')
                return render_template('register.html')
            if role == 'controller' and key_size not in ('48','2048'):
                flash('Choose a supported RSA key size.', 'danger')
                return render_template('register.html')
            if role != 'controller':
                key_size = '2048'
            db = get_db()
            if db.execute('SELECT id FROM users WHERE lower(name)=lower(?)', (name,)).fetchone():
                flash('That account name is already registered.', 'danger')
                return render_template('register.html')
            # Key generation is deliberately visible and performed by our own implementation.
            rsa = None if role == 'attacker' else generate_rsa_keypair(int(key_size))
            elgamal = generate_elgamal_keypair() if role == 'teacher' else None
            rsa_public = {'n': rsa['n'], 'e': rsa['e']} if rsa else None
            elgamal_public = {'p':elgamal['p'],'g':elgamal['g'],'y':elgamal['y']} if elgamal else None
            cur = db.execute('INSERT INTO users(name,password_hash,role,rsa_public,elgamal_public,key_bits) VALUES(?,?,?,?,?,?)',
                (name, generate_password_hash(password), role,
                 json.dumps(rsa_public) if rsa_public else None,
                 json.dumps(elgamal_public) if elgamal_public else None,
                 int(key_size) if rsa else None))
            db.commit()
            private = {}
            if rsa:
                private['rsa'] = {k:str(v) for k,v in rsa.items()}
            if elgamal:
                private['elgamal'] = {k:str(v) for k,v in elgamal.items()}
            if private:
                payload = {'type': 'secureexam-private-key', 'account': name, 'role': role,
                           'created_at': __import__('datetime').datetime.now().astimezone().isoformat(),
                           'private_key': private['rsa'] if role == 'controller' else private['elgamal']}
                # Teacher's RSA key is also provided separately, matching the project requirement.
                if role == 'teacher':
                    payload['rsa_private_key'] = private['rsa']
                    payload['elgamal_private_key'] = private['elgamal']
                from io import BytesIO
                response = send_file(BytesIO(json.dumps(payload, indent=2).encode()), mimetype='application/json',
                    as_attachment=True, download_name=secure_filename(name.lower().replace(' ','_')) + '_private_keys.json')
                response.headers['X-SecureExam-Account-Created'] = 'true'
                return response
            flash('Attacker account created. You can now sign in.', 'success')
            return redirect(url_for('login'))
        return render_template('register.html')

    @app.route('/login', methods=['GET','POST'])
    def login():
        if request.method == 'POST':
            user = get_db().execute('SELECT * FROM users WHERE lower(name)=lower(?)', (request.form.get('name','').strip(),)).fetchone()
            if user and check_password_hash(user['password_hash'], request.form.get('password','')):
                session.clear(); session['user_id'] = user['id']
                flash(f'Welcome back, {user["name"]}.', 'success')
                return redirect(url_for('index'))
            flash('Incorrect account name or password.', 'danger')
        return render_template('login.html')

    @app.post('/logout')
    def logout():
        session.clear(); flash('You have signed out.', 'success'); return redirect(url_for('index'))

    @app.get('/teacher')
    @roles_required('teacher')
    def teacher_dashboard():
        controllers = get_db().execute("SELECT id,name,key_bits FROM users WHERE role='controller' ORDER BY name").fetchall()
        sent = get_db().execute('SELECT p.*,u.name AS receiver FROM papers p JOIN users u ON u.id=p.receiver_id WHERE p.sender_id=? ORDER BY p.created_at DESC', (g.user['id'],)).fetchall()
        return render_template('teacher.html', controllers=controllers, papers=sent)

    @app.post('/upload')
    @roles_required('teacher')
    def upload_paper():
        file = request.files.get('paper')
        if not file or not file.filename:
            flash('Choose a question-paper file first.', 'danger'); return redirect(url_for('teacher_dashboard'))
        filename = secure_filename(file.filename)
        if not filename:
            flash('The filename is not valid.', 'danger'); return redirect(url_for('teacher_dashboard'))
        content = file.read()
        if not content:
            flash('The selected file is empty.', 'danger'); return redirect(url_for('teacher_dashboard'))
        receiver = get_db().execute("SELECT * FROM users WHERE id=? AND role='controller'", (request.form.get('receiver_id'),)).fetchone()
        if not receiver:
            flash('Select a valid Exam Controller.', 'danger'); return redirect(url_for('teacher_dashboard'))
        try:
            teacher_private = parse_private_key(request.files.get('teacher_key'), 'secureexam-private-key')
            if 'elgamal_private_key' not in teacher_private:
                raise ValueError('Teacher key file must contain the ElGamal private key.')
            elgamal_private = {k:int(v) for k,v in teacher_private['elgamal_private_key'].items()}
            # Verify that the uploaded signing key belongs to the logged-in teacher.
            pub = json.loads(get_db().execute('SELECT elgamal_public FROM users WHERE id=?',(g.user['id'],)).fetchone()['elgamal_public'])
            if pow(pub['g'], elgamal_private['x'], pub['p']) != pub['y']:
                raise ValueError('This ElGamal private key does not belong to your account.')
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            flash(str(exc), 'danger'); return redirect(url_for('teacher_dashboard'))
        digest = sha256_hex(content)
        signature = elgamal_sign(digest, elgamal_private)
        encrypted = aes_encrypt(content)
        aes_key = bytes.fromhex(encrypted.pop('key'))
        controller_pub = json.loads(receiver['rsa_public'])
        key_blocks = rsa_encrypt_bytes(aes_key, int(controller_pub['n']), int(controller_pub['e']))
        db = get_db()
        cur = db.execute('''INSERT INTO papers(filename,sender_id,receiver_id,sha256,signature,elgamal_public,
            ciphertext,nonce,tag,encrypted_aes_key,controller_n,controller_e,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))''',
            (filename,g.user['id'],receiver['id'],digest,json.dumps(signature),json.dumps(pub),
             encrypted['ciphertext'],encrypted['nonce'],encrypted['tag'],json.dumps(key_blocks),
             str(controller_pub['n']),str(controller_pub['e'])))
        paper_id = cur.lastrowid
        db.execute('INSERT INTO interceptions(paper_id) VALUES(?)',(paper_id,))
        db.commit()
        return render_template('upload_result.html', paper_id=paper_id, filename=filename, digest=digest, signature=signature, receiver=receiver['name'], key_bits=receiver['key_bits'])

    @app.get('/controller')
    @roles_required('controller')
    def controller_dashboard():
        papers = get_db().execute('''SELECT p.*,u.name AS sender FROM papers p JOIN users u ON u.id=p.sender_id
            WHERE p.receiver_id=? ORDER BY p.created_at DESC''',(g.user['id'],)).fetchall()
        return render_template('controller.html', papers=papers)

    @app.post('/open/<int:paper_id>')
    @roles_required('controller')
    def open_paper(paper_id):
        paper = get_db().execute('SELECT * FROM papers WHERE id=? AND receiver_id=?',(paper_id,g.user['id'])).fetchone()
        if not paper: abort(404)
        # A missing/wrong private-key file is an operator error, not evidence of tampering.
        try:
            private = parse_private_key(request.files.get('controller_key'), 'secureexam-private-key')
            rsa_data = private['private_key']
            rsa = {k:int(v) for k,v in rsa_data.items() if k in ('n','e','d','p','q')}
            if rsa.get('n') != int(paper['controller_n']) or rsa.get('e') != int(paper['controller_e']):
                raise ValueError('The selected RSA private key does not match this paper’s recipient.')
        except Exception as exc:
            flash(f'Private-key error: {str(exc)} The paper status was not changed.', 'danger')
            return redirect(url_for('controller_dashboard'))
        try:
            blocks = json.loads(paper['encrypted_aes_key'])
            aes_key = rsa_decrypt_bytes(blocks,rsa,use_crt=True)
            plaintext = aes_decrypt(paper['ciphertext'],paper['nonce'],paper['tag'],aes_key)
            digest = sha256_hex(plaintext)
            hash_ok = secrets.compare_digest(digest,paper['sha256'])
            sig_ok = elgamal_verify(digest,json.loads(paper['signature']),json.loads(paper['elgamal_public']))
        except Exception as exc:
            # Authentication/decryption failures indicate the intercepted/stored payload is unusable.
            get_db().execute("UPDATE papers SET status='Tampered' WHERE id=?",(paper_id,)); get_db().commit()
            flash(f'Cryptographic decryption/authentication failed: {str(exc)}. Marked Tampered; plaintext was not released.', 'danger')
            return redirect(url_for('controller_dashboard'))
        if not (hash_ok and sig_ok):
            get_db().execute("UPDATE papers SET status='Tampered' WHERE id=?",(paper_id,)); get_db().commit()
            flash('SHA-256 hash or ElGamal signature verification failed. Marked Tampered; plaintext was not released.', 'danger')
            return redirect(url_for('controller_dashboard'))
        get_db().execute("UPDATE papers SET status='Verified' WHERE id=?",(paper_id,)); get_db().commit()
        from io import BytesIO
        flash('Verified: RSA AES-key decryption used CRT; AES-GCM authentication passed; SHA-256 matches; ElGamal signature is valid. Your paper download has started.', 'success')
        response = send_file(BytesIO(plaintext),as_attachment=True,download_name=paper['filename'],mimetype='application/octet-stream')
        response.headers['X-SecureExam-Verification'] = 'Verified'
        response.headers['X-SecureExam-Hash-Valid'] = str(hash_ok).lower()
        response.headers['X-SecureExam-Signature-Valid'] = str(sig_ok).lower()
        return response

    @app.get('/attacker')
    @roles_required('attacker')
    def attacker_dashboard():
        rows = get_db().execute('''SELECT i.id AS interception_id,p.id AS paper_id,p.filename,p.ciphertext,p.nonce,p.tag,
            p.encrypted_aes_key,p.controller_n,p.controller_e,p.created_at,u.name AS receiver,u.key_bits
            FROM interceptions i JOIN papers p ON p.id=i.paper_id JOIN users u ON u.id=p.receiver_id
            ORDER BY p.created_at DESC''').fetchall()
        return render_template('attacker.html', interceptions=rows)

    @app.post('/attack/<int:paper_id>')
    @roles_required('attacker')
    def attack(paper_id):
        paper = get_db().execute('''SELECT p.*,u.name AS receiver,u.key_bits FROM papers p JOIN users u ON u.id=p.receiver_id WHERE p.id=?''',(paper_id,)).fetchone()
        if not paper: abort(404)
        n,e = int(paper['controller_n']),int(paper['controller_e'])
        result = factor_by_trial_division(n, timeout_seconds=60.0)
        details = {'paper_id':paper_id,'n_bits':n.bit_length(),'elapsed':round(result['elapsed'],4),'factored':result['factored']}
        if result['factored']:
            p,q = result['p'],result['q']
            private = recover_rsa_private(n,e,p,q)
            key = rsa_decrypt_bytes(json.loads(paper['encrypted_aes_key']),private,use_crt=False)
            details.update({'p':str(p),'q':str(q),'d':str(private['d']),'recovered_aes_key':key.hex()})
            try:
                recovered = aes_decrypt(paper['ciphertext'],paper['nonce'],paper['tag'],key)
                if recovered.startswith(b'%PDF'):
                    details['recovered_paper'] = '[PDF file recovered successfully. The binary document is not rendered as plain text.]'
                else:
                    details['recovered_paper'] = recovered.decode('utf-8',errors='replace')[:12000]
                details['recovered_bytes'] = len(recovered)
                details['result'] = 'Broken — AES key and paper recovered.'
            except Exception:
                details['result'] = 'RSA factored, but the intercepted AES payload could not be authenticated.'
        else:
            details['result'] = 'Secure — not factored within the 60-second demonstration limit.'
            details['estimate'] = 'For a balanced 2048-bit RSA modulus, trial division would require on the order of 2^1024 candidate divisions.'
        return render_template('attack_result.html', paper=paper, details=details)

    @app.errorhandler(413)
    def too_large(_):
        flash('File is too large. The maximum upload size is 16 MB.', 'danger')
        return redirect(request.referrer or url_for('index'))

    return app
