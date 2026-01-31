import csv
import io
import json
import os
import secrets
import time
import uuid
from datetime import datetime

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
    flash,
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config

# Initialize app and db
app = Flask(__name__)
app.config.from_object(Config)
db = SQLAlchemy(app)

# Simple in-memory rate limiter: api_key_prefix -> list[timestamps]
rate_limiter = {}


class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_uuid = db.Column(db.String(36), unique=True, nullable=False)
    name = db.Column(db.String(255), nullable=False)
    roll_number = db.Column(db.String(128), unique=True)
    enrollment_number = db.Column(db.String(128), unique=True)
    barcode_value = db.Column(db.String(255), unique=True, nullable=False)
    qr_value = db.Column(db.String(255), unique=True, nullable=False)
    barcode_image_path = db.Column(db.String(255))
    qr_image_path = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ApiKey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    key_prefix = db.Column(db.String(12), nullable=False, unique=True)
    key_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ApiLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    api_key_id = db.Column(db.Integer, db.ForeignKey('api_key.id'))
    key_prefix = db.Column(db.String(12))
    barcode_requested = db.Column(db.String(255))
    result = db.Column(db.String(32))
    remote_addr = db.Column(db.String(64))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    api_key = db.relationship('ApiKey', backref=db.backref('logs', lazy=True))


def ensure_dirs():
    os.makedirs('static/generated/barcodes', exist_ok=True)
    os.makedirs('static/generated/qrcodes', exist_ok=True)


@app.context_processor
def inject_now():
    return {'now': datetime.utcnow()}


def generate_artifacts(student):
    """Generate barcode and QR image files for a student."""
    ensure_dirs()
    try:
        import qrcode
        from qrcode.image.pil import PilImage
        from barcode import Code128
        from barcode.writer import ImageWriter
    except ImportError:  # pragma: no cover - handled by requirements
        raise RuntimeError("Missing barcode/qrcode dependencies. Install from requirements.txt")

    base_path = app.root_path
    qr_dir = os.path.join(base_path, 'static', 'generated', 'qrcodes')
    bc_dir = os.path.join(base_path, 'static', 'generated', 'barcodes')
    os.makedirs(qr_dir, exist_ok=True)
    os.makedirs(bc_dir, exist_ok=True)

    payload = {
        "provider": "ExternalBarcodeService",
        "student_id": student.student_uuid,
        "identity": student.roll_number or student.enrollment_number,
    }
    encoded = json.dumps(payload, separators=(',', ':'), sort_keys=True)

    # QR code
    qr = qrcode.QRCode(version=1, box_size=10, border=4, error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(encoded)
    qr.make(fit=True)
    qr_img: PilImage = qr.make_image(fill_color="black", back_color="white")
    qr_fs_path = os.path.join(qr_dir, f"{student.student_uuid}.png")
    try:
        qr_img.save(qr_fs_path)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"Failed to write QR image: {exc}. Ensure Pillow is installed.") from exc
    student.qr_image_path = f"static/generated/qrcodes/{student.student_uuid}.png"

    # Barcode (Code128)
    barcode_obj = Code128(encoded, writer=ImageWriter())
    barcode_fs_path = os.path.join(bc_dir, f"{student.student_uuid}.png")
    barcode_obj.save(barcode_fs_path)
    student.barcode_image_path = f"static/generated/barcodes/{student.student_uuid}.png"


def create_student(name: str, roll_number: str | None, enrollment_number: str | None) -> Student:
    if not name or not (roll_number or enrollment_number):
        raise ValueError("Name and roll/enrollment are required")

    # check duplicates
    if roll_number and Student.query.filter_by(roll_number=roll_number).first():
        raise ValueError("Duplicate roll number")
    if enrollment_number and Student.query.filter_by(enrollment_number=enrollment_number).first():
        raise ValueError("Duplicate enrollment number")

    student_uuid = str(uuid.uuid4())
    barcode_value = student_uuid
    qr_value = student_uuid

    student = Student(
        student_uuid=student_uuid,
        name=name.strip(),
        roll_number=roll_number.strip() if roll_number else None,
        enrollment_number=enrollment_number.strip() if enrollment_number else None,
        barcode_value=barcode_value,
        qr_value=qr_value,
    )
    db.session.add(student)
    db.session.commit()

    generate_artifacts(student)
    db.session.commit()
    return student


def verify_admin(username: str, password: str) -> bool:
    return username == app.config['ADMIN_USERNAME'] and check_password_hash(
        app.config['ADMIN_PASSWORD_HASH'], password
    )


def generate_api_key(name: str) -> tuple[str, ApiKey]:
    raw_key = f"sk_live_{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:10]
    api_key = ApiKey(name=name, key_prefix=key_prefix, key_hash=generate_password_hash(raw_key))
    db.session.add(api_key)
    db.session.commit()
    return raw_key, api_key


def check_api_key(raw_key: str) -> tuple[ApiKey | None, str]:
    if not raw_key:
        return None, 'missing_key'
    prefix = raw_key[:10]
    api_key = ApiKey.query.filter_by(key_prefix=prefix).first()
    if not api_key:
        return None, 'unknown_prefix'
    if not api_key.is_active:
        return None, 'inactive_key'
    if not check_password_hash(api_key.key_hash, raw_key):
        return None, 'hash_mismatch'
    return api_key, 'ok'


def hit_rate_limit(key_prefix: str) -> bool:
    now = time.time()
    window = app.config['API_RATE_LIMIT_WINDOW']
    max_hits = app.config['API_RATE_LIMIT_MAX']
    hits = rate_limiter.setdefault(key_prefix, [])
    # prune old
    rate_limiter[key_prefix] = [t for t in hits if now - t < window]
    rate_limiter[key_prefix].append(now)
    return len(rate_limiter[key_prefix]) > max_hits


@app.route('/')
def dashboard():
    student_count = Student.query.count()
    api_key_count = ApiKey.query.count()
    recent_logs = ApiLog.query.order_by(ApiLog.created_at.desc()).limit(10).all()
    return render_template('dashboard.html', student_count=student_count, api_key_count=api_key_count, recent_logs=recent_logs)


@app.route('/students', methods=['GET', 'POST'])
def students():
    if request.method == 'POST':
        name = request.form.get('name')
        roll = request.form.get('roll_number') or None
        enrollment = request.form.get('enrollment_number') or None
        try:
            create_student(name, roll, enrollment)
            flash('Student added and codes generated.', 'success')
        except Exception as exc:  # noqa: BLE001
            flash(str(exc), 'danger')
        return redirect(url_for('students'))
    all_students = Student.query.order_by(Student.created_at.desc()).all()
    return render_template('students.html', students=all_students)


@app.route('/students/upload', methods=['POST'])
def upload_students():
    file = request.files.get('file')
    if not file:
        flash('CSV file missing', 'danger')
        return redirect(url_for('students'))

    added = 0
    skipped = 0
    try:
        stream = io.StringIO(file.stream.read().decode('utf-8'))
        reader = csv.DictReader(stream)
        for row in reader:
            name = (row.get('name') or '').strip()
            roll = (row.get('roll_number') or '').strip() or None
            enrollment = (row.get('enrollment_number') or '').strip() or None
            if not name or not (roll or enrollment):
                skipped += 1
                continue
            try:
                create_student(name, roll, enrollment)
                added += 1
            except Exception:
                skipped += 1
    except Exception as exc:  # noqa: BLE001
        flash(f'CSV parse error: {exc}', 'danger')
        return redirect(url_for('students'))

    flash(f'Upload done. Added {added}, skipped {skipped}.', 'info')
    return redirect(url_for('students'))


@app.route('/api-keys', methods=['GET', 'POST'])
def api_keys():
    new_key = None
    if request.method == 'POST':
        name = request.form.get('name') or 'Untitled'
        raw_key, _ = generate_api_key(name)
        new_key = raw_key
        flash('API key created. Copy the full value now; it will not be shown again.', 'warning')
    keys = ApiKey.query.order_by(ApiKey.created_at.desc()).all()
    return render_template('api_keys.html', keys=keys, new_key=new_key)


@app.route('/api-keys/<int:key_id>/toggle', methods=['POST'])
def toggle_api_key(key_id):
    api_key = ApiKey.query.get_or_404(key_id)
    api_key.is_active = not api_key.is_active
    db.session.commit()
    flash('API key status updated.', 'info')
    return redirect(url_for('api_keys'))


@app.route('/logs')
def logs():
    entries = ApiLog.query.order_by(ApiLog.created_at.desc()).limit(200).all()
    return render_template('logs.html', entries=entries)


@app.route('/students/labels/pdf')
def labels_pdf():
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter

    students = Student.query.order_by(Student.name).all()
    y = height - 72
    for student in students:
        if y < 120:
            c.showPage()
            y = height - 72
        c.setFont("Helvetica-Bold", 12)
        c.drawString(72, y, student.name)
        c.setFont("Helvetica", 10)
        ident = student.roll_number or student.enrollment_number or 'N/A'
        c.drawString(72, y - 14, f"ID: {ident}")
        # Embed barcode/qr images if exist
        if student.barcode_image_path and os.path.exists(student.barcode_image_path):
            c.drawImage(student.barcode_image_path, 72, y - 80, width=200, height=60, preserveAspectRatio=True, mask='auto')
        if student.qr_image_path and os.path.exists(student.qr_image_path):
            c.drawImage(student.qr_image_path, 320, y - 80, width=80, height=80, preserveAspectRatio=True, mask='auto')
        c.line(72, y - 90, width - 72, y - 90)
        y -= 110

    c.showPage()
    c.save()
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name='student_labels.pdf', mimetype='application/pdf')


@app.route('/api/v1/resolve-barcode', methods=['POST'])
def resolve_barcode():
    raw_key = request.headers.get('X-API-KEY')
    api_key, key_status = check_api_key(raw_key)
    if not api_key:
        app.logger.warning("API auth failed: status=%s prefix=%s", key_status, (raw_key or '')[:10])
        log_entry = ApiLog(api_key=None, key_prefix=(raw_key or '')[:10], barcode_requested=None, result=f'auth_{key_status}', remote_addr=request.remote_addr)
        db.session.add(log_entry)
        db.session.commit()
        return jsonify({"status": "error", "message": f"Invalid API key ({key_status})"}), 401

    if hit_rate_limit(api_key.key_prefix):
        return jsonify({"status": "error", "message": "Rate limit exceeded"}), 429

    data = request.get_json(silent=True) or {}
    barcode_value = data.get('barcode')
    student = None
    if barcode_value:
        student = Student.query.filter(
            (Student.barcode_value == barcode_value) | (Student.qr_value == barcode_value)
        ).first()

    if not student:
        log_entry = ApiLog(api_key=api_key, key_prefix=api_key.key_prefix, barcode_requested=barcode_value, result='not_found', remote_addr=request.remote_addr)
        db.session.add(log_entry)
        db.session.commit()
        return jsonify({"status": "error", "message": "Barcode not found"}), 404

    log_entry = ApiLog(api_key=api_key, key_prefix=api_key.key_prefix, barcode_requested=barcode_value, result='success', remote_addr=request.remote_addr)
    db.session.add(log_entry)
    db.session.commit()

    return jsonify(
        {
            "status": "success",
            "student": {
                "name": student.name,
                "roll_number": student.roll_number,
                "enrollment_number": student.enrollment_number,
            },
        }
    )


@app.errorhandler(404)
def not_found(_):
    if request.path.startswith('/api/'):
        return jsonify({"status": "error", "message": "Not found"}), 404
    return render_template('404.html'), 404


@app.errorhandler(500)
def server_error(e):
    app.logger.exception(e)
    if request.path.startswith('/api/'):
        return jsonify({"status": "error", "message": "Server error"}), 500
    return render_template('500.html'), 500


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(host='0.0.0.0', port=app.config['PORT'])
