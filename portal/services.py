import datetime
import hashlib
import hmac
import re
from urllib.parse import urlencode
import bcrypt
from django.db import connection


def verify_password(plain: str, stored_hash: str) -> bool:
    if not plain or not stored_hash:
        return False
    normalized = stored_hash.replace('$2y$', '$2b$', 1) if stored_hash.startswith('$2y$') else stored_hash
    try:
        return bcrypt.checkpw(plain.encode('utf-8'), normalized.encode('utf-8'))
    except Exception:
        return False


def make_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode('utf-8'), bcrypt.gensalt(rounds=12)).decode('utf-8')


def sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode('utf-8')).hexdigest()


def rows(sql: str, params=None):
    with connection.cursor() as cur:
        cur.execute(sql, params or [])
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]


def one(sql: str, params=None):
    res = rows(sql, params)
    return res[0] if res else None


def value(sql: str, params=None):
    with connection.cursor() as cur:
        cur.execute(sql, params or [])
        r = cur.fetchone()
        return r[0] if r else None


def execute(sql: str, params=None):
    with connection.cursor() as cur:
        cur.execute(sql, params or [])
        return cur.rowcount


def inr(paise) -> str:
    val = int(paise or 0) / 100.0
    return f"₹{val:,.2f}"


def pad6(num) -> str:
    return str(int(num)).zfill(6)


def fmt_time(t) -> str:
    if isinstance(t, datetime.timedelta):
        total_sec = int(t.total_seconds())
        h = (total_sec // 3600) % 24
        m = (total_sec % 3600) // 60
        s = total_sec % 60
        return f"{h:02d}:{m:02d}:{s:02d}"
    if isinstance(t, datetime.time):
        return t.strftime('%H:%M:%S')
    return str(t)


def fmt_date(d) -> str:
    if isinstance(d, (datetime.date, datetime.datetime)):
        return d.strftime('%Y-%m-%d')
    return str(d)


def fmt_dt(dt) -> str:
    if isinstance(dt, datetime.datetime):
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    return str(dt)


def current_user(request):
    uid = request.session.get('uid')
    if not uid:
        return None
    u = one('SELECT * FROM coe_users WHERE id = %s', [int(uid)])
    if not u:
        request.session.pop('uid', None)
        request.session.pop('auth_hash', None)
        return None
    fp = sha256_hex(u['password_hash'])
    auth_hash = request.session.get('auth_hash', '')
    if not auth_hash or not hmac.compare_digest(auth_hash, fp):
        request.session.pop('uid', None)
        request.session.pop('auth_hash', None)
        return None
    request.session['auth_hash'] = fp
    return u


def audit(request, action: str, detail: str):
    uid = request.session.get('uid')
    execute('INSERT INTO coe_audit(user_id, action, detail) VALUES(%s, %s, %s)', [uid, action, detail])


def inp(post, key: str, max_len: int = 190) -> str:
    v = str(post.get(key, '')).strip()
    if not v or len(v) > max_len:
        raise ValueError(f"Please enter a valid {key.replace('_', ' ')}.")
    return v


def integer(post, key: str, min_val: int = 1, max_val: int = 1000000) -> int:
    s = str(post.get(key, '')).strip()
    if not re.fullmatch(r'\d+', s) or int(s) < min_val or int(s) > max_val:
        raise ValueError(f"Invalid {key.replace('_', ' ')}.")
    return int(s)


def money_input(post, key: str) -> int:
    s = inp(post, key, 15)
    if not re.fullmatch(r'\d{1,8}(?:\.\d{1,2})?', s):
        raise ValueError('Enter a valid amount with up to two decimal places.')
    parts = s.split('.')
    rupees = int(parts[0])
    paise = int((parts[1] if len(parts) > 1 else '').ljust(2, '0'))
    return rupees * 100 + paise


def decimal_input(post, key: str, min_val: float, max_val: float) -> float:
    s = inp(post, key, 12)
    try:
        val = float(s)
    except ValueError:
        raise ValueError(f"Invalid {key.replace('_', ' ')}.")
    if val < min_val or val > max_val:
        raise ValueError(f"Invalid {key.replace('_', ' ')}.")
    return round(val, 2)


def day_input(post, key: str) -> str:
    s = inp(post, key, 10)
    try:
        d = datetime.date.fromisoformat(s)
    except ValueError:
        raise ValueError('Invalid date.')
    if d.isoformat() != s:
        raise ValueError('Invalid date.')
    return s


def choose(post, key: str, allowed) -> str:
    s = inp(post, key)
    if s not in allowed:
        raise ValueError(f"Invalid {key.replace('_', ' ')}.")
    return s


def get_batch(bid: int, lock: bool = False):
    sql = 'SELECT b.*, c.title, c.domain FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id WHERE b.id = %s'
    if lock:
        sql += ' FOR UPDATE'
    b = one(sql, [bid])
    if not b:
        raise ValueError('Batch not found.')
    b['start_date_str'] = fmt_date(b['start_date'])
    b['end_date_str'] = fmt_date(b['end_date'])
    b['registration_deadline_str'] = fmt_date(b['registration_deadline'])
    b['fee_inr'] = inr(b['fee_paise'])
    b['fee_decimal'] = f"{int(b['fee_paise']) / 100:.2f}"
    return b


def lock_academic(bid: int):
    cnt = value(
        'SELECT COUNT(*) FROM coe_certificates c JOIN coe_enrollments e ON e.id = c.enrollment_id WHERE e.batch_id = %s AND c.revoked_at IS NULL',
        [bid],
    )
    if cnt:
        raise ValueError('Revoke issued certificates for this batch before changing academic or payment records.')


def get_coordinator(bid: int):
    exists = value(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'coe_batch_coordinators'"
    )
    if not exists:
        return {'name': '', 'designation': 'COE / Batch Coordinator'}
    c = one('SELECT name, designation FROM coe_batch_coordinators WHERE batch_id = %s', [bid])
    return c or {'name': '', 'designation': 'COE / Batch Coordinator'}


def stats(eid: int):
    e = one(
        """SELECT e.*, u.name, u.email, u.phone, u.institute, u.qualification, u.address,
                  b.code, b.start_date, b.end_date, b.status AS batch_status, b.attendance_min, b.pass_min, c.title
           FROM coe_enrollments e
           JOIN coe_users u ON u.id = e.user_id
           JOIN coe_batches b ON b.id = e.batch_id
           JOIN coe_courses c ON c.id = b.course_id
           WHERE e.id = %s""",
        [eid],
    )
    if not e:
        raise ValueError('Registration not found.')

    today = datetime.date.today().isoformat()
    e['reg_no'] = f"COE-R{pad6(e['id'])}"
    e['start_date_str'] = fmt_date(e['start_date'])
    e['end_date_str'] = fmt_date(e['end_date'])
    e['registered_at_str'] = fmt_dt(e['registered_at'])
    e['paid'] = int(value('SELECT COALESCE(SUM(amount_paise), 0) FROM coe_payments WHERE enrollment_id = %s AND voided_at IS NULL', [eid]) or 0)
    e['balance_paise'] = int(e['fee_paise']) - e['paid']
    e['fee_inr'] = inr(e['fee_paise'])
    e['paid_inr'] = inr(e['paid'])
    e['balance_inr'] = inr(e['balance_paise'])

    e['held'] = int(value('SELECT COUNT(*) FROM coe_sessions WHERE batch_id = %s AND held = 1', [e['batch_id']]) or 0)
    e['present'] = int(
        value(
            'SELECT COUNT(*) FROM coe_attendance a JOIN coe_sessions s ON s.id = a.session_id WHERE a.enrollment_id = %s AND a.present = 1 AND s.held = 1',
            [eid],
        )
        or 0
    )
    e['attendance'] = (100.0 * e['present'] / e['held']) if e['held'] else 0.0

    e['exam'] = one(
        'SELECT x.*, m.marks FROM coe_exams x LEFT JOIN coe_marks m ON m.exam_id = x.id AND m.enrollment_id = %s WHERE x.batch_id = %s',
        [eid, e['batch_id']],
    )
    if e['exam'] and e['exam']['marks'] is not None:
        e['score'] = 100.0 * float(e['exam']['marks']) / float(e['exam']['max_marks'])
    else:
        e['score'] = None

    e['certificate'] = one('SELECT * FROM coe_certificates WHERE enrollment_id = %s', [eid])
    if e['certificate']:
        e['certificate']['cert_no'] = f"COE-{pad6(e['certificate']['id'])}"
        e['certificate']['issued_at_str'] = fmt_dt(e['certificate']['issued_at'])
        e['certificate']['issued_date_str'] = fmt_date(e['certificate']['issued_at'])

    reasons = []
    if e['status'] != 'registered':
        reasons.append('Registration cancelled')
    if e['batch_status'] != 'completed' or e['end_date_str'] > today:
        reasons.append('Batch not completed')
    if value('SELECT COUNT(*) FROM coe_sessions WHERE batch_id = %s AND held = 0', [e['batch_id']]):
        reasons.append('Scheduled sessions not finalised')
    if not e['held'] or e['attendance'] + 0.00001 < float(e['attendance_min']):
        reasons.append('Attendance requirement not met')
    exam_date_str = fmt_date(e['exam']['exam_date']) if e['exam'] else '9999-12-31'
    if e['score'] is None or e['score'] + 0.00001 < float(e['pass_min']) or exam_date_str > today:
        reasons.append('Pass requirement not met')
    if e['paid'] < int(e['fee_paise']):
        reasons.append('Fees outstanding')
    e['reasons'] = reasons

    if e['certificate'] and not e['certificate']['revoked_at']:
        e['cert_status'] = 'Released'
    elif reasons:
        e['cert_status'] = 'Not eligible'
    else:
        e['cert_status'] = 'Eligible'

    return e


def filter_register(query_dict):
    try:
        bid = max(0, int(query_dict.get('batch', 0) or 0))
    except ValueError:
        bid = 0
    try:
        course_id = max(0, int(query_dict.get('course', 0) or 0))
    except ValueError:
        course_id = 0

    status = query_dict.get('status', 'registered')
    if status not in ('registered', 'cancelled', 'all'):
        status = 'registered'

    search = str(query_dict.get('q', '')).strip()[:190]
    fee_filter = query_dict.get('fees', 'all')
    if fee_filter not in ('all', 'outstanding', 'paid'):
        fee_filter = 'all'

    conditions = []
    args = []
    if bid:
        conditions.append('e.batch_id = %s')
        args.append(bid)
    if course_id:
        conditions.append('b.course_id = %s')
        args.append(course_id)
    if status != 'all':
        conditions.append('e.status = %s')
        args.append(status)
    if search != '':
        conditions.append('(LOCATE(%s, u.name) > 0 OR LOCATE(%s, u.email) > 0 OR LOCATE(%s, u.phone) > 0 OR CAST(e.id AS CHAR) = %s)')
        args.extend([search, search, search, search])

    paid_sql = '(SELECT COALESCE(SUM(p.amount_paise), 0) FROM coe_payments p WHERE p.enrollment_id = e.id AND p.voided_at IS NULL)'
    if fee_filter == 'outstanding':
        conditions.append(f'e.fee_paise > {paid_sql}')
    elif fee_filter == 'paid':
        conditions.append(f'e.fee_paise <= {paid_sql}')

    where = (' WHERE ' + ' AND '.join(conditions)) if conditions else ''
    reg_rows = rows(
        f'SELECT e.id FROM coe_enrollments e JOIN coe_users u ON u.id = e.user_id JOIN coe_batches b ON b.id = e.batch_id{where} ORDER BY e.batch_id, e.id',
        args,
    )
    enrolled_stats = [stats(int(r['id'])) for r in reg_rows]

    batches_list = rows('SELECT id, code FROM coe_batches ORDER BY id DESC')
    courses_list = rows('SELECT id, title FROM coe_courses ORDER BY title')
    filter_query = urlencode({'batch': bid, 'course': course_id, 'status': status, 'q': search, 'fees': fee_filter})

    return {
        'bid': bid,
        'course_id': course_id,
        'status': status,
        'search': search,
        'fee_filter': fee_filter,
        'register_rows': enrolled_stats,
        'batches_list': batches_list,
        'courses_list': courses_list,
        'filter_query': filter_query,
    }
