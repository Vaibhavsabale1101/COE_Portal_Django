import csv
import datetime
import json
import os
import re
import secrets
from django.conf import settings
from django.contrib import messages
from django.db import IntegrityError, transaction
from django.http import HttpResponse, HttpResponseForbidden, HttpResponseNotAllowed, HttpResponseNotFound, JsonResponse
from django.shortcuts import redirect, render

from .services import (
    audit,
    choose,
    current_user,
    day_input,
    decimal_input,
    execute,
    filter_register,
    fmt_date,
    fmt_dt,
    fmt_time,
    get_batch,
    get_coordinator,
    inp,
    inr,
    integer,
    lock_academic,
    make_password,
    money_input,
    one,
    pad6,
    rows,
    sha256_hex,
    stats,
    value,
    verify_password,
)


def _require_user(request):
    u = current_user(request)
    if not u:
        return None, redirect('/portal/login.php')
    return u, None


def _is_trainer(u):
    return bool(u and u.get('role') == 'trainer')


def _trainer_batches(u):
    if not _is_trainer(u) or not u.get('id'):
        return []

    _ensure_trainer_courses_table()

    return rows(
        """
        SELECT DISTINCT b.*, c.title AS course_title,
               (SELECT COUNT(*) FROM coe_enrollments e
                WHERE e.batch_id = b.id
                  AND e.status = 'registered') AS enrolled_count
        FROM coe_batches b
        JOIN coe_courses c ON c.id = b.course_id
        INNER JOIN coe_trainer_courses tc
            ON tc.course_id = b.course_id
        WHERE tc.trainer_user_id = %s
        ORDER BY b.id DESC
        """,
        [int(u['id'])],
    )


def _require_admin(request):
    u, resp = _require_user(request)
    if resp:
        return None, resp
    if u['role'] != 'admin':
        return None, HttpResponseForbidden('Staff access required.')
    return u, None


def _require_staff_or_trainer(request):
    u, resp = _require_user(request)
    if resp:
        return None, resp
    if u.get('role') not in ('admin', 'trainer'):
        return None, HttpResponseForbidden('Staff access required.')
    return u, None


def pub_index(request):
    return render(request, 'public/index.html', {'page_title': 'Home'})


def pub_about(request):
    return render(request, 'public/about.html', {'page_title': 'About COE'})


def pub_laboratories(request):
    return render(request, 'public/laboratories.html', {'page_title': 'Laboratories'})


def pub_simulation(request):
    return render(request, 'public/simulation.html', {'page_title': 'Engineering Simulation Lab'})


def pub_additive(request):
    return render(request, 'public/additive.html', {'page_title': 'Additive Manufacturing Lab'})


def pub_esdm(request):
    return render(request, 'public/esdm.html', {'page_title': 'ESDM Lab'})


def pub_courses(request):
    json_path = os.path.join(settings.BASE_DIR, 'static', 'assets', 'courses.json')
    with open(json_path, 'r', encoding='utf-8') as fp:
        raw_courses = json.load(fp)
    groups = []
    for weeks in (3, 6):
        items = []
        for idx, c in enumerate(raw_courses):
            if c['weeks'] == weeks:
                items.append({
                    'num': str((idx % 12) + 1).zfill(2),
                    'domain': c['domain'],
                    'title': c['title'],
                    'fee_fmt': f"{int(c['fee']):,}",
                })
        groups.append({'weeks': weeks, 'items': items})
    return render(request, 'public/courses.html', {'page_title': 'Courses & Training', 'groups': groups})


def pub_projects(request):
    return render(request, 'public/projects.html', {'page_title': 'Projects & Innovation'})


def pub_events(request):
    return render(request, 'public/events.html', {'page_title': 'News & Events'})


def pub_gallery(request):
    return render(request, 'public/gallery.html', {'page_title': 'Gallery'})


def pub_contact(request):
    return render(request, 'public/contact.html', {'page_title': 'Contact Us'})


def portal_setup(request):
    if int(value("SELECT COUNT(*) FROM coe_users WHERE role = 'admin'") or 0) > 0:
        return HttpResponseForbidden('Initial setup is already complete. Sign in at login.php.')
    error = ''
    if request.method == 'POST':
        try:
            key = str(settings.COE_SETUP_KEY)
            submitted_key = str(request.POST.get('setup_key', '')).strip()
            if len(key) < 32 or 'CHANGE_THIS' in key or not secrets.compare_digest(key, submitted_key):
                raise ValueError('Setup key is invalid. Configure a unique secret in settings.py.')
            if int(value("SELECT GET_LOCK('coe_first_admin', 10)") or 0) != 1:
                raise ValueError('Setup is busy. Try again.')
            try:
                if int(value("SELECT COUNT(*) FROM coe_users WHERE role = 'admin'") or 0) > 0:
                    raise ValueError('Setup is already complete.')
                email = inp(request.POST, 'email', 190).lower()
                if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
                    raise ValueError('Invalid email.')
                pw = str(request.POST.get('password', ''))
                if len(pw) < 12 or len(pw) > 72:
                    raise ValueError('Use a password of 12–72 characters.')
                execute(
                    "INSERT INTO coe_users(name, email, password_hash, role, phone) VALUES(%s, %s, %s, 'admin', %s)",
                    [inp(request.POST, 'name', 120), email, make_password(pw), inp(request.POST, 'phone', 25)],
                )
            finally:
                execute("SELECT RELEASE_LOCK('coe_first_admin')")
            messages.success(request, 'Administrator created. Sign in to configure courses and batches.')
            return redirect('/portal/login.php')
        except IntegrityError:
            error = 'Unable to create administrator. Use a unique email and check setup.'
        except ValueError as e:
            error = str(e)
    return render(request, 'portal/setup.html', {'page_title': 'Initial administrator setup', 'error': error})


def portal_login(request):
    if current_user(request):
        return redirect('/portal/')

    portal_type = str(request.GET.get('portal', '')).strip().lower()
    error = ''

    if portal_type not in ('', 'admin', 'trainer', 'student'):
        error = 'Invalid portal selection.'
        portal_type = ''

    if request.method == 'POST':
        try:
            portal_type = str(
                request.POST.get('portal', portal_type)
            ).strip().lower()

            if portal_type not in ('', 'admin', 'trainer', 'student'):
                raise ValueError('Invalid portal selection.')

            email = inp(request.POST, 'email', 190).lower()
            ip = request.META.get('REMOTE_ADDR', '')
            key = sha256_hex(f"{ip}|{email}")

            attempt = one(
                'SELECT * FROM coe_login_attempts WHERE attempt_key = %s',
                [key],
            )

            now_dt = datetime.datetime.now()

            if attempt and attempt['blocked_until'] and attempt['blocked_until'] > now_dt:
                raise ValueError(
                    'Too many attempts. Try again after 15 minutes.'
                )

            u = one(
                'SELECT * FROM coe_users WHERE email = %s',
                [email],
            )

            pw = str(request.POST.get('password', ''))

            if not u or not verify_password(pw, u['password_hash']):
                execute(
                    "INSERT INTO coe_login_attempts(attempt_key, failures, updated_at) "
                    "VALUES(%s, 1, NOW()) "
                    "ON DUPLICATE KEY UPDATE "
                    "failures = IF(updated_at < DATE_SUB(NOW(), INTERVAL 15 MINUTE), "
                    "1, failures + 1), updated_at = NOW()",
                    [key],
                )

                execute(
                    'UPDATE coe_login_attempts '
                    'SET blocked_until = DATE_ADD(NOW(), INTERVAL 15 MINUTE) '
                    'WHERE attempt_key = %s AND failures >= 5',
                    [key],
                )

                raise ValueError('Email or password is incorrect.')

            if portal_type == 'admin' and u['role'] != 'admin':
                raise ValueError(
                    'This account does not have Admin access.'
                )
            if portal_type == 'trainer' and u['role'] != 'trainer':
                raise ValueError(
                    'This account does not have Trainer access.'
                )
            if portal_type == 'student' and u['role'] in ('admin', 'trainer'):
                raise ValueError(
                    'Please use Admin Login or Trainer Login for staff accounts.'
                )

            if portal_type == 'student' and u['role'] == 'admin':
                raise ValueError(
                    'Please use the Admin Portal to sign in.'
                )

            execute(
                'DELETE FROM coe_login_attempts WHERE attempt_key = %s',
                [key],
            )

            request.session.cycle_key()
            request.session['uid'] = int(u['id'])
            request.session['auth_hash'] = sha256_hex(
                u['password_hash']
            )

            return redirect('/portal/')

        except ValueError as e:
            error = str(e)

        except Exception:
            error = (
                'Sign-in is temporarily unavailable. '
                'Contact the COE office.'
            )

    return render(
        request,
        'portal/login.html',
        {
            'page_title': 'Sign in',
            'error': error,
            'portal_type': portal_type,
        },
    )




def portal_signup(request):
    if current_user(request):
        return redirect('/portal/')
    error = ''
    if request.method == 'POST':
        try:
            name = inp(request.POST, 'name', 120)
            email = inp(request.POST, 'email', 190).lower()
            if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
                raise ValueError('Enter a valid email.')
            phone = inp(request.POST, 'phone', 25)
            if not re.fullmatch(r'[+0-9 ()-]{7,25}', phone):
                raise ValueError('Enter a valid phone number.')
            pw = str(request.POST.get('password', ''))
            if len(pw) < 12 or len(pw) > 72:
                raise ValueError('Use a password of 12–72 characters.')
            if pw != str(request.POST.get('confirm_password', '')):
                raise ValueError('Passwords do not match.')
            institute = inp(request.POST, 'institute', 190)
            qualification = inp(request.POST, 'qualification', 120)
            address = inp(request.POST, 'address', 500)
            execute(
                'INSERT INTO coe_users(name, email, password_hash, phone, institute, qualification, address) VALUES(%s, %s, %s, %s, %s, %s, %s)',
                [name, email, make_password(pw), phone, institute, qualification, address],
            )
            messages.success(request, 'Account created. Sign in and choose an available batch.')
            return redirect('/portal/login.php')
        except IntegrityError:
            error = 'This email may already be registered. Sign in or contact the COE office.'
        except ValueError as e:
            error = str(e)
    return render(request, 'portal/signup.html', {'page_title': 'Student registration', 'error': error})


def portal_logout(request):
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])
    request.session.flush()
    return redirect('/portal/login.php')


def portal_password(request):
    u, resp = _require_user(request)
    if resp:
        return resp
    error = ''
    if request.method == 'POST':
        try:
            key = sha256_hex(f"password-change|{u['id']}")
            attempt = one('SELECT * FROM coe_login_attempts WHERE attempt_key = %s', [key])
            if attempt and attempt['blocked_until'] and attempt['blocked_until'] > datetime.datetime.now():
                raise ValueError('Too many attempts. Try again after 15 minutes.')
            cur_pw = str(request.POST.get('current_password', ''))
            new_pw = str(request.POST.get('new_password', ''))
            conf_pw = str(request.POST.get('confirm_password', ''))
            if not verify_password(cur_pw, u['password_hash']):
                execute(
                    "INSERT INTO coe_login_attempts(attempt_key, failures, updated_at) VALUES(%s, 1, NOW()) ON DUPLICATE KEY UPDATE failures = IF(updated_at < DATE_SUB(NOW(), INTERVAL 15 MINUTE), 1, failures + 1), updated_at = NOW()",
                    [key],
                )
                execute(
                    'UPDATE coe_login_attempts SET blocked_until = DATE_ADD(NOW(), INTERVAL 15 MINUTE) WHERE attempt_key = %s AND failures >= 5',
                    [key],
                )
                raise ValueError('Current password is incorrect.')
            if len(new_pw) < 12 or len(new_pw) > 72:
                raise ValueError('Use a password between 12 and 72 bytes (normally characters).')
            if not secrets.compare_digest(new_pw, conf_pw):
                raise ValueError('New passwords do not match.')
            if verify_password(new_pw, u['password_hash']):
                raise ValueError('Choose a different new password.')
            new_hash = make_password(new_pw)
            with transaction.atomic():
                changed = execute(
                    'UPDATE coe_users SET password_hash = %s WHERE id = %s AND password_hash = %s',
                    [new_hash, u['id'], u['password_hash']],
                )
                if changed != 1:
                    raise ValueError('Account changed. Sign in again before retrying.')
                execute('DELETE FROM coe_login_attempts WHERE attempt_key = %s', [key])
                audit(request, 'password_changed', 'Own account password changed')
            request.session.cycle_key()
            request.session['auth_hash'] = sha256_hex(new_hash)
            messages.success(request, 'Password changed successfully. Other sessions using the previous password will be signed out.')
            return redirect('/portal/')
        except ValueError as e:
            error = str(e)
        except Exception:
            error = 'Unable to change password. Please try again later.'
    return render(request, 'portal/password.html', {'page_title': 'Change password', 'error': error})

def portal_index(request):
    u, resp = _require_user(request)
    if resp:
        return resp
    if u['role'] == 'trainer':
        return redirect('/portal/trainer.php')
    if u['role'] == 'admin':
        col = int(value('SELECT COALESCE(SUM(amount_paise), 0) FROM coe_payments WHERE voided_at IS NULL') or 0)
        exp = int(value('SELECT COALESCE(SUM(amount_paise), 0) FROM coe_expenses WHERE voided_at IS NULL') or 0)
        fees = int(value("SELECT COALESCE(SUM(fee_paise), 0) FROM coe_enrollments WHERE status = 'registered'") or 0)
        active_regs = int(value("SELECT COUNT(*) FROM coe_enrollments WHERE status = 'registered'") or 0)
        certs = int(value('SELECT COUNT(*) FROM coe_certificates WHERE revoked_at IS NULL') or 0)
        metrics = [
            ('Active registrations', active_regs),
            ('Fee collection', inr(col)),
            ('Outstanding fees', inr(fees - col)),
            ('Expenditure', inr(exp)),
            ('Net collection less expenses', inr(col - exp)),
            ('Certificates released', certs),
        ]
        recent_batches = rows('SELECT b.*, c.title FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id ORDER BY b.id DESC LIMIT 12')
        for b in recent_batches:
            b['start_date_str'] = fmt_date(b['start_date'])
            b['end_date_str'] = fmt_date(b['end_date'])
        return render(
            request,
            'portal/index.html',
            {
                'page_title': 'Training overview',
                'metrics': metrics,
                'fees_paise': fees,
                'col_paise': col,
                'fees_inr': inr(fees),
                'col_inr': inr(col),
                'progress_max': max(1, fees),
                'progress_val': min(fees, col),
                'recent_batches': recent_batches,
            },
        )
    else:
        enroll_rows = rows('SELECT id FROM coe_enrollments WHERE user_id = %s ORDER BY id DESC', [u['id']])
        enrollments = [stats(int(r['id'])) for r in enroll_rows]
        return render(
            request,
            'portal/index.html',
            {
                'page_title': 'My training dashboard',
                'enrollments': enrollments,
            },
        )




def _get_referral_discount_pct():
    row = one('SELECT discount_pct FROM coe_referral_config WHERE id = 1')
    return float(row['discount_pct']) if row else 10.0


MAX_REFERRALS_PER_ENROLLMENT = 10


def _sync_referral_codes(user_id=None):
    sql = """
        SELECT e.id AS eid, e.user_id, e.fee_paise
        FROM coe_enrollments e
        WHERE e.status = 'registered'
          AND (SELECT COALESCE(SUM(p.amount_paise), 0) FROM coe_payments p WHERE p.enrollment_id = e.id AND p.voided_at IS NULL) >= e.fee_paise
          AND (SELECT COUNT(*) FROM coe_course_referrals r WHERE r.source_enrollment_id = e.id) < %s
          AND NOT EXISTS (
              SELECT 1 FROM coe_course_referrals r2
              WHERE r2.source_enrollment_id = e.id AND r2.status = 'available'
          )
    """
    args = [MAX_REFERRALS_PER_ENROLLMENT]
    if user_id:
        sql += " AND e.user_id = %s"
        args.append(int(user_id))
    pct = _get_referral_discount_pct()
    for r in rows(sql, args):
        eid = int(r['eid'])
        disc_paise = int(round(int(r['fee_paise'] or 0) * pct / 100.0))
        code = f"COE-R{eid}-{secrets.token_hex(3).upper()}"
        execute(
            "INSERT IGNORE INTO coe_course_referrals(code, referrer_user_id, source_enrollment_id, discount_pct, discount_paise, status) VALUES(%s, %s, %s, %s, %s, 'available')",
            [code, int(r['user_id']), eid, pct, disc_paise],
        )


def _apply_referral_code_to_enrollment(student_id, enrollment_id, raw_code):
    code = (raw_code or '').strip().upper()
    if not code:
        return False, 'Please enter a valid referral code.'
    if one('SELECT id FROM coe_course_referrals WHERE referred_enrollment_id = %s', [int(enrollment_id)]):
        return False, 'A referral code has already been applied to this enrollment.'
    enr = one('SELECT id, user_id, fee_paise, status FROM coe_enrollments WHERE id = %s AND user_id = %s', [int(enrollment_id), int(student_id)])
    if not enr or enr['status'] != 'registered':
        return False, 'Valid active enrollment not found.'
    ref = one('SELECT * FROM coe_course_referrals WHERE UPPER(code) = %s', [code])
    if not ref:
        return False, 'Referral code not found.'
    if int(ref['referrer_user_id']) == int(student_id):
        return False, 'You cannot use your own referral code.'
    if ref['status'] != 'available' or ref['referred_user_id'] is not None:
        return False, 'This referral code has already been used and is no longer active.'
    source_enr = one('SELECT fee_paise FROM coe_enrollments WHERE id = %s', [int(ref['source_enrollment_id'])])
    pct = _get_referral_discount_pct()
    base_fee = int(source_enr['fee_paise']) if source_enr else int(enr['fee_paise'])
    disc_paise = int(round(base_fee * pct / 100.0))
    execute(
        """
        UPDATE coe_course_referrals
        SET referred_user_id = %s,
            referred_enrollment_id = %s,
            discount_pct = %s,
            discount_paise = %s,
            status = 'pending_approval',
            redeemed_at = NOW()
        WHERE id = %s AND status = 'available' AND referred_user_id IS NULL
        """,
        [int(student_id), int(enrollment_id), pct, disc_paise, int(ref['id'])],
    )
    updated = one('SELECT status, referred_enrollment_id FROM coe_course_referrals WHERE id = %s', [int(ref['id'])])
    if not updated or int(updated['referred_enrollment_id'] or 0) != int(enrollment_id):
        return False, 'This referral code was just claimed by another student.'
    _sync_referral_codes(int(ref['referrer_user_id']))
    return True, f'Referral code {code} applied and locked! Status is Pending until the course is completed with a certificate and approved by Admin.'


def portal_catalog(request):
    u = current_user(request)
    batch_list = rows(
        "SELECT b.*, c.title, c.domain, c.description, (SELECT COUNT(*) FROM coe_enrollments e WHERE e.batch_id = b.id AND e.status = 'registered') AS enrolled FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id WHERE b.status = 'open' AND c.active = 1 AND b.registration_deadline >= CURDATE() AND b.start_date >= CURDATE() ORDER BY start_date"
    )
    for b in batch_list:
        b['start_date_str'] = fmt_date(b['start_date'])
        b['end_date_str'] = fmt_date(b['end_date'])
        b['registration_deadline_str'] = fmt_date(b['registration_deadline'])
        b['fee_inr'] = inr(b['fee_paise'])
        b['seats_remaining'] = max(0, int(b['capacity']) - int(b['enrolled']))
        b['is_full'] = int(b['enrolled']) >= int(b['capacity'])
        sess = rows('SELECT * FROM coe_sessions WHERE batch_id = %s ORDER BY session_date, start_time', [b['id']])
        for s in sess:
            s['session_date_str'] = fmt_date(s['session_date'])
            s['start_time_str'] = fmt_time(s['start_time'])
            s['end_time_str'] = fmt_time(s['end_time'])
        b['sessions'] = sess
    return render(
        request,
        'portal/catalog.html',
        {
            'page_title': 'Available course batches',
            'batch_list': batch_list,
            'is_student': bool(u and u['role'] == 'student'),
        },
    )


def portal_courses(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    edit_id = int(request.GET.get('edit', 0) or 0)
    edit = one('SELECT * FROM coe_courses WHERE id = %s', [edit_id]) if edit_id else None
    if edit:
        edit['fee_decimal'] = f"{int(edit['fee_paise']) / 100:.2f}"
    catalogue = rows('SELECT * FROM coe_courses ORDER BY title')
    for c in catalogue:
        c['fee_inr'] = inr(c['fee_paise'])
    return render(
        request,
        'portal/courses.html',
        {
            'page_title': 'Courses & fees',
            'edit': edit,
            'catalogue': catalogue,
        },
    )


def portal_batches(request):
    u, resp = _require_staff_or_trainer(request)
    if resp:
        return resp
    edit = None
    if 'edit' in request.GET:
        try:
            edit = get_batch(int(request.GET.get('edit', 0) or 0))
        except ValueError:
            edit = None
    courses_list = rows('SELECT * FROM coe_courses ORDER BY title')
    for c in courses_list:
        c['fee_decimal'] = f"{int(c['fee_paise']) / 100:.2f}"
        c['fee_inr'] = inr(c['fee_paise'])
    all_batches = rows(
        "SELECT b.*, c.title, (SELECT COUNT(*) FROM coe_enrollments e WHERE e.batch_id = b.id AND e.status = 'registered') AS enrolled FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id ORDER BY start_date DESC"
    )
    for b in all_batches:
        b['start_date_str'] = fmt_date(b['start_date'])
        b['end_date_str'] = fmt_date(b['end_date'])
        b['fee_inr'] = inr(b['fee_paise'])
    if u.get('role') == 'trainer':
        allowed_ids = {int(tb['id']) for tb in _trainer_batches(u)}
        all_batches = [tb for tb in all_batches if int(tb['id']) in allowed_ids]
    return render(
        request,
        'portal/batches.html',
        {
            'page_title': 'Batches & schedules',
            'edit': edit,
            'courses_list': courses_list,
            'all_batches': all_batches,
            'statuses': ['draft', 'open', 'closed', 'completed'],
            'is_admin': u.get('role') == 'admin',
        },
    )


def portal_batch(request):
    u, resp = _require_staff_or_trainer(request)
    if resp:
        return resp
    try:
        b = get_batch(int(request.GET.get('id', 0) or 0))
    except ValueError:
        return HttpResponseNotFound('Batch not found.')
    if u.get('role') == 'trainer':
        allowed_ids = {int(tb['id']) for tb in _trainer_batches(u)}
        if int(b['id']) not in allowed_ids:
            return HttpResponseForbidden('Not assigned to this course batch.')
    for s in sessions:
        s['session_date_str'] = fmt_date(s['session_date'])
        s['start_time_str'] = fmt_time(s['start_time'])
        s['end_time_str'] = fmt_time(s['end_time'])
    exam = one('SELECT * FROM coe_exams WHERE batch_id = %s', [b['id']])
    if exam:
        exam['exam_date_str'] = fmt_date(exam['exam_date'])
    coord = get_coordinator(int(b['id']))
    return render(
        request,
        'portal/batch.html',
        {
            'page_title': f"{b['code']} · {b['title']}",
            'b': b,
            'sessions': sessions,
            'exam': exam,
            'coord': coord,
        },
    )


def portal_students(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    ctx = filter_register(request.GET)
    ctx['page_title'] = 'Student register'
    ctx['filter_target'] = '/portal/students.php'
    return render(request, 'portal/students.html', ctx)


def portal_student(request):
    u, resp = _require_user(request)
    if resp:
        return resp
    eid = int(request.GET.get('id', 0) or 0)
    owner = one('SELECT user_id FROM coe_enrollments WHERE id = %s', [eid])
    if not owner or (u['role'] != 'admin' and int(owner['user_id']) != int(u['id'])):
        return HttpResponseNotFound('Registration not found.')
    e = stats(eid)
    payments = rows('SELECT * FROM coe_payments WHERE enrollment_id = %s ORDER BY id DESC', [eid])
    for p in payments:
        p['receipt_no'] = f"COE-P{pad6(p['id'])}"
        p['paid_on_str'] = fmt_date(p['paid_on'])
        p['amount_inr'] = inr(p['amount_paise'])
    timetable = rows(
        'SELECT s.*, a.present FROM coe_sessions s LEFT JOIN coe_attendance a ON a.session_id = s.id AND a.enrollment_id = %s WHERE s.batch_id = %s ORDER BY s.session_date, s.start_time',
        [eid, e['batch_id']],
    )
    for s in timetable:
        s['session_date_str'] = fmt_date(s['session_date'])
        s['start_time_str'] = fmt_time(s['start_time'])
        s['end_time_str'] = fmt_time(s['end_time'])
        if s['held']:
            s['att_label'] = 'Not recorded' if s['present'] is None else ('Present' if s['present'] else 'Absent')
        else:
            s['att_label'] = 'Scheduled'
    return render(
        request,
        'portal/student.html',
        {
            'page_title': f"Registration {e['reg_no']}",
            'e': e,
            'payments': payments,
            'timetable': timetable,
            'today_str': datetime.date.today().isoformat(),
        },
    )

def portal_attendance(request):
    u, resp = _require_staff_or_trainer(request)
    if resp:
        return resp
    is_trainer_user = (u.get('role') == 'trainer')
    t_batches = _trainer_batches(u) if is_trainer_user else rows(
        """
        SELECT b.*, c.title AS course_title
        FROM coe_batches b
        JOIN coe_courses c ON c.id = b.course_id
        ORDER BY b.id DESC
        """
    )
    allowed_bids = [int(tb['id']) for tb in t_batches]

    req_bid_raw = (request.GET.get('batch') or '').strip()
    new_session_mode = (request.GET.get('new_session') == '1')
    sid = 0 if new_session_mode else int(request.GET.get('session', 0) or 0)
    s = one('SELECT * FROM coe_sessions WHERE id = %s', [sid]) if sid else None

    if s:
        bid = int(s['batch_id'])
        if is_trainer_user and bid not in allowed_bids:
            messages.error(request, 'You are not assigned to this course batch.')
            return redirect('/portal/attendance.php')
    else:
        if req_bid_raw.isdigit() and int(req_bid_raw) > 0:
            bid = int(req_bid_raw)
            if is_trainer_user and bid not in allowed_bids:
                messages.error(request, 'You are not assigned to this course batch.')
                return redirect('/portal/attendance.php')
        elif allowed_bids:
            bid = allowed_bids[0]
        else:
            bid = 0

    b = get_batch(bid) if bid else {'id': 0, 'code': '-', 'course_title': 'No assigned course'}
    if bid and 'course_title' not in b:
        c_row = one("SELECT title FROM coe_courses WHERE id = %s", [int(b['course_id'])])
        b['course_title'] = c_row['title'] if c_row else ''

    batch_sessions = rows(
        "SELECT * FROM coe_sessions WHERE batch_id = %s ORDER BY session_date DESC, id DESC",
        [bid],
    ) if bid else []

    if not s and not new_session_mode and batch_sessions:
        s = batch_sessions[0]

    if request.method == 'POST':
        raw_post_bid = (request.POST.get('batch_id') or '').strip()
        post_bid = int(raw_post_bid) if raw_post_bid.isdigit() else int(bid or 0)
        if not post_bid and allowed_bids:
            post_bid = allowed_bids[0]
        if is_trainer_user and post_bid not in allowed_bids:
            messages.error(request, 'You are not assigned to this course batch.')
            return redirect('/portal/attendance.php')
        if not post_bid:
            messages.error(request, 'No assigned course batch found to save attendance.')
            return redirect('/portal/attendance.php')

        post_sid = int(request.POST.get('session_id', 0) or 0)
        topic_val = (request.POST.get('session_topic') or '').strip() or f"Session ({datetime.date.today().isoformat()})"
        date_val = (request.POST.get('session_date') or '').strip() or datetime.date.today().isoformat()
        start_val = (request.POST.get('start_time') or '').strip() or '10:00:00'
        end_val = (request.POST.get('end_time') or '').strip() or '11:30:00'
        if len(start_val) == 5:
            start_val += ':00'
        if len(end_val) == 5:
            end_val += ':00'

        if post_sid:
            sess_check = one("SELECT id FROM coe_sessions WHERE id = %s AND batch_id = %s", [post_sid, post_bid])
            if not sess_check:
                post_sid = 0

        if not post_sid:
            execute(
                """
                INSERT INTO coe_sessions(batch_id, topic, session_date, start_time, end_time, held)
                VALUES(%s, %s, %s, %s, %s, 1)
                """,
                [post_bid, topic_val[:200], date_val, start_val, end_val],
            )
            created_sess = one("SELECT id FROM coe_sessions WHERE batch_id = %s ORDER BY id DESC LIMIT 1", [post_bid])
            post_sid = int(created_sess['id']) if created_sess else 0
        else:
            execute("UPDATE coe_sessions SET held = 1 WHERE id = %s", [post_sid])

        enrolled = rows(
            "SELECT id FROM coe_enrollments WHERE batch_id = %s AND status = 'registered'",
            [post_bid],
        )
        present_ids = {
            int(x) for x in request.POST.getlist('present_enrollment_ids') if str(x).isdigit()
        }
        for enr in enrolled:
            eid = int(enr['id'])
            is_present = 1 if eid in present_ids else 0
            existing_att = one(
                "SELECT id FROM coe_attendance WHERE session_id = %s AND enrollment_id = %s",
                [post_sid, eid],
            )
            if existing_att:
                execute(
                    "UPDATE coe_attendance SET present = %s WHERE id = %s",
                    [is_present, int(existing_att['id'])],
                )
            else:
                execute(
                    "INSERT INTO coe_attendance(session_id, enrollment_id, present) VALUES(%s, %s, %s)",
                    [post_sid, eid, is_present],
                )

        messages.success(request, "Attendance saved for the batch. You can now download the Excel (.xlsx) sheet.")
        return redirect(f"/portal/attendance.php?batch={post_bid}&session={post_sid}&saved=1")

    if not s:
        now_dt = datetime.datetime.now()
        s = {
            'id': 0,
            'batch_id': bid,
            'topic': f"Attendance Sheet — {b.get('code', '-')}",
            'session_date': datetime.date.today(),
            'session_date_str': fmt_date(datetime.date.today()),
            'start_time_str': now_dt.strftime('%H:%M'),
            'end_time_str': (now_dt + datetime.timedelta(hours=1)).strftime('%H:%M'),
        }
    else:
        s['session_date_str'] = fmt_date(s.get('session_date'))
        s['start_time_str'] = fmt_time(s.get('start_time'))
        s['end_time_str'] = fmt_time(s.get('end_time'))

    s_time_display = (
        f"{s['start_time_str']}–{s['end_time_str']}"
        if s.get('start_time_str') and s.get('end_time_str')
        else (s.get('start_time_str') or datetime.datetime.now().strftime('%H:%M'))
    )

    for bs in batch_sessions:
        bs['session_date_str'] = fmt_date(bs.get('session_date'))
        st_str = fmt_time(bs.get('start_time'))
        et_str = fmt_time(bs.get('end_time'))
        bs['time_str'] = f"{st_str}–{et_str}" if st_str and et_str else (st_str or '-')

    students_list = []
    present_today_count = 0
    absent_today_count = 0
    pct_sum = 0.0

    if bid:
        students_list = rows(
            """
            SELECT e.id,
                   u.name,
                   u.email,
                   cur_att.present AS current_present,
                   COUNT(a.id) AS total_sessions,
                   COALESCE(SUM(CASE WHEN a.present = 1 THEN 1 ELSE 0 END), 0) AS present_count
            FROM coe_enrollments e
            JOIN coe_users u ON u.id = e.user_id
            LEFT JOIN coe_attendance cur_att
                   ON cur_att.enrollment_id = e.id AND cur_att.session_id = %s
            LEFT JOIN coe_attendance a
                   ON a.enrollment_id = e.id
            LEFT JOIN coe_sessions ses
                   ON ses.id = a.session_id AND ses.batch_id = e.batch_id
            WHERE e.batch_id = %s AND e.status = 'registered'
            GROUP BY e.id, u.name, u.email, cur_att.present
            ORDER BY u.name ASC, e.id ASC
            """,
            [int(s.get('id') or 0), bid],
        )
        for idx, st in enumerate(students_list, start=1):
            tot = int(st.get('total_sessions') or 0)
            pres = int(st.get('present_count') or 0)
            pct = round((pres * 100.0 / tot), 1) if tot > 0 else 0.0
            checked = (st.get('current_present') == 1)
            if checked:
                present_today_count += 1
            else:
                absent_today_count += 1
            pct_sum += pct
            st['sr_no'] = idx
            st['present_count'] = pres
            st['total_sessions'] = tot
            st['attendance_pct'] = pct
            st['is_present_checked'] = checked
            st['status_label'] = 'Present' if checked else 'Absent'
            st['time_display'] = s_time_display

    sheet_rows = []
    if bid:
        raw_sheet = rows(
            """
            SELECT ses.id AS session_id,
                   ses.session_date,
                   ses.topic,
                   ses.start_time,
                   ses.end_time,
                   e.id AS enrollment_id,
                   u.name AS student_name,
                   a.present
            FROM coe_enrollments e
            JOIN coe_users u ON u.id = e.user_id
            JOIN coe_sessions ses ON ses.batch_id = e.batch_id
            LEFT JOIN coe_attendance a ON a.enrollment_id = e.id AND a.session_id = ses.id
            WHERE e.batch_id = %s AND e.status = 'registered'
            ORDER BY ses.session_date DESC, ses.id DESC, u.name ASC
            """,
            [bid],
        )
        for r_idx, rr in enumerate(raw_sheet, start=1):
            st_s = fmt_time(rr.get('start_time'))
            et_s = fmt_time(rr.get('end_time'))
            t_disp = f"{st_s}–{et_s}" if st_s and et_s else (st_s or '-')
            is_p = (rr.get('present') == 1)
            sheet_rows.append({
                'row_no': r_idx,
                'session_id': int(rr['session_id']),
                'enrollment_id': int(rr['enrollment_id']),
                'date_str': fmt_date(rr.get('session_date')),
                'session_name': rr.get('topic') or '-',
                'student_name': rr.get('student_name') or '-',
                'status': 'Present' if is_p else 'Absent',
                'is_present': is_p,
                'time_str': t_disp,
            })

    total_students_count = len(students_list)
    avg_attendance_pct = round((pct_sum / total_students_count), 1) if total_students_count > 0 else 0.0

    if request.GET.get('export') == 'xlsx':
        xlsx_headers = [
            "Date",
            "Session",
            "Name of Student",
            "Present / Absent",
            "Time",
            "Course",
            "Batch Code",
        ]
        xlsx_rows = []
        if sheet_rows:
            for sr in sheet_rows:
                xlsx_rows.append([
                    sr['date_str'],
                    sr['session_name'],
                    sr['student_name'],
                    sr['status'],
                    sr['time_str'],
                    b.get('course_title') or '',
                    b.get('code') or '',
                ])
        else:
            for st in students_list:
                xlsx_rows.append([
                    s.get('session_date_str') or '',
                    s.get('topic') or '',
                    st['name'],
                    st['status_label'],
                    s_time_display,
                    b.get('course_title') or '',
                    b.get('code') or '',
                ])
        xlsx_bytes = _build_xlsx_bytes(
            xlsx_headers,
            xlsx_rows,
            sheet_name="Batch Attendance",
        )
        fname = f"batch_attendance_{b.get('code') or 'batch'}.xlsx".replace(" ", "_")
        resp_xlsx = HttpResponse(
            xlsx_bytes,
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        resp_xlsx["Content-Disposition"] = f'attachment; filename="{fname}"'
        return resp_xlsx

    return render(
        request,
        'portal/attendance.html',
        {
            'page_title': f"Attendance Sheet · {b.get('code', '-')}" if bid else 'Attendance Sheet',
            's': s,
            's_time_display': s_time_display,
            'b': b,
            'trainer_name': u.get('name') or '-',
            'trainer_batches': t_batches,
            'batch_sessions': batch_sessions,
            'students_list': students_list,
            'sheet_rows': sheet_rows,
            'total_students_count': total_students_count,
            'present_today_count': present_today_count,
            'absent_today_count': absent_today_count,
            'avg_attendance_pct': avg_attendance_pct,
            'today_str': datetime.date.today().isoformat(),
            'just_saved': request.GET.get('saved') == '1',
            'new_session_mode': new_session_mode,
        },
    )


def portal_marks(request):
    u, resp = _require_staff_or_trainer(request)
    if resp:
        return resp
    raw_batch = (request.GET.get('batch') or '').strip()
    try:
        bid = int(raw_batch) if raw_batch else 0
        if not bid and u.get('role') == 'trainer':
            t_batches = _trainer_batches(u)
            if not t_batches:
                return render(
                    request,
                    'portal/marks.html',
                    {
                        'page_title': 'Exam marks',
                        'b': {'id': 0, 'code': '-', 'pass_min': 0},
                        'ex': None,
                        'students_list': [],
                    },
                )
            bid = int(t_batches[0]['id'])
        b = get_batch(bid)
    except ValueError:
        return HttpResponseNotFound('Batch not found.')
    if u.get('role') == 'trainer':
        allowed_ids = {int(tb['id']) for tb in _trainer_batches(u)}
        if int(b['id']) not in allowed_ids:
            return HttpResponseForbidden('Not assigned to this course batch.')
    ex = one('SELECT * FROM coe_exams WHERE batch_id = %s', [b['id']])
    students_list = []
    if ex:
        ex['exam_date_str'] = fmt_date(ex['exam_date'])
        students_list = rows(
            "SELECT e.id, u.name, m.marks FROM coe_enrollments e JOIN coe_users u ON u.id = e.user_id LEFT JOIN coe_marks m ON m.enrollment_id = e.id AND m.exam_id = %s WHERE e.batch_id = %s AND e.status = 'registered' ORDER BY u.name",
            [ex['id'], b['id']],
        )
    return render(
        request,
        'portal/marks.html',
        {
            'page_title': f"Exam marks · {b['code']}",
            'b': b,
            'ex': ex,
            'students_list': students_list,
        },
    )



def _build_xlsx_bytes(headers, rows_data, sheet_name="Fee Collection"):
    import io
    import zipfile

    def col_ref(col_idx):
        letters = ""
        n = col_idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            letters = chr(65 + rem) + letters
        return letters

    def cell_xml(r_idx, c_idx, val):
        ref = f"{col_ref(c_idx)}{r_idx}"
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return f'<c r="{ref}"><v>{val}</v></c>'
        s = str(val if val is not None else "")
        escaped = (
            s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )
        return f'<c r="{ref}" t="inlineStr"><is><t>{escaped}</t></is></c>'

    all_rows = [headers] + list(rows_data)
    sheet_rows_xml = []
    for r_i, r_vals in enumerate(all_rows, start=1):
        cells_xml = "".join(cell_xml(r_i, c_i, v) for c_i, v in enumerate(r_vals))
        sheet_rows_xml.append(f'<row r="{r_i}">{cells_xml}</row>')

    safe_sheet = re.sub(r'[\\/*?:\[\]]', "_", (sheet_name or "Sheet1"))[:31] or "Sheet1"
    worksheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        '</worksheet>'
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{safe_sheet}" sheetId="1" r:id="rId1"/></sheets>'
        '</workbook>'
    )
    wb_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '</Relationships>'
    )
    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>'
    )
    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '</Types>'
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml)
        zf.writestr("_rels/.rels", root_rels_xml)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", worksheet_xml)
    return buf.getvalue()

def portal_finance(request):
    u, resp = _require_staff_or_trainer(request)
    if resp:
        return resp
    is_trainer_user = (u.get('role') == 'trainer')
    bid = int(request.GET.get('batch', 0) or 0)
    t_batch_ids = None
    if is_trainer_user:
        t_batch_ids = [int(tb['id']) for tb in _trainer_batches(u)]
        if bid and bid not in t_batch_ids:
            return HttpResponseForbidden('Not assigned to this course batch.')
        if not t_batch_ids:
            if request.GET.get('export') == 'xlsx':
                xlsx_bytes = _build_xlsx_bytes(
                    ["Student Name", "Course", "Batch Code", "Total Fee (INR)", "Paid Amount (INR)", "Remaining Balance (INR)"],
                    [],
                    sheet_name="Course Fee Collection",
                )
                resp_xlsx = HttpResponse(
                    xlsx_bytes,
                    content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                )
                resp_xlsx["Content-Disposition"] = 'attachment; filename="assigned_course_fee_collection.xlsx"'
                return resp_xlsx
            return render(
                request,
                'portal/finance.html',
                {
                    'page_title': 'Collections & expenditure',
                    'is_trainer': True,
                    'bid': 0,
                    'batch_label': 'No assigned courses',
                    'col_inr': inr(0),
                    'outstanding_inr': inr(0),
                    'exp_inr': inr(0),
                    'net_inr': inr(0),
                    'collections': [],
                    'trainer_student_fees': [],
                    'expenses_list': [],
                    'batches_filter': [],
                    'batches_select': [],
                },
            )

    if is_trainer_user:
        target_bids = [bid] if bid else t_batch_ids
        ph = ','.join(['%s'] * len(target_bids))
        where = f' WHERE e.batch_id IN ({ph}) AND p.voided_at IS NULL'
        args = target_bids
        fee_where = f" WHERE e.batch_id IN ({ph}) AND e.status = 'registered'"
        fee_args = target_bids
        exp_where = f' WHERE batch_id IN ({ph}) AND voided_at IS NULL'
        exp_args = target_bids
    else:
        where = ' WHERE e.batch_id = %s AND p.voided_at IS NULL' if bid else ' WHERE p.voided_at IS NULL'
        args = [bid] if bid else []
        fee_where = " WHERE e.status = 'registered'" + (' AND e.batch_id = %s' if bid else '')
        fee_args = [bid] if bid else []
        exp_where = ' WHERE voided_at IS NULL' + (' AND batch_id = %s' if bid else '')
        exp_args = [bid] if bid else []

    col = int(value('SELECT COALESCE(SUM(p.amount_paise), 0) FROM coe_payments p JOIN coe_enrollments e ON e.id = p.enrollment_id' + where, args) or 0)
    exp = int(value('SELECT COALESCE(SUM(amount_paise), 0) FROM coe_expenses' + exp_where, exp_args) or 0)
    fees = int(value("SELECT COALESCE(SUM(fee_paise), 0) FROM coe_enrollments e" + fee_where, fee_args) or 0)

    collections = rows(
        'SELECT p.*, u.name, b.code, c.title AS course_title FROM coe_payments p JOIN coe_enrollments e ON e.id = p.enrollment_id JOIN coe_users u ON u.id = e.user_id JOIN coe_batches b ON b.id = e.batch_id JOIN coe_courses c ON c.id = b.course_id'
        + where
        + ' ORDER BY p.paid_on DESC, p.id DESC',
        args,
    )
    for p in collections:
        p['paid_on_str'] = fmt_date(p['paid_on'])
        p['amount_inr'] = inr(p['amount_paise'])

    trainer_student_fees = []
    if is_trainer_user:
        target_bids = [bid] if bid else t_batch_ids
        ph = ','.join(['%s'] * len(target_bids))
        trainer_student_fees = rows(
            f"""
            SELECT st.name AS student_name,
                   c.title AS course_title,
                   b.code AS batch_code,
                   e.fee_paise,
                   COALESCE(SUM(CASE WHEN p.voided_at IS NULL THEN p.amount_paise ELSE 0 END), 0) AS paid_paise
            FROM coe_enrollments e
            JOIN coe_users st ON st.id = e.user_id
            JOIN coe_batches b ON b.id = e.batch_id
            JOIN coe_courses c ON c.id = b.course_id
            LEFT JOIN coe_payments p ON p.enrollment_id = e.id
            WHERE e.batch_id IN ({ph}) AND e.status = 'registered'
            GROUP BY e.id, st.name, c.title, b.code, e.fee_paise
            ORDER BY c.title ASC, b.code ASC, st.name ASC
            """,
            target_bids,
        )
        for sf in trainer_student_fees:
            fp = int(sf['fee_paise'] or 0)
            pp = int(sf['paid_paise'] or 0)
            rp = max(0, fp - pp)
            sf['fee_inr'] = inr(fp)
            sf['paid_inr'] = inr(pp)
            sf['remaining_inr'] = inr(rp)
            sf['fee_rs'] = round(fp / 100.0, 2)
            sf['paid_rs'] = round(pp / 100.0, 2)
            sf['remaining_rs'] = round(rp / 100.0, 2)

        if request.GET.get('export') == 'xlsx':
            xlsx_rows = [
                [
                    sf['student_name'],
                    sf['course_title'],
                    sf['batch_code'],
                    sf['fee_rs'],
                    sf['paid_rs'],
                    sf['remaining_rs'],
                ]
                for sf in trainer_student_fees
            ]
            xlsx_bytes = _build_xlsx_bytes(
                ["Student Name", "Assigned Course", "Batch Code", "Total Fee (INR)", "Paid Amount (INR)", "Remaining Amount (INR)"],
                xlsx_rows,
                sheet_name="Course Fee Collection",
            )
            fname = f"course_fee_collection_batch_{bid}.xlsx" if bid else "assigned_course_fee_collection.xlsx"
            resp_xlsx = HttpResponse(
                xlsx_bytes,
                content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
            resp_xlsx["Content-Disposition"] = f'attachment; filename="{fname}"'
            return resp_xlsx

    expenses_list = rows(
        'SELECT x.*, b.code FROM coe_expenses x JOIN coe_batches b ON b.id = x.batch_id'
        + (' WHERE x.batch_id = %s' if bid else (f" WHERE x.batch_id IN ({','.join(['%s'] * len(t_batch_ids))})" if is_trainer_user else ''))
        + ' ORDER BY x.spent_on DESC, x.id DESC',
        [bid] if bid else (t_batch_ids if is_trainer_user else []),
    )
    for x in expenses_list:
        x['spent_on_str'] = fmt_date(x['spent_on'])
        x['amount_inr'] = inr(x['amount_paise'])

    if is_trainer_user:
        t_ph = ','.join(['%s'] * len(t_batch_ids))
        batches_filter = rows(f'SELECT id, code FROM coe_batches WHERE id IN ({t_ph}) ORDER BY id DESC', t_batch_ids)
        batches_select = rows(f'SELECT b.id, b.code, c.title FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id WHERE b.id IN ({t_ph}) ORDER BY b.start_date DESC', t_batch_ids)
    else:
        batches_filter = rows('SELECT id, code FROM coe_batches ORDER BY id DESC')
        batches_select = rows('SELECT b.id, b.code, c.title FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id ORDER BY b.start_date DESC')

    batch_label = get_batch(bid)['code'] if bid else ('Assigned courses' if is_trainer_user else 'All batches')

    return render(
        request,
        'portal/finance.html',
        {
            'page_title': 'Collections & expenditure',
            'is_trainer': is_trainer_user,
            'bid': bid,
            'batch_label': batch_label,
            'col_inr': inr(col),
            'outstanding_inr': inr(max(0, fees - col)),
            'exp_inr': inr(exp),
            'net_inr': inr(col - exp),
            'collections': collections,
            'trainer_student_fees': trainer_student_fees,
            'expenses_list': expenses_list,
            'batches_filter': batches_filter,
            'batches_select': batches_select,
        },
    )


def portal_receipt(request):
    u, resp = _require_user(request)
    if resp:
        return resp
    pid = int(request.GET.get('id', 0) or 0)
    p = one(
        'SELECT p.*, e.user_id, r.name AS recorded_name FROM coe_payments p JOIN coe_enrollments e ON e.id = p.enrollment_id JOIN coe_users r ON r.id = p.recorded_by WHERE p.id = %s',
        [pid],
    )
    if not p or (u['role'] != 'admin' and int(p['user_id']) != int(u['id'])):
        return HttpResponseNotFound('Receipt not found.')
    p['receipt_no'] = f"COE-P{pad6(p['id'])}"
    p['paid_on_str'] = fmt_date(p['paid_on'])
    p['created_at_str'] = fmt_dt(p['created_at'])
    p['amount_inr'] = inr(p['amount_paise'])
    e = stats(int(p['enrollment_id']))
    coord = get_coordinator(int(e['batch_id']))
    return render(
        request,
        'portal/receipt.html',
        {
            'page_title': 'Course fee receipt',
            'p': p,
            'e': e,
            'coord': coord,
        },
    )


def portal_certificate(request):
    u, resp = _require_user(request)
    if resp:
        return resp
    cid = int(request.GET.get('id', 0) or 0)
    c = one(
        'SELECT c.*, e.user_id FROM coe_certificates c JOIN coe_enrollments e ON e.id = c.enrollment_id WHERE c.id = %s',
        [cid],
    )
    if not c or (u['role'] != 'admin' and int(c['user_id']) != int(u['id'])):
        return HttpResponseNotFound('Certificate not found.')
    c['cert_no'] = f"COE-{pad6(c['id'])}"
    c['start_date_str'] = fmt_date(c['start_date'])
    c['end_date_str'] = fmt_date(c['end_date'])
    c['issued_date_str'] = fmt_date(c['issued_at'])
    return render(request, 'portal/certificate.html', {'page_title': 'Course certificate', 'c': c})


def portal_verify(request):
    token = str(request.GET.get('token', '')).strip()
    c = None
    if re.fullmatch(r'[a-f0-9]{64}', token):
        c = one('SELECT * FROM coe_certificates WHERE token = %s', [token])
        if c:
            c['cert_no'] = f"COE-{pad6(c['id'])}"
            c['issued_date_str'] = fmt_date(c['issued_at'])
    return render(request, 'portal/verify.html', {'page_title': 'Certificate verification', 'token': token, 'c': c})


def portal_reports(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    ctx = filter_register(request.GET)
    bid = ctx['bid']
    course_id = ctx['course_id']
    batch_label = get_batch(bid)['code'] if bid else 'All batches'
    course_label = (value('SELECT title FROM coe_courses WHERE id = %s', [course_id]) or 'Unknown course') if course_id else 'All courses'
    total_paise = sum(int(e['fee_paise']) for e in ctx['register_rows'])
    paid_paise = sum(int(e['paid']) for e in ctx['register_rows'])
    ctx.update({
        'page_title': 'Registration & fee report',
        'filter_target': '/portal/reports.php',
        'batch_label': batch_label,
        'course_label': course_label,
        'total_inr': inr(total_paise),
        'paid_inr': inr(paid_paise),
        'remaining_inr': inr(total_paise - paid_paise),
        'coord': get_coordinator(bid) if bid else {'name': '', 'designation': 'COE Coordinator'},
    })
    return render(request, 'portal/reports.html', ctx)


def portal_export(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    exp_type = str(request.GET.get('type', 'students'))
    bid = int(request.GET.get('batch', 0) or 0)
    if exp_type not in ('students', 'finance', 'visitors'):
        return HttpResponse('Invalid export.', status=400)

    today_str = datetime.date.today().strftime('%Y%m%d')
    response = HttpResponse(content_type='text/csv; charset=UTF-8')
    response['Content-Disposition'] = f'attachment; filename="coe-{exp_type}-{today_str}.csv"'
    response.write('\ufeff')
    writer = csv.writer(response)

    def safe_cell(val):
        s = '' if val is None else str(val)
        return ("'" + s) if re.match(r'^[=+@\-\t\r\n]', s) else s

    def write_row(cells):
        writer.writerow([safe_cell(c) for c in cells])

    if exp_type == 'students':
        ctx = filter_register(request.GET)
        write_row([
            'Registration', 'Batch', 'Course', 'Name', 'Email', 'Phone', 'Institute',
            'Qualification', 'Address', 'Status', 'Agreed fee INR', 'Paid INR',
            'Outstanding INR', 'Held sessions', 'Present sessions', 'Attendance %',
            'Exam %', 'Certificate status'
        ])
        for e in ctx['register_rows']:
            write_row([
                e['id'], e['code'], e['title'], e['name'], e['email'], e['phone'],
                e['institute'], e['qualification'], e['address'], e['status'],
                f"{int(e['fee_paise'])/100:.2f}", f"{int(e['paid'])/100:.2f}",
                f"{int(e['balance_paise'])/100:.2f}", e['held'], e['present'],
                round(e['attendance'], 2),
                'Pending' if e['score'] is None else round(e['score'], 2),
                e['cert_status'],
            ])
    elif exp_type == 'visitors':
        write_row(['ID', 'Visited At', 'Visitor Name', 'Mobile Number', 'Interest', 'Page Visited', 'IP Address'])
        for v in rows('SELECT * FROM coe_visitors ORDER BY id DESC'):
            write_row([v['id'], fmt_dt(v['visited_at']), v['name'], v['phone'], v['interest'], v['page_visited'], v['ip_address']])
    else:
        write_row(['Type', 'ID', 'Date', 'Batch', 'Student or payee', 'Category or method', 'Reference', 'Amount INR', 'Status', 'Void reason'])
        p_sql = 'SELECT p.*, u.name, b.code FROM coe_payments p JOIN coe_enrollments e ON e.id = p.enrollment_id JOIN coe_users u ON u.id = e.user_id JOIN coe_batches b ON b.id = e.batch_id' + (' WHERE e.batch_id = %s' if bid else '') + ' ORDER BY p.paid_on, p.id'
        for p in rows(p_sql, [bid] if bid else []):
            write_row(['Collection', p['id'], fmt_date(p['paid_on']), p['code'], p['name'], p['method'], p['reference'], f"{int(p['amount_paise'])/100:.2f}", 'Voided' if p['voided_at'] else 'Verified', p['void_reason'] or ''])
        x_sql = 'SELECT x.*, b.code FROM coe_expenses x JOIN coe_batches b ON b.id = x.batch_id' + (' WHERE x.batch_id = %s' if bid else '') + ' ORDER BY spent_on, x.id'
        for x in rows(x_sql, [bid] if bid else []):
            write_row(['Expense', x['id'], fmt_date(x['spent_on']), x['code'], x['payee'], x['category'], x['reference'], f"{int(x['amount_paise'])/100:.2f}", 'Voided' if x['voided_at'] else 'Recorded', x['void_reason'] or ''])
    return response


def portal_upgrade(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    error = ''
    if request.method == 'POST':
        try:
            execute(
                "CREATE TABLE IF NOT EXISTS coe_batch_coordinators (batch_id INT UNSIGNED PRIMARY KEY, name VARCHAR(120) NOT NULL, designation VARCHAR(150) NOT NULL, FOREIGN KEY(batch_id) REFERENCES coe_batches(id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
            )
            audit(request, 'portal_upgrade', 'Added batch coordinator table; existing records preserved')
            messages.success(request, 'Upgrade completed. Your existing records are preserved.')
            return redirect('/portal/upgrade.php')
        except Exception:
            error = 'Upgrade could not finish. Check CREATE TABLE permission; existing records have not been replaced.'
    return render(request, 'portal/upgrade.html', {'page_title': 'Portal upgrade', 'error': error})


def portal_audit(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    page = max(1, int(request.GET.get('page', 1) or 1))
    offset = (page - 1) * 100
    log_rows = rows(
        f'SELECT a.*, u.name FROM coe_audit a LEFT JOIN coe_users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 100 OFFSET {offset}'
    )
    for r in log_rows:
        r['created_at_str'] = fmt_dt(r['created_at'])
    return render(
        request,
        'portal/audit.html',
        {
            'page_title': 'Activity log',
            'log_rows': log_rows,
            'page': page,
            'has_prev': page > 1,
            'has_next': len(log_rows) == 100,
            'prev_page': page - 1,
            'next_page': page + 1,
        },
    )
def verify_gpkp_student(roll_number):
    roll_number = (roll_number or '').strip().upper()

    if not roll_number:
        raise ValueError('Please enter your GPKP roll number.')

    student = one(
        """
        SELECT id, roll_number, student_name
        FROM coe_college_students
        WHERE UPPER(roll_number) = %s
          AND is_active = 1
        LIMIT 1
        """,
        [roll_number],
    )

    if not student:
        raise ValueError(
            'Invalid roll number or you are not an active GPKP student.'
        )

    return student
def portal_action(request):
    u, resp = _require_user(request)
    if resp:
        return resp
    act = (request.POST.get('action') or '').strip()
    if request.method == 'POST' and act == 'redeem_referral':
        if u['role'] != 'student':
            return redirect('/portal/')
        eid = int(request.POST.get('enrollment_id', 0) or 0)
        ok, msg = _apply_referral_code_to_enrollment(u['id'], eid, request.POST.get('referral_code'))
        messages.success(request, msg) if ok else messages.error(request, msg)
        return redirect('/portal/referrals.php')

    if request.method == 'POST' and act == 'approve_referral':
        if u['role'] != 'admin':
            messages.error(request, 'Only an administrator can approve referral discounts.')
            return redirect('/portal/referrals.php')
        rid = int(request.POST.get('referral_id', 0) or 0)
        ref = one('SELECT * FROM coe_course_referrals WHERE id = %s', [rid])
        if not ref or ref['status'] != 'pending_approval':
            messages.error(request, 'Referral is not in pending status.')
            return redirect('/portal/referrals.php')
        if not ref['referred_user_id'] or not ref['referred_enrollment_id']:
            messages.error(request, 'Cannot approve an unclaimed referral code.')
            return redirect('/portal/referrals.php')
        execute(
            "UPDATE coe_course_referrals SET status = 'approved', approved_at = NOW() WHERE id = %s AND status = 'pending_approval'",
            [rid],
        )
        _sync_referral_codes(int(ref['referrer_user_id']))
        messages.success(
            request,
            f"Approved referral {ref['code']}. Status is now Approved for both the original student and referred student accounts ({inr(ref['discount_paise'])} discount).",
        )
        return redirect('/portal/referrals.php')

    if request.method == 'POST' and act == 'set_referral_discount':
        if u['role'] != 'admin':
            return redirect('/portal/')
        try:
            pct = float(request.POST.get('discount_pct', 10))
        except ValueError:
            pct = -1
        if pct < 0 or pct > 100:
            messages.error(request, 'Discount rate must be between 0 and 100.')
            return redirect('/portal/referrals.php')
        execute('UPDATE coe_referral_config SET discount_pct = %s WHERE id = 1', [round(pct, 2)])
        messages.success(request, f'Referral discount rate updated to {pct:.2f}%.')
        return redirect('/portal/referrals.php')

    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    action = str(request.POST.get('action', '')).strip()
    back = '/portal/'
    today = datetime.date.today().isoformat()

    try:
        if action == 'enroll':
            back = '/portal/catalog.php'
            if u['role'] != 'student':
                raise ValueError('Use a student account to register.')
            bid = integer(request.POST, 'batch_id')
            with transaction.atomic():
                b = get_batch(bid, lock=True)
                active_course = value('SELECT active FROM coe_courses WHERE id = %s', [b['course_id']])
                if not active_course or b['status'] != 'open' or b['registration_deadline_str'] < today or b['start_date_str'] < today:
                    raise ValueError('Registration is closed for this batch.')
                if one('SELECT id FROM coe_enrollments WHERE user_id = %s AND batch_id = %s', [u['id'], bid]):
                    raise ValueError('You already have a registration for this batch. Contact the office if cancelled.')
                enrolled_cnt = int(value("SELECT COUNT(*) FROM coe_enrollments WHERE batch_id = %s AND status = 'registered'", [bid]) or 0)
                if enrolled_cnt >= int(b['capacity']):
                    raise ValueError('This batch is full.')

                # Student category and GPKP discount
                student_category = (
                    request.POST.get('student_category') or ''
                ).strip().lower()

                if student_category not in ('college', 'external'):
                    raise ValueError('Please select your student category.')

                roll_number = None

                # Verify GPKP students against the active college-student list.
                if student_category == 'college':
                    roll_number = (
                        request.POST.get('college_roll_number') or ''
                    ).strip().upper()

                    verify_gpkp_student(roll_number)

                    if (request.POST.get('referral_code') or '').strip():
                        raise ValueError(
                            'GPKP student discount and referral discount '
                            'cannot be combined.'
                        )

                # Store all fees in paise, matching the existing portal schema.
                original_fee = int(b['fee_paise'])
                discount_pct = 50 if student_category == 'college' else 0
                discount_type = 'gpkp' if student_category == 'college' else 'none'
                discount_amount = int(round(original_fee * discount_pct / 100))
                final_fee = original_fee - discount_amount

                execute(
                    """
                    INSERT INTO coe_enrollments
                    (
                        user_id,
                        batch_id,
                        fee_paise,
                        original_fee_paise,
                        discount_type,
                        discount_pct,
                        discount_paise,
                        student_category,
                        college_roll_number
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    [
                        u['id'],
                        bid,
                        final_fee,
                        original_fee,
                        discount_type,
                        discount_pct,
                        discount_amount,
                        student_category,
                        roll_number,
                    ],
                )

                new_enr = one(
                    """
                    SELECT id
                    FROM coe_enrollments
                    WHERE user_id = %s AND batch_id = %s
                    """,
                    [u['id'], bid],
                )

                # Referral codes remain available to external students only.
                ref_input = (
                    request.POST.get('referral_code') or ''
                ).strip()

                if ref_input:
                    if student_category != 'external':
                        raise ValueError(
                            'Referral discount cannot be combined with '
                            'GPKP discount.'
                        )

                    if not new_enr:
                        raise ValueError(
                            'Registration was not created. Please try again.'
                        )

                    ok, referral_message = _apply_referral_code_to_enrollment(
                        u['id'],
                        new_enr['id'],
                        ref_input,
                    )
                    if not ok:
                        raise ValueError(referral_message)

                # Audit every successful registration, with or without referral.
                audit(request, 'student_registered', f'Batch {bid}')

            messages.success(
                request,
                'Registration confirmed. Your fee details are shown in My dashboard.'
            )
            return redirect('/portal/')

        if u['role'] != 'admin':
            return HttpResponseForbidden('Staff access required.')

        with transaction.atomic():
            if action == 'import_brochure_courses':
                back = '/portal/courses.php'
                json_path = os.path.join(settings.BASE_DIR, 'static', 'assets', 'courses.json')
                with open(json_path, 'r', encoding='utf-8') as fp:
                    items = json.load(fp)
                for item in items:
                    title = f"{item['title']} — {item['weeks']} Weeks"
                    if not one('SELECT id FROM coe_courses WHERE title = %s', [title]):
                        execute(
                            'INSERT INTO coe_courses(title, domain, description, fee_paise, active) VALUES(%s, %s, %s, %s, 1)',
                            [title, item['domain'], f"Hands-on {item['weeks']}-week training. Course fee as listed in the COE brochure.", int(item['fee']) * 100],
                        )

            elif action == 'coordinator':
                bid = integer(request.POST, 'batch_id')
                back = f'/portal/batch.php?id={bid}'
                get_batch(bid, lock=True)
                tbl_exists = value("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'coe_batch_coordinators'")
                if not tbl_exists:
                    raise ValueError('Run Portal upgrade first to enable coordinator settings.')
                execute(
                    'INSERT INTO coe_batch_coordinators(batch_id, name, designation) VALUES(%s, %s, %s) ON DUPLICATE KEY UPDATE name = VALUES(name), designation = VALUES(designation)',
                    [bid, inp(request.POST, 'coordinator_name', 120), inp(request.POST, 'coordinator_designation', 150)],
                )

            elif action == 'course':
                back = '/portal/courses.php'
                cid = int(request.POST.get('id', 0) or 0)
                title = inp(request.POST, 'title', 150)
                domain = inp(request.POST, 'domain', 80)
                desc = inp(request.POST, 'description', 5000)
                fee = money_input(request.POST, 'fee')
                active = 1 if 'active' in request.POST else 0
                if cid:
                    execute('UPDATE coe_courses SET title = %s, domain = %s, description = %s, fee_paise = %s, active = %s WHERE id = %s', [title, domain, desc, fee, active, cid])
                else:
                    execute('INSERT INTO coe_courses(title, domain, description, fee_paise, active) VALUES(%s, %s, %s, %s, %s)', [title, domain, desc, fee, active])

            elif action == 'batch':
                back = '/portal/batches.php'
                bid = int(request.POST.get('id', 0) or 0)
                cid = integer(request.POST, 'course_id')
                if not one('SELECT id FROM coe_courses WHERE id = %s', [cid]):
                    raise ValueError('Select a course.')
                start = day_input(request.POST, 'start_date')
                end = day_input(request.POST, 'end_date')
                deadline = day_input(request.POST, 'registration_deadline')
                if end < start or deadline > start:
                    raise ValueError('End date must follow start date; registration deadline must be on or before the start date.')
                status = choose(request.POST, 'status', ['draft', 'open', 'closed', 'completed'])
                if status == 'completed' and end > today:
                    raise ValueError('A future batch cannot be completed.')
                capacity = integer(request.POST, 'capacity', 1, 5000)
                fee = money_input(request.POST, 'fee')
                att_min = decimal_input(request.POST, 'attendance_min', 0, 100)
                pass_min = decimal_input(request.POST, 'pass_min', 0, 100)
                code = inp(request.POST, 'code', 60)
                venue = inp(request.POST, 'venue', 190)
                trainer = inp(request.POST, 'trainer', 120)

                if bid:
                    old = get_batch(bid, lock=True)
                    lock_academic(bid)
                    cnt = int(value("SELECT COUNT(*) FROM coe_enrollments WHERE batch_id = %s AND status = 'registered'", [bid]) or 0)
                    if capacity < cnt:
                        raise ValueError('Capacity is below the registered student count.')
                    if cid != int(old['course_id']) and value('SELECT COUNT(*) FROM coe_enrollments WHERE batch_id = %s', [bid]):
                        raise ValueError('A registered batch cannot change course.')
                    if value('SELECT COUNT(*) FROM coe_sessions WHERE batch_id = %s AND (session_date < %s OR session_date > %s)', [bid, start, end]):
                        raise ValueError('Existing session dates must stay within the batch dates.')
                    if status == 'open' and value('SELECT COUNT(*) FROM coe_sessions WHERE batch_id = %s AND held = 1', [bid]):
                        raise ValueError('A batch with recorded attendance cannot reopen registration.')
                    execute(
                        'UPDATE coe_batches SET course_id=%s, code=%s, start_date=%s, end_date=%s, registration_deadline=%s, fee_paise=%s, capacity=%s, attendance_min=%s, pass_min=%s, venue=%s, trainer=%s, status=%s WHERE id=%s',
                        [cid, code, start, end, deadline, fee, capacity, att_min, pass_min, venue, trainer, status, bid],
                    )
                else:
                    execute(
                        'INSERT INTO coe_batches(course_id, code, start_date, end_date, registration_deadline, fee_paise, capacity, attendance_min, pass_min, venue, trainer, status) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                        [cid, code, start, end, deadline, fee, capacity, att_min, pass_min, venue, trainer, status],
                    )

            elif action == 'session':
                bid = integer(request.POST, 'batch_id')
                back = f'/portal/batch.php?id={bid}'
                b = get_batch(bid, lock=True)
                lock_academic(bid)
                s_date = day_input(request.POST, 'session_date')
                if s_date < b['start_date_str'] or s_date > b['end_date_str']:
                    raise ValueError('Session must be inside the batch date range.')
                s_time = inp(request.POST, 'start_time', 5)
                e_time = inp(request.POST, 'end_time', 5)
                if not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', s_time) or not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', e_time) or e_time <= s_time:
                    raise ValueError('Enter a valid start and end time.')
                if value('SELECT COUNT(*) FROM coe_sessions WHERE batch_id = %s AND session_date = %s AND start_time < %s AND end_time > %s', [bid, s_date, e_time, s_time]):
                    raise ValueError('This session overlaps another session.')
                execute('INSERT INTO coe_sessions(batch_id, session_date, start_time, end_time, topic) VALUES(%s, %s, %s, %s, %s)', [bid, s_date, s_time, e_time, inp(request.POST, 'topic', 190)])

            elif action == 'delete_session':
                sid = integer(request.POST, 'session_id')
                s = one('SELECT * FROM coe_sessions WHERE id = %s', [sid])
                if not s:
                    raise ValueError('Session not found.')
                bid = int(s['batch_id'])
                back = f'/portal/batch.php?id={bid}'
                get_batch(bid, lock=True)
                lock_academic(bid)
                if s['held']:
                    raise ValueError('A held session cannot be deleted.')
                execute('DELETE FROM coe_sessions WHERE id = %s', [sid])

            elif action == 'attendance':
                sid = integer(request.POST, 'session_id')
                s = one('SELECT * FROM coe_sessions WHERE id = %s', [sid])
                if not s:
                    raise ValueError('Session not found.')
                bid = int(s['batch_id'])
                back = f'/portal/attendance.php?session={sid}'
                b = get_batch(bid, lock=True)
                lock_academic(bid)
                if fmt_date(s['session_date']) > today:
                    raise ValueError('Attendance cannot be entered for a future date.')
                if b['status'] in ('open', 'draft'):
                    raise ValueError('Close batch registration before marking attendance.')
                students_list = rows("SELECT id FROM coe_enrollments WHERE batch_id = %s AND status = 'registered'", [bid])
                if not students_list:
                    raise ValueError('No registered students.')
                for st in students_list:
                    pres = request.POST.get(f"attendance[{st['id']}]")
                    if pres not in ('0', '1'):
                        raise ValueError('Mark every student present or absent.')
                    execute(
                        'INSERT INTO coe_attendance(session_id, enrollment_id, present) VALUES(%s, %s, %s) ON DUPLICATE KEY UPDATE present = VALUES(present)',
                        [sid, st['id'], int(pres)],
                    )
                execute('UPDATE coe_sessions SET held = 1 WHERE id = %s', [sid])

            elif action == 'exam':
                bid = integer(request.POST, 'batch_id')
                back = f'/portal/batch.php?id={bid}'
                b = get_batch(bid, lock=True)
                lock_academic(bid)
                ex_date = day_input(request.POST, 'exam_date')
                if ex_date < b['start_date_str']:
                    raise ValueError('Exam date cannot be before the batch start.')
                max_m = decimal_input(request.POST, 'max_marks', 1, 10000)
                existing = one('SELECT * FROM coe_exams WHERE batch_id = %s', [bid])
                if existing and value('SELECT COUNT(*) FROM coe_marks WHERE exam_id = %s', [existing['id']]):
                    raise ValueError('Exam settings are locked once marks are recorded.')
                execute(
                    'INSERT INTO coe_exams(batch_id, title, exam_date, max_marks) VALUES(%s, %s, %s, %s) ON DUPLICATE KEY UPDATE title = VALUES(title), exam_date = VALUES(exam_date), max_marks = VALUES(max_marks)',
                    [bid, inp(request.POST, 'title', 150), ex_date, max_m],
                )

            elif action == 'marks':
                bid = integer(request.POST, 'batch_id')
                back = f'/portal/marks.php?batch={bid}'
                get_batch(bid, lock=True)
                lock_academic(bid)
                ex = one('SELECT * FROM coe_exams WHERE batch_id = %s', [bid])
                if not ex or fmt_date(ex['exam_date']) > today:
                    raise ValueError('Schedule the exam and wait until its date before recording marks.')
                for st in rows("SELECT id FROM coe_enrollments WHERE batch_id = %s AND status = 'registered'", [bid]):
                    m_raw = str(request.POST.get(f"marks[{st['id']}]", '')).strip()
                    if m_raw == '':
                        continue
                    try:
                        m_val = float(m_raw)
                    except ValueError:
                        raise ValueError('Marks must be between 0 and the maximum.')
                    if m_val < 0 or m_val > float(ex['max_marks']):
                        raise ValueError('Marks must be between 0 and the maximum.')
                    execute(
                        'INSERT INTO coe_marks(exam_id, enrollment_id, marks) VALUES(%s, %s, %s) ON DUPLICATE KEY UPDATE marks = VALUES(marks)',
                        [ex['id'], st['id'], round(m_val, 2)],
                    )

            elif action == 'payment':
                eid = integer(request.POST, 'enrollment_id')
                e = stats(eid)
                back = f'/portal/student.php?id={eid}'
                get_batch(int(e['batch_id']), lock=True)
                lock_academic(int(e['batch_id']))
                e = stats(eid)
                if e['status'] != 'registered':
                    raise ValueError('Registration is cancelled.')
                amt = money_input(request.POST, 'amount')
                if amt < 1 or amt > int(e['balance_paise']):
                    raise ValueError('Payment must be positive and cannot exceed the outstanding fee.')
                p_date = day_input(request.POST, 'paid_on')
                if p_date > today:
                    raise ValueError('Payment date cannot be in the future.')
                method = choose(request.POST, 'method', ['Cash', 'UPI', 'Bank Transfer', 'Cheque'])
                ref = inp(request.POST, 'reference', 150)
                execute(
                    'INSERT INTO coe_payments(enrollment_id, amount_paise, paid_on, method, reference, recorded_by) VALUES(%s, %s, %s, %s, %s, %s)',
                    [eid, amt, p_date, method, ref, u['id']],
                )

            elif action == 'void_payment':
                pid = integer(request.POST, 'payment_id')
                p = one('SELECT * FROM coe_payments WHERE id = %s', [pid])
                if not p:
                    raise ValueError('Payment not found.')
                e = stats(int(p['enrollment_id']))
                back = f"/portal/student.php?id={e['id']}"
                get_batch(int(e['batch_id']), lock=True)
                lock_academic(int(e['batch_id']))
                execute('UPDATE coe_payments SET void_reason = %s, voided_at = NOW() WHERE id = %s AND voided_at IS NULL', [inp(request.POST, 'reason', 500), pid])

            elif action == 'expense':
                back = '/portal/finance.php'
                bid = integer(request.POST, 'batch_id')
                get_batch(bid, lock=True)
                amt = money_input(request.POST, 'amount')
                if amt < 1:
                    raise ValueError('Expense must be positive.')
                s_date = day_input(request.POST, 'spent_on')
                if s_date > today:
                    raise ValueError('Expense date cannot be in the future.')
                execute(
                    'INSERT INTO coe_expenses(batch_id, category, payee, description, amount_paise, spent_on, reference, recorded_by) VALUES(%s, %s, %s, %s, %s, %s, %s, %s)',
                    [bid, inp(request.POST, 'category', 80), inp(request.POST, 'payee', 150), inp(request.POST, 'description', 500), amt, s_date, inp(request.POST, 'reference', 150), u['id']],
                )

            elif action == 'void_expense':
                back = '/portal/finance.php'
                execute('UPDATE coe_expenses SET void_reason = %s, voided_at = NOW() WHERE id = %s AND voided_at IS NULL', [inp(request.POST, 'reason', 500), integer(request.POST, 'expense_id')])

            elif action == 'cancel':
                eid = integer(request.POST, 'enrollment_id')
                e = stats(eid)
                back = f'/portal/student.php?id={eid}'
                get_batch(int(e['batch_id']), lock=True)
                e = stats(eid)
                if e['paid'] > 0 or (e['certificate'] and not e['certificate']['revoked_at']):
                    raise ValueError('Cancellation blocked: valid payment or released certificate exists. Contact the office for refund processing.')
                inp(request.POST, 'reason', 500)
                execute("UPDATE coe_enrollments SET status = 'cancelled' WHERE id = %s", [eid])

            elif action == 'issue':
                eid = integer(request.POST, 'enrollment_id')
                e = stats(eid)
                back = f'/portal/student.php?id={eid}'
                get_batch(int(e['batch_id']), lock=True)
                e = stats(eid)
                if e['reasons']:
                    raise ValueError('; '.join(e['reasons']))
                if e['certificate'] and not e['certificate']['revoked_at']:
                    raise ValueError('Certificate already released.')
                token = secrets.token_hex(32)
                args = [token, u['id'], e['name'], e['title'], e['code'], e['start_date_str'], e['end_date_str'], round(e['attendance'], 2), round(e['score'], 2), eid]
                if e['certificate']:
                    execute(
                        'UPDATE coe_certificates SET token=%s, issued_by=%s, student_name=%s, course_title=%s, batch_code=%s, start_date=%s, end_date=%s, attendance_pct=%s, score_pct=%s, issued_at=NOW(), revoked_at=NULL, revoke_reason=NULL WHERE enrollment_id=%s',
                        args,
                    )
                else:
                    execute(
                        'INSERT INTO coe_certificates(token, issued_by, student_name, course_title, batch_code, start_date, end_date, attendance_pct, score_pct, enrollment_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                        args,
                    )

            elif action == 'revoke':
                eid = integer(request.POST, 'enrollment_id')
                e = stats(eid)
                back = f'/portal/student.php?id={eid}'
                get_batch(int(e['batch_id']), lock=True)
                execute('UPDATE coe_certificates SET revoked_at = NOW(), revoke_reason = %s WHERE enrollment_id = %s AND revoked_at IS NULL', [inp(request.POST, 'reason', 500), eid])

            else:
                raise ValueError('Unknown action.')

            rec_id = request.POST.get('id') or request.POST.get('enrollment_id') or request.POST.get('batch_id') or request.POST.get('session_id') or request.POST.get('payment_id') or request.POST.get('expense_id')
            audit(request, action, json.dumps({'record': rec_id, 'reason': request.POST.get('reason')}, ensure_ascii=False))
        messages.success(request, 'Saved successfully.')
    except IntegrityError:
        messages.error(request, 'Unable to save. Check for duplicate course/batch/session entries and retry after reviewing the current record.')
    except ValueError as e:
        messages.error(request, str(e))
    except Exception:
        messages.error(request, 'Unable to save. Check your inputs and retry.')
    return redirect(back)



def portal_referrals(request):
    u, resp = _require_user(request)
    if resp:
        return resp
    _sync_referral_codes()
    pct = _get_referral_discount_pct()
    status_map = {
        'available': 'Available (1 student)',
        'pending_approval': 'Pending (awaiting certificate & admin approval)',
        'approved': 'Approved (Original student discount)',
    }
    if u['role'] == 'admin':
        referrer_options = rows(
            """
            SELECT u1.id, u1.name, u1.email, COUNT(r.id) AS total_rows
            FROM coe_course_referrals r
            JOIN coe_users u1 ON u1.id = r.referrer_user_id
            GROUP BY u1.id, u1.name, u1.email
            ORDER BY u1.name ASC, u1.id ASC
            """
        )
        raw_ref_id = (request.GET.get('referrer_id') or '').strip()
        selected_referrer_id = None
        if raw_ref_id.isdigit():
            cand = int(raw_ref_id)
            if any(int(opt['id']) == cand for opt in referrer_options):
                selected_referrer_id = cand
        if selected_referrer_id is None and referrer_options:
            selected_referrer_id = int(referrer_options[0]['id'])

        selected_referrer = next(
            (opt for opt in referrer_options if int(opt['id']) == selected_referrer_id),
            None,
        )

        student_referrals = []
        if selected_referrer_id is not None:
            student_referrals = rows(
                """
                SELECT r.*,
                       u1.name AS referrer_name, c1.title AS source_course, b1.code AS source_batch,
                       u2.name AS referred_name, u2.email AS referred_email,
                       c2.title AS referred_course, b2.code AS referred_batch,
                       cert.id AS cert_id
                FROM coe_course_referrals r
                JOIN coe_users u1 ON u1.id = r.referrer_user_id
                JOIN coe_enrollments e1 ON e1.id = r.source_enrollment_id
                JOIN coe_batches b1 ON b1.id = e1.batch_id
                JOIN coe_courses c1 ON c1.id = b1.course_id
                LEFT JOIN coe_users u2 ON u2.id = r.referred_user_id
                LEFT JOIN coe_enrollments e2 ON e2.id = r.referred_enrollment_id
                LEFT JOIN coe_batches b2 ON b2.id = e2.batch_id
                LEFT JOIN coe_courses c2 ON c2.id = b2.course_id
                LEFT JOIN coe_certificates cert ON cert.enrollment_id = r.referred_enrollment_id AND cert.revoked_at IS NULL
                WHERE r.referrer_user_id = %s
                ORDER BY r.id DESC
                """,
                [selected_referrer_id],
            )
            for r in student_referrals:
                r['discount_inr'] = inr(r['discount_paise'])
                r['status_label'] = status_map.get(r['status'], r['status'])
                r['approved_at_str'] = r['approved_at'].strftime('%d %b %Y, %H:%M') if r['approved_at'] else ''
                r['has_certificate'] = bool(r.get('cert_id'))

        return render(
            request,
            'portal/referrals.html',
            {
                'page_title': 'Referrals & discount',
                'is_admin': True,
                'discount_pct': f'{pct:.2f}',
                'max_referrals': MAX_REFERRALS_PER_ENROLLMENT,
                'referrer_options': referrer_options,
                'selected_referrer_id': selected_referrer_id,
                'selected_referrer': selected_referrer,
                'student_referrals': student_referrals,
            },
        )
    else:
        my_codes = rows(
            """
            SELECT r.*,
                   c1.title AS source_course, b1.code AS source_batch,
                   u2.name AS referred_name, c2.title AS referred_course,
                   cert.id AS cert_id
            FROM coe_course_referrals r
            JOIN coe_enrollments e1 ON e1.id = r.source_enrollment_id
            JOIN coe_batches b1 ON b1.id = e1.batch_id
            JOIN coe_courses c1 ON c1.id = b1.course_id
            LEFT JOIN coe_users u2 ON u2.id = r.referred_user_id
            LEFT JOIN coe_enrollments e2 ON e2.id = r.referred_enrollment_id
            LEFT JOIN coe_batches b2 ON b2.id = e2.batch_id
            LEFT JOIN coe_courses c2 ON c2.id = b2.course_id
            LEFT JOIN coe_certificates cert ON cert.enrollment_id = r.referred_enrollment_id AND cert.revoked_at IS NULL
            WHERE r.referrer_user_id = %s
            ORDER BY r.id DESC
            """,
            [u['id']],
        )
        for c in my_codes:
            c['discount_inr'] = inr(c['discount_paise'])
            c['status_label'] = status_map.get(c['status'], c['status'])
            c['has_certificate'] = bool(c.get('cert_id'))

        unreferred_enrollments = rows(
            """
            SELECT e.id, b.code, c.title
            FROM coe_enrollments e
            JOIN coe_batches b ON b.id = e.batch_id
            JOIN coe_courses c ON c.id = b.course_id
            WHERE e.user_id = %s
              AND e.status = 'registered'
              AND NOT EXISTS (SELECT 1 FROM coe_course_referrals r WHERE r.referred_enrollment_id = e.id)
            ORDER BY e.id DESC
            """,
            [u['id']],
        )

        my_claimed = rows(
            """
            SELECT r.*, u1.name AS referrer_name, c2.title AS referred_course, b2.code AS referred_batch
            FROM coe_course_referrals r
            JOIN coe_users u1 ON u1.id = r.referrer_user_id
            JOIN coe_enrollments e2 ON e2.id = r.referred_enrollment_id
            JOIN coe_batches b2 ON b2.id = e2.batch_id
            JOIN coe_courses c2 ON c2.id = b2.course_id
            WHERE r.referred_user_id = %s
            ORDER BY r.id DESC
            """,
            [u['id']],
        )
        for m in my_claimed:
            m['discount_inr'] = inr(m['discount_paise'])
            m['status_label'] = status_map.get(m['status'], m['status'])

        return render(
            request,
            'portal/referrals.html',
            {
                'page_title': 'Referrals & discount',
                'is_admin': False,
                'discount_pct': f'{pct:.2f}',
                'max_referrals': MAX_REFERRALS_PER_ENROLLMENT,
                'my_codes': my_codes,
                'unreferred_enrollments': unreferred_enrollments,
                'my_claimed': my_claimed,
            },
        )


def _ensure_trainer_courses_table():
    execute(
        """
        CREATE TABLE IF NOT EXISTS coe_trainer_courses (
            id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            trainer_user_id INT UNSIGNED NOT NULL,
            course_id INT UNSIGNED NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY uq_trainer_course (trainer_user_id, course_id)
        )
        """
    )


def portal_trainer(request):
    u, resp = _require_user(request)
    if resp:
        return resp
    _ensure_trainer_courses_table()
    is_adm = (u.get('role') == 'admin')
    if not (_is_trainer(u) or is_adm):
        messages.error(request, 'Trainer or Admin access only.')
        return redirect('/portal/')

    if is_adm:
        t_batches = rows(
            """
            SELECT b.*, c.title AS course_title, c.domain AS course_domain,
                   (SELECT COUNT(*) FROM coe_enrollments e WHERE e.batch_id = b.id AND e.status = 'registered') AS enrolled_count
            FROM coe_batches b
            JOIN coe_courses c ON c.id = b.course_id
            ORDER BY b.id DESC
            """
        )
    else:
        t_batches = _trainer_batches(u)
    batch_ids = [int(b['id']) for b in t_batches]

    if request.method == 'POST':
        act = (request.POST.get('action') or '').strip()
        if act == 'admin_save_trainer':
            if not is_adm:
                messages.error(request, 'Only an administrator can create or update trainer accounts.')
                return redirect('/portal/trainer.php')
            try:
                t_name = inp(request.POST, 'trainer_name', 120)
                t_email = inp(request.POST, 'trainer_email', 190).lower()
                t_pw = str(request.POST.get('trainer_password') or '').strip()
                t_phone = inp(request.POST, 'trainer_phone', 25)
            except ValueError as exc:
                messages.error(request, str(exc))
                return redirect('/portal/trainer.php')
            raw_cids = request.POST.getlist('course_ids')
            selected_cids = sorted({int(cid) for cid in raw_cids if str(cid).isdigit()})

            if not t_name or not t_email:
                messages.error(request, 'Trainer name and email are required.')
                return redirect('/portal/trainer.php')

            edit_tid_raw = (request.POST.get('trainer_id') or '').strip()
            existing = None
            if edit_tid_raw.isdigit():
                existing = one(
                    "SELECT id, role FROM coe_users WHERE id = %s AND role = 'trainer'",
                    [int(edit_tid_raw)],
                )
                if not existing:
                    messages.error(request, 'The trainer account selected for editing was not found.')
                    return redirect('/portal/trainer.php')

            # Never promote an existing student/admin account just because its email was entered here.
            email_owner = one("SELECT id, role FROM coe_users WHERE email = %s", [t_email])
            if email_owner and (not existing or int(email_owner['id']) != int(existing['id'])):
                messages.error(request, 'This email address is already used by another account. Use a different email address.')
                return redirect('/portal/trainer.php')

            if existing:
                trainer_uid = int(existing['id'])
                if t_pw:
                    execute(
                        "UPDATE coe_users SET name = %s, email = %s, phone = %s, password_hash = %s WHERE id = %s AND role = 'trainer'",
                        [t_name, t_email, t_phone, make_password(t_pw), trainer_uid],
                    )
                    messages.success(request, f"Updated trainer {t_name} ({t_email}). Password updated successfully.")
                else:
                    execute(
                        "UPDATE coe_users SET name = %s, email = %s, phone = %s WHERE id = %s AND role = 'trainer'",
                        [t_name, t_email, t_phone, trainer_uid],
                    )
                    messages.success(request, f"Updated trainer {t_name} ({t_email}). Existing password unchanged.")
            else:
                if not t_pw:
                    messages.error(request, 'Set an initial password when creating a new trainer account.')
                    return redirect('/portal/trainer.php')
                execute(
                    "INSERT INTO coe_users(name, email, password_hash, role, phone) VALUES(%s, %s, %s, 'trainer', %s)",
                    [t_name, t_email, make_password(t_pw), t_phone],
                )
                created = one("SELECT id FROM coe_users WHERE email = %s AND role = 'trainer'", [t_email])
                if not created:
                    messages.error(request, 'Trainer account could not be created. Please try again.')
                    return redirect('/portal/trainer.php')
                trainer_uid = int(created['id'])
                messages.success(request, f"Created trainer {t_name} ({t_email}). Share the initial password securely.")

            execute("DELETE FROM coe_trainer_courses WHERE trainer_user_id = %s", [trainer_uid])
            for cid in selected_cids:
                execute(
                    "INSERT IGNORE INTO coe_trainer_courses(trainer_user_id, course_id) VALUES(%s, %s)",
                    [trainer_uid, cid],
                )

            if selected_cids:
                c_placeholders = ','.join(['%s'] * len(selected_cids))
                execute(
                    f"UPDATE coe_batches SET trainer = %s WHERE course_id IN ({c_placeholders}) AND (trainer IS NULL OR TRIM(trainer) = '' OR LOWER(TRIM(trainer)) = LOWER(%s))",
                    [t_name] + selected_cids + [t_name],
                )

            messages.info(request, f"Assigned {len(selected_cids)} course(s) to {t_name}.")
            return redirect('/portal/trainer.php')

        enr_id = int(request.POST.get('enrollment_id', 0) or 0)
        enr = None
        if enr_id and batch_ids:
            placeholders = ','.join(['%s'] * len(batch_ids))
            enr = one(
                f"SELECT * FROM coe_enrollments WHERE id = %s AND batch_id IN ({placeholders})",
                [enr_id] + batch_ids,
            )
        if not enr:
            messages.error(request, 'Enrollment does not belong to your assigned courses/batches.')
            return redirect('/portal/trainer.php')

        if act == 'trainer_record_payment':
            raw_amt = (request.POST.get('amount_inr') or '').strip()
            method = (request.POST.get('method') or 'Cash').strip()
            if method not in ('Cash', 'UPI', 'Bank Transfer', 'Cheque'):
                method = 'Cash'
            ref_txt = (request.POST.get('reference') or '').strip() or f"Trainer {u['name']}"
            try:
                amt_paise = int(round(float(raw_amt) * 100))
            except Exception:
                amt_paise = 0
            if amt_paise <= 0:
                messages.error(request, 'Enter a valid positive fee amount.')
            else:
                execute(
                    "INSERT INTO coe_payments(enrollment_id, amount_paise, paid_on, method, reference, recorded_by) VALUES(%s, %s, CURDATE(), %s, %s, %s)",
                    [enr_id, amt_paise, method, ref_txt, int(u['id'])],
                )
                _sync_referral_codes(int(enr['user_id']))
                messages.success(request, f"Recorded payment of {inr(amt_paise)} ({method}).")
            return redirect(f"/portal/trainer.php?batch_id={int(enr['batch_id'])}")

        elif act == 'trainer_issue_cert':
            paid_paise = int(value("SELECT COALESCE(SUM(amount_paise), 0) FROM coe_payments WHERE enrollment_id = %s AND voided_at IS NULL", [enr_id]) or 0)
            if paid_paise < int(enr['fee_paise'] or 0):
                messages.error(request, 'Full fee payment is required before issuing a certificate.')
            else:
                existing_cert = one("SELECT id FROM coe_certificates WHERE enrollment_id = %s AND revoked_at IS NULL", [enr_id])
                if existing_cert:
                    messages.info(request, f"Certificate already issued: COE-{pad6(existing_cert['id'])}")
                else:
                    meta = one(
                        """
                        SELECT st.name AS student_name, c.title AS course_title, b.code AS batch_code, b.start_date, b.end_date
                        FROM coe_enrollments e
                        JOIN coe_users st ON st.id = e.user_id
                        JOIN coe_batches b ON b.id = e.batch_id
                        JOIN coe_courses c ON c.id = b.course_id
                        WHERE e.id = %s
                        """,
                        [enr_id],
                    )
                    att_total = int(value("SELECT COUNT(*) FROM coe_attendance WHERE enrollment_id = %s", [enr_id]) or 0)
                    att_present = int(value("SELECT COUNT(*) FROM coe_attendance WHERE enrollment_id = %s AND present = 1", [enr_id]) or 0)
                    att_pct = round((att_present * 100.0 / att_total), 2) if att_total else 0.0
                    avg_marks = float(value("SELECT COALESCE(AVG(marks), 0) FROM coe_marks WHERE enrollment_id = %s", [enr_id]) or 0.0)
                    tok = secrets.token_hex(32)
                    execute(
                        """
                        INSERT INTO coe_certificates(
                            enrollment_id, token, issued_by, student_name, course_title,
                            batch_code, start_date, end_date, attendance_pct, score_pct
                        ) VALUES(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        [
                            enr_id,
                            tok,
                            int(u['id']),
                            meta['student_name'] if meta else '',
                            meta['course_title'] if meta else '',
                            meta['batch_code'] if meta else '',
                            meta['start_date'] if meta else datetime.date.today(),
                            meta['end_date'] if meta else datetime.date.today(),
                            att_pct,
                            round(avg_marks, 2),
                        ],
                    )
                    cert_row = one("SELECT id FROM coe_certificates WHERE enrollment_id = %s AND revoked_at IS NULL", [enr_id])
                    cert_no = f"COE-{pad6(cert_row['id'])}" if cert_row else tok[:12]
                    messages.success(request, f"Issued certificate {cert_no}.")
            return redirect(f"/portal/trainer.php?batch_id={int(enr['batch_id'])}")

    if is_adm:
        assigned_courses = rows("SELECT id, title, domain, fee_paise FROM coe_courses ORDER BY title")
    else:
        assigned_courses = rows(
            """
            SELECT c.id, c.title, c.domain, c.fee_paise
            FROM coe_trainer_courses tc
            JOIN coe_courses c ON c.id = tc.course_id
            WHERE tc.trainer_user_id = %s
            ORDER BY c.title
            """,
            [int(u['id'])],
        )

    for ac in assigned_courses:
        cid = int(ac['id'])
        c_batches = [b for b in t_batches if int(b['course_id']) == cid]
        c_bids = [int(b['id']) for b in c_batches]
        ac['batch_count'] = len(c_batches)
        ac['fee_inr'] = inr(ac['fee_paise'])
        if c_bids:
            c_ph = ','.join(['%s'] * len(c_bids))
            c_students = int(value(
                f"SELECT COUNT(*) FROM coe_enrollments WHERE batch_id IN ({c_ph}) AND status = 'registered'",
                c_bids,
            ) or 0)
            c_fee_p = int(value(
                f"SELECT COALESCE(SUM(fee_paise), 0) FROM coe_enrollments WHERE batch_id IN ({c_ph}) AND status = 'registered'",
                c_bids,
            ) or 0)
            c_col_p = int(value(
                f"""
                SELECT COALESCE(SUM(p.amount_paise), 0)
                FROM coe_payments p
                JOIN coe_enrollments e ON e.id = p.enrollment_id
                WHERE e.batch_id IN ({c_ph}) AND e.status = 'registered' AND p.voided_at IS NULL
                """,
                c_bids,
            ) or 0)
        else:
            c_students = 0
            c_fee_p = 0
            c_col_p = 0
        ac['student_count'] = c_students
        ac['collected_inr'] = inr(c_col_p)
        ac['balance_inr'] = inr(max(0, c_fee_p - c_col_p))

    req_bid = (request.GET.get('batch_id') or '').strip()
    active_batch = None
    if req_bid.isdigit():
        cand_id = int(req_bid)
        active_batch = next((b for b in t_batches if int(b['id']) == cand_id), None)
    if not active_batch and t_batches:
        active_batch = t_batches[0]

    total_collected_paise = 0
    total_fee_paise = 0
    total_students = 0
    if batch_ids:
        placeholders = ','.join(['%s'] * len(batch_ids))
        total_students = int(value(
            f"SELECT COUNT(*) FROM coe_enrollments WHERE batch_id IN ({placeholders}) AND status = 'registered'",
            batch_ids,
        ) or 0)
        total_fee_paise = int(value(
            f"SELECT COALESCE(SUM(fee_paise), 0) FROM coe_enrollments WHERE batch_id IN ({placeholders}) AND status = 'registered'",
            batch_ids,
        ) or 0)
        total_collected_paise = int(value(
            f"""
            SELECT COALESCE(SUM(p.amount_paise), 0)
            FROM coe_payments p
            JOIN coe_enrollments e ON e.id = p.enrollment_id
            WHERE e.batch_id IN ({placeholders}) AND e.status = 'registered' AND p.voided_at IS NULL
            """,
            batch_ids,
        ) or 0)

    batch_students = []
    batch_sessions = []
    if active_batch:
        batch_sessions = rows(
            """
            SELECT s.id, s.topic, s.session_date, s.start_time, s.end_time,
                   (SELECT COUNT(*) FROM coe_attendance a WHERE a.session_id = s.id AND a.present = 1) AS present_count,
                   (SELECT COUNT(*) FROM coe_attendance a WHERE a.session_id = s.id) AS marked_count
            FROM coe_sessions s
            WHERE s.batch_id = %s
            ORDER BY s.session_date DESC, s.id DESC
            """,
            [int(active_batch['id'])],
        )
        for sess in batch_sessions:
            sess['session_date_str'] = fmt_date(sess['session_date'])
            sess['start_time_str'] = fmt_time(sess['start_time'])
            sess['end_time_str'] = fmt_time(sess['end_time'])

        batch_students = rows(
            """
            SELECT e.id AS enrollment_id, e.fee_paise, e.status,
                   st.name AS student_name, st.email AS student_email, st.phone AS student_phone, st.institute AS student_institute,
                   COALESCE((SELECT SUM(p.amount_paise) FROM coe_payments p WHERE p.enrollment_id = e.id AND p.voided_at IS NULL), 0) AS paid_paise,
                   MAX(c.id) AS cert_id
            FROM coe_enrollments e
            JOIN coe_users st ON st.id = e.user_id
            LEFT JOIN coe_certificates c ON c.enrollment_id = e.id AND c.revoked_at IS NULL
            WHERE e.batch_id = %s AND e.status = 'registered'
            GROUP BY e.id, e.fee_paise, e.status, st.name, st.email, st.phone, st.institute
            ORDER BY st.name ASC, e.id DESC
            """,
            [int(active_batch['id'])],
        )
        for s in batch_students:
            fee_p = int(s['fee_paise'] or 0)
            paid_p = int(s['paid_paise'] or 0)
            bal_p = max(0, fee_p - paid_p)
            s['balance_paise'] = bal_p
            s['fee_inr'] = inr(fee_p)
            s['paid_inr'] = inr(paid_p)
            s['balance_inr'] = inr(bal_p)
            s['cert_code'] = f"COE-{pad6(s['cert_id'])}" if s.get('cert_id') else ''

    trainer_accounts = []
    batch_trainer_names = []
    all_courses = []
    course_groups = []
    if is_adm:
        all_courses = rows("SELECT id, title, domain FROM coe_courses ORDER BY domain, title")
        grp_map = {}
        for c in all_courses:
            dom = (c.get('domain') or 'General').strip() or 'General'
            grp_map.setdefault(dom, []).append(c)
        course_groups = [{'domain': k, 'courses': v} for k, v in grp_map.items()]
        batch_trainer_names = [
            r['trainer']
            for r in rows("SELECT DISTINCT TRIM(trainer) AS trainer FROM coe_batches WHERE trainer IS NOT NULL AND TRIM(trainer) <> '' ORDER BY trainer")
            if r.get('trainer')
        ]
        trainer_accounts = rows(
            """
            SELECT u.id, u.name, u.email, u.phone,
                   GROUP_CONCAT(DISTINCT c.id ORDER BY c.title SEPARATOR ',') AS assigned_course_ids,
                   GROUP_CONCAT(DISTINCT c.title ORDER BY c.title SEPARATOR ', ') AS assigned_courses,
                   GROUP_CONCAT(DISTINCT b.code ORDER BY b.id DESC SEPARATOR ', ') AS batch_codes
            FROM coe_users u
            LEFT JOIN coe_trainer_courses tc ON tc.trainer_user_id = u.id
            LEFT JOIN coe_courses c ON c.id = tc.course_id
            LEFT JOIN coe_batches b ON b.course_id = c.id
            WHERE u.role = 'trainer'
            GROUP BY u.id, u.name, u.email, u.phone
            ORDER BY u.name ASC, u.id DESC
            """
        )

    return render(
        request,
        'portal/trainer.html',
        {
            'page_title': 'Trainer Workspace',
            'is_admin': is_adm,
            'trainer_name': u.get('name') or 'Trainer',
            'assigned_courses': assigned_courses,
            'trainer_batches': t_batches,
            'active_batch': active_batch,
            'batch_sessions': batch_sessions,
            'batch_students': batch_students,
            'total_students': total_students,
            'total_collected_inr': inr(total_collected_paise),
            'total_pending_inr': inr(max(0, total_fee_paise - total_collected_paise)),
            'trainer_accounts': trainer_accounts,
            'batch_trainer_names': batch_trainer_names,
            'all_courses': all_courses,
            'course_groups': course_groups,
        },
    )


def pub_visitor_checkin(request):
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])
    try:
        name = inp(request.POST, 'name', 120)
        phone = inp(request.POST, 'phone', 25)
        if not re.fullmatch(r'[+0-9 ()-]{7,25}', phone):
            raise ValueError('Enter a valid mobile number.')
        interest = str(request.POST.get('interest', '')).strip()[:120]
        page_visited = str(request.POST.get('page_visited', '/')).strip()[:190] or '/'
        ip = request.META.get('REMOTE_ADDR', '')[:45]
        u = current_user(request)
        uid = int(u['id']) if u else None
        execute(
            'INSERT INTO coe_visitors(name, phone, interest, page_visited, ip_address, user_id) VALUES(%s, %s, %s, %s, %s, %s)',
            [name, phone, interest, page_visited, ip, uid],
        )
        request.session['visitor_recorded'] = True
        return JsonResponse({'ok': True})
    except ValueError as e:
        return JsonResponse({'ok': False, 'error': str(e)}, status=400)


def portal_visitors(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    q = str(request.GET.get('q', '')).strip()[:190]
    where = ''
    args = []
    if q:
        where = ' WHERE LOCATE(%s, name) > 0 OR LOCATE(%s, phone) > 0 OR LOCATE(%s, interest) > 0'
        args = [q, q, q]
    visitors = rows(f'SELECT * FROM coe_visitors{where} ORDER BY id DESC LIMIT 500', args)
    for v in visitors:
        v['visited_at_str'] = fmt_dt(v['visited_at'])
    total_count = int(value('SELECT COUNT(*) FROM coe_visitors') or 0)
    return render(
        request,
        'portal/visitors.html',
        {
            'page_title': 'Website visitor log',
            'visitors': visitors,
            'total_count': total_count,
            'q': q,
        },
    )
