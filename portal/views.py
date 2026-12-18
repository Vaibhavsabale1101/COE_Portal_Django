from django.utils import timezone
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
    if not _is_trainer(u):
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

        # Fetch all sessions belonging to this batch
    sessions = rows(
        'SELECT * FROM coe_sessions WHERE batch_id = %s ORDER BY session_date, start_time',
        [b['id']]
    )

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
    reg_error = ''
    reg_form = {}
    courses = rows("SELECT id, title, domain, fee_paise FROM coe_courses WHERE active = 1 ORDER BY title")
    batches = rows(
        "SELECT b.id, b.course_id, b.code, b.fee_paise, b.status, c.title AS course_title "
        "FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id ORDER BY b.id DESC"
    )
    if request.method == 'POST' and request.POST.get('action') == 'register_student':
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

            course_id = int(request.POST.get('course_id', 0) or 0)
            batch_id = int(request.POST.get('batch_id', 0) or 0)
            student_category = inp(request.POST, 'student_category', 20) or 'external'
            if student_category not in ('external', 'gpkp'):
                student_category = 'external'
            college_roll_number = inp(request.POST, 'college_roll_number', 30) or None

            discount_type = inp(request.POST, 'discount_type', 30) or 'none'
            if discount_type not in ('none', 'percent', 'flat'):
                discount_type = 'none'
            discount_val_raw = (request.POST.get('discount_value') or '0').strip()
            try:
                discount_val = max(0.0, float(discount_val_raw))
            except ValueError:
                discount_val = 0.0

            paid_inr_raw = (request.POST.get('initial_paid_inr') or '0').strip()
            try:
                initial_paid_paise = max(0, int(round(float(paid_inr_raw) * 100)))
            except ValueError:
                initial_paid_paise = 0

            pay_method = inp(request.POST, 'payment_method', 30) or 'Cash'
            if pay_method not in ('Cash', 'UPI', 'Bank Transfer', 'Cheque'):
                pay_method = 'Cash'
            pay_ref = inp(request.POST, 'payment_reference', 150)
            paid_on = inp(request.POST, 'paid_on', 20) or timezone.localdate().isoformat()

            reg_form = {
                'name': name, 'email': email, 'phone': phone,
                'institute': institute, 'qualification': qualification, 'address': address,
                'course_id': course_id, 'batch_id': batch_id,
                'student_category': student_category,
                'college_roll_number': college_roll_number or '',
                'discount_type': discount_type, 'discount_value': discount_val_raw,
                'initial_paid_inr': paid_inr_raw, 'payment_method': pay_method,
                'payment_reference': pay_ref, 'paid_on': paid_on,
            }

            with transaction.atomic():
                execute(
                    'INSERT INTO coe_users(name, email, password_hash, phone, institute, qualification, address) VALUES(%s, %s, %s, %s, %s, %s, %s)',
                    [name, email, make_password(pw), phone, institute, qualification, address],
                )
                user_row = one('SELECT id FROM coe_users WHERE email = %s', [email])
                user_id = int(user_row['id'])

                if batch_id:
                    batch_row = one('SELECT id, course_id, fee_paise FROM coe_batches WHERE id = %s', [batch_id])
                    if not batch_row:
                        raise ValueError('Selected batch was not found.')
                    if course_id and int(batch_row['course_id']) != course_id:
                        raise ValueError('Selected batch does not belong to the chosen course.')
                    course_id = int(batch_row['course_id'])
                    original_fee_paise = int(batch_row['fee_paise'] or 0)

                    if discount_type == 'percent':
                        discount_pct = min(100.0, discount_val)
                        discount_paise = int(round(original_fee_paise * (discount_pct / 100.0)))
                    elif discount_type == 'flat':
                        discount_paise = min(original_fee_paise, int(round(discount_val * 100)))
                        discount_pct = round((discount_paise / original_fee_paise) * 100.0, 2) if original_fee_paise else 0.0
                    else:
                        discount_pct = 0.0
                        discount_paise = 0

                    final_fee_paise = max(0, original_fee_paise - discount_paise)
                    execute(
                        'INSERT INTO coe_enrollments('
                        'user_id, batch_id, fee_paise, status, '
                        'original_fee_paise, discount_type, discount_pct, discount_paise, '
                        'student_category, college_roll_number'
                        ') VALUES(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)',
                        [
                            user_id, batch_id, final_fee_paise, 'registered',
                            original_fee_paise, discount_type, discount_pct, discount_paise,
                            student_category, college_roll_number,
                        ],
                    )
                    if initial_paid_paise > 0:
                        enr_row = one('SELECT id FROM coe_enrollments WHERE user_id = %s AND batch_id = %s', [user_id, batch_id])
                        execute(
                            'INSERT INTO coe_payments(enrollment_id, amount_paise, paid_on, method, reference, recorded_by) '
                            'VALUES(%s, %s, %s, %s, %s, %s)',
                            [int(enr_row['id']), initial_paid_paise, paid_on, pay_method, pay_ref or 'Initial registration', int(u['id'])],
                        )

            messages.success(request, f'Student registered: {name} ({email}).')
            return redirect('/portal/students.php')
        except IntegrityError:
            reg_error = 'This email or roll number may already be registered.'
        except ValueError as e:
            reg_error = str(e)

    ctx = filter_register(request.GET)
    ctx['page_title'] = 'Student register'
    ctx['filter_target'] = '/portal/students.php'
    ctx['reg_error'] = reg_error
    ctx['reg_form'] = reg_form
    ctx['courses'] = courses
    ctx['batches'] = batches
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

    _ensure_online_exam_tables()
    _ensure_trainer_courses_table()

    online_sql = """
        SELECT
            a.id AS attempt_id,
            a.status AS attempt_status,
            a.score,
            a.submitted_at,
            e.title AS exam_title,
            e.total_marks,
            c.title AS course_title,
            st.name AS student_name,
            st.email AS student_email
        FROM coe_exam_attempts a
        JOIN coe_examinations e
            ON e.id = a.examination_id
        JOIN coe_courses c
            ON c.id = e.course_id
        JOIN coe_users st
            ON st.id = a.student_user_id
    """

    if u.get('role') == 'trainer':
        assigned_ids = _assigned_course_ids(int(u['id']))

        if assigned_ids:
            placeholders = ','.join(['%s'] * len(assigned_ids))
            online_sql += f" WHERE e.course_id IN ({placeholders})"
            online_sql += " ORDER BY a.id DESC"
            online_results = rows(online_sql, assigned_ids)
        else:
            online_results = []
    else:
        online_sql += " ORDER BY a.id DESC"
        online_results = rows(online_sql)

    for r in online_results:
        r['percentage'] = None
        r['result_label'] = 'Pending'

        if r['attempt_status'] == 'submitted':
            total = float(r['total_marks'] or 0)
            score = float(r['score'] or 0)

            if total > 0:
                r['percentage'] = round((score / total) * 100, 2)
                r['result_label'] = (
                    'Pass' if r['percentage'] >= 40 else 'Fail'
                )
            else:
                r['result_label'] = 'Submitted'

    return render(
        request,
        'portal/marks.html',
        {
            'page_title': 'Marks & results',
            'online_results': online_results,
        },
    )


def portal_finance(request):
    u, resp = _require_staff_or_trainer(request)
    if resp:
        return resp
    bid = int(request.GET.get('batch', 0) or 0)
    t_batch_ids = None
    if u.get('role') == 'trainer':
        t_batch_ids = [int(tb['id']) for tb in _trainer_batches(u)]
        if bid and bid not in t_batch_ids:
            return HttpResponseForbidden('Not assigned to this course batch.')
    where = ' WHERE e.batch_id = %s AND p.voided_at IS NULL' if bid else ' WHERE p.voided_at IS NULL'
    args = [bid] if bid else []
    col = int(value('SELECT COALESCE(SUM(p.amount_paise), 0) FROM coe_payments p JOIN coe_enrollments e ON e.id = p.enrollment_id' + where, args) or 0)
    exp = int(value('SELECT COALESCE(SUM(amount_paise), 0) FROM coe_expenses WHERE voided_at IS NULL' + (' AND batch_id = %s' if bid else ''), args) or 0)
    fees = int(value("SELECT COALESCE(SUM(fee_paise), 0) FROM coe_enrollments WHERE status = 'registered'" + (' AND batch_id = %s' if bid else ''), args) or 0)

    collections = rows(
        'SELECT p.*, u.name, b.code FROM coe_payments p JOIN coe_enrollments e ON e.id = p.enrollment_id JOIN coe_users u ON u.id = e.user_id JOIN coe_batches b ON b.id = e.batch_id'
        + where
        + ' ORDER BY p.paid_on DESC, p.id DESC',
        args,
    )
    for p in collections:
        p['paid_on_str'] = fmt_date(p['paid_on'])
        p['amount_inr'] = inr(p['amount_paise'])

    expenses_list = rows(
        'SELECT x.*, b.code FROM coe_expenses x JOIN coe_batches b ON b.id = x.batch_id'
        + (' WHERE batch_id = %s' if bid else '')
        + ' ORDER BY x.spent_on DESC, x.id DESC',
        args,
    )
    for x in expenses_list:
        x['spent_on_str'] = fmt_date(x['spent_on'])
        x['amount_inr'] = inr(x['amount_paise'])

    if t_batch_ids is not None:
        if t_batch_ids:
            t_ph = ','.join(['%s'] * len(t_batch_ids))
            batches_filter = rows(f'SELECT id, code FROM coe_batches WHERE id IN ({t_ph}) ORDER BY id DESC', t_batch_ids)
            batches_select = rows(f'SELECT b.id, b.code, c.title FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id WHERE b.id IN ({t_ph}) ORDER BY b.start_date DESC', t_batch_ids)
        else:
            batches_filter = []
            batches_select = []
    else:
        batches_filter = rows('SELECT id, code FROM coe_batches ORDER BY id DESC')
        batches_select = rows('SELECT b.id, b.code, c.title FROM coe_batches b JOIN coe_courses c ON c.id = b.course_id ORDER BY b.start_date DESC')
    batch_label = get_batch(bid)['code'] if bid else 'All batches'
    coord = get_coordinator(bid) if bid else {'name': '', 'designation': 'COE Coordinator'}

    return render(
        request,
        'portal/finance.html',
        {
            'page_title': 'Collections & expenditure',
            'bid': bid,
            'batch_label': batch_label,
            'col_inr': inr(col),
            'outstanding_inr': inr(fees - col),
            'exp_inr': inr(exp),
            'net_inr': inr(col - exp),
            'collections': collections,
            'expenses_list': expenses_list,
            'batches_filter': batches_filter,
            'batches_select': batches_select,
            'today_str': datetime.date.today().isoformat(),
            'coord': coord,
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

        # Trainers may submit attendance only. Every other management action
        # remains restricted to administrators.
        if u['role'] != 'admin' and not (
            u['role'] == 'trainer' and action == 'attendance'
        ):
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

                # Enforce trainer authorization on the server. Never trust
                # the session_id or batch selected by the browser.
                if u['role'] == 'trainer':
                    allowed_batch_ids = {
                        int(tb['id']) for tb in _trainer_batches(u)
                    }
                    if bid not in allowed_batch_ids:
                        return HttpResponseForbidden(
                            'You are not assigned to this batch.'
                        )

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
            SELECT b.*, c.title AS course_title,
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
            t_name = inp(request.POST, 'trainer_name', 120)
            t_email = inp(request.POST, 'trainer_email', 190).lower()
            t_pw = str(request.POST.get('trainer_password') or '').strip()
            t_phone = inp(request.POST, 'trainer_phone', 25)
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
    if active_batch:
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
        all_courses = rows("SELECT id, title, domain FROM coe_courses WHERE active = 1 ORDER BY domain ASC, id ASC")
        grouped_map = {}
        for c_row in all_courses:
            dom = c_row.get('domain') or 'General'
            grouped_map.setdefault(dom, []).append(c_row)
        course_groups = [{'domain': dom, 'courses': cs} for dom, cs in grouped_map.items()]
        trainer_accounts = rows(
            """
            SELECT u.id, u.name, u.email, u.phone,
                   GROUP_CONCAT(DISTINCT tc.course_id ORDER BY tc.course_id SEPARATOR ',') AS assigned_course_ids,
                   GROUP_CONCAT(DISTINCT c.title ORDER BY c.title SEPARATOR ', ') AS assigned_courses,
                   GROUP_CONCAT(DISTINCT b.code ORDER BY b.code SEPARATOR ', ') AS batch_codes
            FROM coe_users u
            LEFT JOIN coe_trainer_courses tc ON tc.trainer_user_id = u.id
            LEFT JOIN coe_courses c ON c.id = tc.course_id
            LEFT JOIN coe_batches b ON b.course_id = tc.course_id
            WHERE u.role = 'trainer'
            GROUP BY u.id, u.name, u.email, u.phone
            ORDER BY u.name ASC
            """
        )
        batch_trainer_names = [
            r['trainer'] for r in rows(
                "SELECT DISTINCT TRIM(trainer) AS trainer FROM coe_batches WHERE trainer IS NOT NULL AND TRIM(trainer) != '' ORDER BY trainer ASC"
            )
        ]

    if is_adm:
        assigned_courses = rows("SELECT id,title,domain FROM coe_courses WHERE active=1 ORDER BY domain,title")
    else:
        assigned_ids = _assigned_course_ids(int(u['id']))
        assigned_courses = []
        if assigned_ids:
            marks = ','.join(['%s'] * len(assigned_ids))
            assigned_courses = rows(f"SELECT id,title,domain FROM coe_courses WHERE id IN ({marks}) ORDER BY domain,title", assigned_ids)

    return render(
        request,
        'portal/trainer.html',
        {
            'page_title': 'Trainer Workspace',
            'assigned_courses': assigned_courses,
            'trainer_name': u['name'],
            'trainer_batches': t_batches,
            'active_batch': active_batch,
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

# ---------------------------------------------------------------------------
# Question bank and examination paper management
# Uses the portal's existing coe_users / coe_courses / coe_trainer_courses
# tables and raw-SQL service layer to preserve the current project architecture.
# ---------------------------------------------------------------------------

def _ensure_question_bank_tables():
    execute("""
        CREATE TABLE IF NOT EXISTS coe_question_banks (
            id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            course_id INT UNSIGNED NOT NULL,
            trainer_user_id INT UNSIGNED NOT NULL,
            title VARCHAR(180) NOT NULL,
            subject VARCHAR(150) NOT NULL DEFAULT '',
            description TEXT NULL,
            status ENUM('draft','submitted','approved','rejected','revision_required') NOT NULL DEFAULT 'draft',
            admin_comment VARCHAR(1000) NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            KEY idx_qb_course_status (course_id, status),
            KEY idx_qb_trainer (trainer_user_id),
            CONSTRAINT fk_qb_course FOREIGN KEY (course_id) REFERENCES coe_courses(id),
            CONSTRAINT fk_qb_trainer FOREIGN KEY (trainer_user_id) REFERENCES coe_users(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    execute("""
        CREATE TABLE IF NOT EXISTS coe_questions (
            id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            bank_id INT UNSIGNED NOT NULL,
            question_text TEXT NOT NULL,
            option_a TEXT NOT NULL,
            option_b TEXT NOT NULL,
            option_c TEXT NOT NULL,
            option_d TEXT NOT NULL,
            correct_option CHAR(1) NOT NULL,
            unit_name VARCHAR(120) NOT NULL DEFAULT '',
            difficulty ENUM('easy','medium','hard') NOT NULL DEFAULT 'medium',
            marks TINYINT UNSIGNED NOT NULL DEFAULT 1,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            KEY idx_question_bank (bank_id),
            CONSTRAINT fk_question_bank FOREIGN KEY (bank_id) REFERENCES coe_question_banks(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    execute("""
        CREATE TABLE IF NOT EXISTS coe_examinations (
            id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            course_id INT UNSIGNED NOT NULL,
            title VARCHAR(180) NOT NULL,
            subject VARCHAR(150) NOT NULL DEFAULT '',
            created_by INT UNSIGNED NOT NULL,
            question_count TINYINT UNSIGNED NOT NULL DEFAULT 30,
            total_marks TINYINT UNSIGNED NOT NULL DEFAULT 30,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT fk_exam_course FOREIGN KEY (course_id) REFERENCES coe_courses(id),
            CONSTRAINT fk_exam_creator FOREIGN KEY (created_by) REFERENCES coe_users(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    execute("""
        CREATE TABLE IF NOT EXISTS coe_exam_sets (
            id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            examination_id INT UNSIGNED NOT NULL,
            set_label VARCHAR(20) NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY uq_exam_set (examination_id, set_label),
            CONSTRAINT fk_set_exam FOREIGN KEY (examination_id) REFERENCES coe_examinations(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)
    execute("""
        CREATE TABLE IF NOT EXISTS coe_exam_questions (
            id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            set_id INT UNSIGNED NOT NULL,
            question_id INT UNSIGNED NOT NULL,
            question_order TINYINT UNSIGNED NOT NULL,
            options_json JSON NOT NULL,
            correct_option CHAR(1) NOT NULL,
            UNIQUE KEY uq_set_question (set_id, question_id),
            UNIQUE KEY uq_set_order (set_id, question_order),
            CONSTRAINT fk_exam_question_set FOREIGN KEY (set_id) REFERENCES coe_exam_sets(id) ON DELETE CASCADE,
            CONSTRAINT fk_exam_question_question FOREIGN KEY (question_id) REFERENCES coe_questions(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """)



def _ensure_online_exam_tables():
    _ensure_question_bank_tables()
    execute("CREATE TABLE IF NOT EXISTS coe_exam_delivery (examination_id INT UNSIGNED NOT NULL PRIMARY KEY, duration_minutes SMALLINT UNSIGNED NOT NULL DEFAULT 60, instructions TEXT NULL, is_published TINYINT(1) NOT NULL DEFAULT 0, results_published TINYINT(1) NOT NULL DEFAULT 0, published_at DATETIME NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, CONSTRAINT fk_delivery_exam FOREIGN KEY (examination_id) REFERENCES coe_examinations(id) ON DELETE CASCADE) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4")
    execute("CREATE TABLE IF NOT EXISTS coe_exam_attempts (id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, examination_id INT UNSIGNED NOT NULL, set_id INT UNSIGNED NOT NULL, student_user_id INT UNSIGNED NOT NULL, enrollment_id INT UNSIGNED NOT NULL, status ENUM('in_progress','submitted') NOT NULL DEFAULT 'in_progress', started_at DATETIME NOT NULL, deadline_at DATETIME NOT NULL, submitted_at DATETIME NULL, score TINYINT UNSIGNED NULL, UNIQUE KEY uq_exam_student (examination_id,student_user_id), CONSTRAINT fk_attempt_exam FOREIGN KEY (examination_id) REFERENCES coe_examinations(id) ON DELETE CASCADE, CONSTRAINT fk_attempt_set FOREIGN KEY (set_id) REFERENCES coe_exam_sets(id), CONSTRAINT fk_attempt_student FOREIGN KEY (student_user_id) REFERENCES coe_users(id), CONSTRAINT fk_attempt_enrollment FOREIGN KEY (enrollment_id) REFERENCES coe_enrollments(id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4")
    execute("CREATE TABLE IF NOT EXISTS coe_exam_answers (id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, attempt_id INT UNSIGNED NOT NULL, exam_question_id INT UNSIGNED NOT NULL, selected_option CHAR(1) NOT NULL, saved_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, UNIQUE KEY uq_attempt_question (attempt_id,exam_question_id), CONSTRAINT fk_answer_attempt FOREIGN KEY (attempt_id) REFERENCES coe_exam_attempts(id) ON DELETE CASCADE, CONSTRAINT fk_answer_exam_question FOREIGN KEY (exam_question_id) REFERENCES coe_exam_questions(id) ON DELETE CASCADE) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4")

def _assigned_course_ids(user_id):
    return [int(r['course_id']) for r in rows(
        'SELECT course_id FROM coe_trainer_courses WHERE trainer_user_id = %s', [user_id]
    )]


def portal_question_banks(request):
    u, resp = _require_staff_or_trainer(request)
    if resp:
        return resp
    _ensure_trainer_courses_table()
    _ensure_question_bank_tables()
    is_admin = u.get('role') == 'admin'
    error = ''

    if request.method == 'POST':
        action = (request.POST.get('action') or '').strip()
        try:
            if action == 'assign_trainer_courses':
                if not is_admin:
                    raise ValueError('Only Admin can assign courses to trainers.')

                trainer_id = integer(request.POST, 'trainer_id')

                trainer = one(
                    "SELECT id FROM coe_users WHERE id=%s AND role='trainer'",
                    [trainer_id]
                )
                if not trainer:
                    raise ValueError('Selected trainer does not exist.')

                raw_course_ids = request.POST.getlist('course_ids')
                course_ids = []

                for raw_id in raw_course_ids:
                    if not str(raw_id).isdigit():
                        raise ValueError('Invalid course selected.')
                    course_ids.append(int(raw_id))

                course_ids = list(dict.fromkeys(course_ids))

                if course_ids:
                    placeholders = ','.join(['%s'] * len(course_ids))
                    valid_courses = rows(
                        f'SELECT id FROM coe_courses WHERE active=1 AND id IN ({placeholders})',
                        course_ids
                    )
                    valid_ids = {int(c['id']) for c in valid_courses}

                    if len(valid_ids) != len(course_ids):
                        raise ValueError('One or more selected courses are invalid or inactive.')

                with transaction.atomic():
                    execute(
                        'DELETE FROM coe_trainer_courses WHERE trainer_user_id=%s',
                        [trainer_id]
                    )

                    for course_id in course_ids:
                        execute(
                            '''INSERT INTO coe_trainer_courses
                            (trainer_user_id, course_id)
                            VALUES (%s, %s)''',
                            [trainer_id, course_id]
                        )

                messages.success(request, 'Trainer course assignments saved.')

            elif action == 'create_bank':
                if is_admin:
                    raise ValueError('Question banks must be created by an assigned trainer.')
                course_id = integer(request.POST, 'course_id')
                if course_id not in _assigned_course_ids(int(u['id'])):
                    raise ValueError('You are not assigned to this course.')
                title = inp(request.POST, 'title', 180)
                subject = str(request.POST.get('subject', '')).strip()[:150]
                description = str(request.POST.get('description', '')).strip()
                execute('INSERT INTO coe_question_banks(course_id, trainer_user_id, title, subject, description) VALUES(%s,%s,%s,%s,%s)',
                        [course_id, int(u['id']), title, subject, description])
                messages.success(request, 'Question bank created. You can now add MCQ questions.')

            elif action == 'save_draft_questions':
                bank_id = integer(request.POST, 'bank_id')
                bank = one('SELECT * FROM coe_question_banks WHERE id=%s', [bank_id])

                if not bank or (not is_admin and int(bank['trainer_user_id']) != int(u['id'])):
                    raise ValueError('Question bank not found or access denied.')

                if bank['status'] not in ('draft', 'revision_required'):
                    raise ValueError('Only draft or revision-required banks can be edited.')

                fields = [
                    request.POST.getlist('question_text[]'),
                    request.POST.getlist('option_a[]'),
                    request.POST.getlist('option_b[]'),
                    request.POST.getlist('option_c[]'),
                    request.POST.getlist('option_d[]'),
                    request.POST.getlist('correct_option[]'),
                    request.POST.getlist('unit_name[]'),
                    request.POST.getlist('difficulty[]'),
                ]

                if len({len(field) for field in fields}) != 1:
                    raise ValueError('Some question fields are missing. Please check every question.')

                if not fields[0]:
                    raise ValueError('Please add at least one question.')

                prepared = []

                for i in range(len(fields[0])):
                    question = fields[0][i].strip()
                    options = [fields[j][i].strip() for j in range(1, 5)]
                    correct = fields[5][i].strip().upper()
                    unit = fields[6][i].strip()[:120]
                    difficulty = fields[7][i].strip().lower()

                    if not question or not all(options):
                        raise ValueError(f'Complete the question and four options in Question {i + 1}.')

                    if correct not in ('A', 'B', 'C', 'D'):
                        raise ValueError(f'Select the correct answer in Question {i + 1}.')

                    if difficulty not in ('easy', 'medium', 'hard'):
                        difficulty = 'medium'

                    prepared.append((
                        question[:5000],
                        *[option[:1000] for option in options],
                        correct,
                        unit,
                        difficulty
                    ))

                execute('DELETE FROM coe_questions WHERE bank_id=%s', [bank_id])

                for item in prepared:
                    execute(
                        '''INSERT INTO coe_questions
                        (bank_id, question_text, option_a, option_b, option_c,
                         option_d, correct_option, unit_name, difficulty, marks)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,1)''',
                        [bank_id] + list(item)
                    )

                execute(
                    "UPDATE coe_question_banks SET status='draft', admin_comment='' WHERE id=%s",
                    [bank_id]
                )

                messages.success(request, f'Draft saved successfully: {len(prepared)} questions.')

            elif action == 'add_question':
                bank_id = integer(request.POST, 'bank_id')
                bank = one('SELECT * FROM coe_question_banks WHERE id=%s', [bank_id])
                if not bank or (not is_admin and int(bank['trainer_user_id']) != int(u['id'])):
                    raise ValueError('Question bank not found or access denied.')
                if bank['status'] not in ('draft', 'revision_required'):
                    raise ValueError('Only draft or revision-required banks can be edited.')
                question = inp(request.POST, 'question_text', 5000)
                opts = [inp(request.POST, f'option_{x}', 1000) for x in 'abcd']
                correct = choose(request.POST, 'correct_option', ('A','B','C','D'))
                unit = str(request.POST.get('unit_name', '')).strip()[:120]
                difficulty = choose(request.POST, 'difficulty', ('easy','medium','hard'))
                execute('INSERT INTO coe_questions(bank_id,question_text,option_a,option_b,option_c,option_d,correct_option,unit_name,difficulty,marks) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,1)',
                        [bank_id, question] + opts + [correct, unit, difficulty])
                messages.success(request, 'Question added successfully (1 mark).')
            elif action == 'edit_question':
                qid = integer(request.POST, 'question_id')
                bank_id = integer(request.POST, 'bank_id')
                bank = one('SELECT * FROM coe_question_banks WHERE id=%s', [bank_id])
                if not bank or (not is_admin and int(bank['trainer_user_id']) != int(u['id'])) or bank['status'] not in ('draft', 'revision_required'):
                    raise ValueError('You cannot edit this question.')
                question = inp(request.POST, 'question_text', 5000)
                opts = [inp(request.POST, f'option_{x}', 1000) for x in 'abcd']
                correct = choose(request.POST, 'correct_option', ('A','B','C','D'))
                unit = str(request.POST.get('unit_name', '')).strip()[:120]
                difficulty = choose(request.POST, 'difficulty', ('easy','medium','hard'))
                execute('UPDATE coe_questions SET question_text=%s,option_a=%s,option_b=%s,option_c=%s,option_d=%s,correct_option=%s,unit_name=%s,difficulty=%s WHERE id=%s AND bank_id=%s',
                        [question] + opts + [correct, unit, difficulty, qid, bank_id])
                messages.success(request, 'Question updated successfully.')
            elif action == 'delete_question':
                qid = integer(request.POST, 'question_id')
                bank_id = integer(request.POST, 'bank_id')
                bank = one('SELECT * FROM coe_question_banks WHERE id=%s', [bank_id])
                if not bank or (not is_admin and int(bank['trainer_user_id']) != int(u['id'])) or bank['status'] not in ('draft','revision_required'):
                    raise ValueError('You cannot delete this question.')
                execute('DELETE FROM coe_questions WHERE id=%s AND bank_id=%s', [qid, bank_id])
                messages.success(request, 'Question deleted.')
            elif action == 'submit_bank':
                bank_id = integer(request.POST, 'bank_id')
                bank = one('SELECT * FROM coe_question_banks WHERE id=%s', [bank_id])
                if not bank or int(bank['trainer_user_id']) != int(u['id']):
                    raise ValueError('Question bank not found.')
                count = int(value('SELECT COUNT(*) FROM coe_questions WHERE bank_id=%s', [bank_id]) or 0)
                if count < 30:
                    raise ValueError('Add at least 30 questions before submitting this question bank.')
                execute("UPDATE coe_question_banks SET status='submitted', admin_comment='' WHERE id=%s", [bank_id])
                messages.success(request, 'Question bank submitted to Admin for approval.')
            elif action in ('approve_bank','reject_bank','request_revision','review_bank'):
                if not is_admin:
                    raise ValueError('Only Admin can review question banks.')
                bank_id = integer(request.POST, 'bank_id')
                decision = (request.POST.get('decision') or '').strip()
                if action == 'review_bank' and decision not in ('approved','revision_requested','rejected'):
                    raise ValueError('Select a valid review decision.')
                status = {'approve_bank':'approved','reject_bank':'rejected','request_revision':'revision_required','review_bank':{'approved':'approved','revision_requested':'revision_required','rejected':'rejected'}.get(decision, 'submitted')}.get(action, 'submitted')
                comment = str(request.POST.get('admin_comment') or request.POST.get('admin_feedback') or '').strip()[:1000]
                execute('UPDATE coe_question_banks SET status=%s, admin_comment=%s WHERE id=%s', [status, comment, bank_id])
                messages.success(request, 'Question bank review status updated.')
            else:
                raise ValueError('Unknown action.')
        except (ValueError, IntegrityError) as exc:
            messages.error(request, str(exc) or 'Unable to save the question bank change.')
        return redirect('/portal/question-banks.php')

   
    trainers = []

    if is_admin:
        trainers = rows(
            "SELECT id, name, email FROM coe_users WHERE role='trainer' ORDER BY name"
        )

        banks = rows('''SELECT qb.*, c.title AS course_title, u.name AS trainer_name,
                        (SELECT COUNT(*) FROM coe_questions q WHERE q.bank_id=qb.id) AS question_count
                        FROM coe_question_banks qb JOIN coe_courses c ON c.id=qb.course_id
                        JOIN coe_users u ON u.id=qb.trainer_user_id ORDER BY qb.created_at DESC''')

        courses = rows(
            'SELECT id,title,domain FROM coe_courses WHERE active=1 ORDER BY title'
        )

    else:
        ids = _assigned_course_ids(int(u['id']))
        courses = []

        if ids:
            marks = ','.join(['%s'] * len(ids))
            courses = rows(
                f'SELECT id,title,domain FROM coe_courses WHERE id IN ({marks}) ORDER BY title',
                ids
            )

        banks = rows('''SELECT qb.*, c.title AS course_title,
                        (SELECT COUNT(*) FROM coe_questions q WHERE q.bank_id=qb.id) AS question_count
                        FROM coe_question_banks qb JOIN coe_courses c ON c.id=qb.course_id
                        WHERE qb.trainer_user_id=%s ORDER BY qb.created_at DESC''',
                     [int(u['id'])])


            
    selected_bank = None
    questions = []

    selected_id = request.GET.get('bank_id') or request.GET.get('bank', '')

    if selected_id.isdigit():
        selected_bank = one(
            'SELECT qb.*, c.title AS course_title, u.name AS trainer_name '
            'FROM coe_question_banks qb '
            'JOIN coe_courses c ON c.id=qb.course_id '
            'JOIN coe_users u ON u.id=qb.trainer_user_id '
            'WHERE qb.id=%s',
            [int(selected_id)]
        )

        if selected_bank and (
            is_admin or int(selected_bank['trainer_user_id']) == int(u['id'])
        ):
            questions = rows(
                'SELECT * FROM coe_questions WHERE bank_id=%s ORDER BY id',
                [int(selected_id)]
            )
        else:
            selected_bank = None

    return render(request, 'portal/question_banks.html', {
        'page_title': 'Question Bank Management',
        'is_qb_admin': is_admin,
        'is_admin': is_admin,
        'trainers': trainers,
        'qb_courses': courses,
        'courses': courses,
        'question_banks': banks,
        'banks': banks,
        'selected_bank': selected_bank,
        'bank_questions': questions,
        'questions': questions,
    })



def portal_exam_generator(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    _ensure_online_exam_tables()
    if request.method == 'POST':
        action = (request.POST.get('action') or 'generate').strip()
        try:
            if action in ('publish_exam','unpublish_exam','publish_results','hide_results'):
                exam_id = integer(request.POST, 'exam_id')
                if action == 'publish_exam':
                    execute('UPDATE coe_exam_delivery SET is_published=1,published_at=NOW() WHERE examination_id=%s',[exam_id])
                elif action == 'unpublish_exam':
                    execute('UPDATE coe_exam_delivery SET is_published=0 WHERE examination_id=%s',[exam_id])
                elif action == 'publish_results':
                    execute('UPDATE coe_exam_delivery SET results_published=1 WHERE examination_id=%s',[exam_id])
                else:
                    execute('UPDATE coe_exam_delivery SET results_published=0 WHERE examination_id=%s',[exam_id])
                messages.success(request,'Online examination settings updated.')
                return redirect('/portal/exam-generator.php')
            course_id = integer(request.POST,'course_id')
            title = inp(request.POST,'title',180) or inp(request.POST,'exam_title',180)
            subject = str(request.POST.get('subject','')).strip()[:150]
            instructions = str(request.POST.get('instructions','')).strip()[:5000]
            duration = integer(request.POST,'duration_minutes',5,240)
            bank_ids = sorted({int(x) for x in request.POST.getlist('bank_ids') if str(x).isdigit()})
            set_count = integer(request.POST,'set_count',1,3)
            if not title or not bank_ids:
                raise ValueError('Enter an examination title and select approved Question Banks.')
            marks = ','.join(['%s']*len(bank_ids))
            approved = rows(f"SELECT id FROM coe_question_banks WHERE id IN ({marks}) AND course_id=%s AND status='approved'", bank_ids+[course_id])
            valid_ids = [int(x['id']) for x in approved]
            if len(valid_ids) != len(bank_ids):
                raise ValueError('Selected banks must all be approved and belong to the selected course.')
            marks = ','.join(['%s']*len(valid_ids))
            qrows = rows(f'SELECT id FROM coe_questions WHERE bank_id IN ({marks}) ORDER BY id',valid_ids)
            qids = [int(x['id']) for x in qrows]
            if len(qids) < 30*set_count:
                raise ValueError(f'{len(qids)} unique questions available; {30*set_count} required for {set_count} sets.')
            import random
            random.SystemRandom().shuffle(qids)
            with transaction.atomic():
                execute('INSERT INTO coe_examinations(course_id,title,subject,created_by,question_count,total_marks) VALUES(%s,%s,%s,%s,30,30)',[course_id,title,subject,int(u['id'])])
                exam_id = int(value('SELECT LAST_INSERT_ID()'))
                execute('INSERT INTO coe_exam_delivery(examination_id,duration_minutes,instructions) VALUES(%s,%s,%s)',[exam_id,duration,instructions])
                for idx in range(set_count):
                    selected = qids[idx*30:(idx+1)*30]
                    random.SystemRandom().shuffle(selected)
                    execute('INSERT INTO coe_exam_sets(examination_id,set_label) VALUES(%s,%s)',[exam_id,f'Set {chr(65+idx)}'])
                    set_id = int(value('SELECT LAST_INSERT_ID()'))
                    for order,qid in enumerate(selected,1):
                        q = one('SELECT option_a,option_b,option_c,option_d,correct_option FROM coe_questions WHERE id=%s',[qid])
                        opts = [q[f'option_{k.lower()}'] for k in 'abcd']
                        correct_text = q[f"option_{q['correct_option'].lower()}"]
                        random.SystemRandom().shuffle(opts)
                        shown = [{'key':chr(65+i),'text':opt} for i,opt in enumerate(opts)]
                        answer = next(x['key'] for x in shown if x['text']==correct_text)
                        execute('INSERT INTO coe_exam_questions(set_id,question_id,question_order,options_json,correct_option) VALUES(%s,%s,%s,%s,%s)',[set_id,qid,order,json.dumps(shown,ensure_ascii=False),answer])
            messages.success(request,'Online examination created with 30 questions per set. Publish it when ready for students.')
        except (ValueError,IntegrityError) as exc:
            messages.error(request,str(exc) or 'Unable to generate examination.')
        return redirect('/portal/exam-generator.php')
    courses = rows('SELECT id,title,domain FROM coe_courses WHERE active=1 ORDER BY title')
    selected_course = (request.GET.get('course_id') or '').strip()
    banks=[]
    if selected_course.isdigit():
        banks=rows("SELECT qb.id,qb.course_id,qb.title,qb.subject,c.title AS course_title,u.name AS trainer_name,(SELECT COUNT(*) FROM coe_questions q WHERE q.bank_id=qb.id) AS question_count FROM coe_question_banks qb JOIN coe_courses c ON c.id=qb.course_id JOIN coe_users u ON u.id=qb.trainer_user_id WHERE qb.status='approved' AND qb.course_id=%s ORDER BY qb.title",[int(selected_course)])
    exams=rows('SELECT e.*,c.title AS course_title,d.duration_minutes,d.is_published,d.results_published,(SELECT COUNT(*) FROM coe_exam_sets s WHERE s.examination_id=e.id) AS set_count FROM coe_examinations e JOIN coe_courses c ON c.id=e.course_id LEFT JOIN coe_exam_delivery d ON d.examination_id=e.id ORDER BY e.id DESC LIMIT 50')
    return render(request,'portal/exam_generator.html',{'page_title':'Online Examination Management','courses':courses,'selected_course':selected_course,'approved_banks':banks,'exams':exams})


def portal_exam_preview(request):
    u, resp = _require_admin(request)
    if resp:
        return resp
    _ensure_question_bank_tables()
    exam_id = request.GET.get('exam','')
    if not exam_id.isdigit():
        return HttpResponseNotFound('Examination not found.')
    exam = one('SELECT e.*,c.title AS course_title FROM coe_examinations e JOIN coe_courses c ON c.id=e.course_id WHERE e.id=%s',[int(exam_id)])
    if not exam:
        return HttpResponseNotFound('Examination not found.')
    sets = rows('SELECT * FROM coe_exam_sets WHERE examination_id=%s ORDER BY id',[int(exam_id)])
    for s in sets:
        s['questions'] = rows('''SELECT eq.question_order,eq.options_json,eq.correct_option,q.question_text
             FROM coe_exam_questions eq JOIN coe_questions q ON q.id=eq.question_id
             WHERE eq.set_id=%s ORDER BY eq.question_order''',[s['id']])
        for q in s['questions']:
            q['options'] = json.loads(q['options_json'])
    return render(request,'portal/exam_preview.html',{'page_title':'Examination Preview','exam':exam,'exam_sets':sets})


def _finish_exam_attempt(attempt_id):
    attempt=one('SELECT * FROM coe_exam_attempts WHERE id=%s',[attempt_id])
    if not attempt or attempt['status']=='submitted': return attempt
    score=int(value('SELECT COUNT(*) FROM coe_exam_answers a JOIN coe_exam_questions q ON q.id=a.exam_question_id WHERE a.attempt_id=%s AND a.selected_option=q.correct_option',[attempt_id]) or 0)
    execute("UPDATE coe_exam_attempts SET status='submitted',submitted_at=NOW(),score=%s WHERE id=%s AND status='in_progress'",[score,attempt_id])
    return one('SELECT * FROM coe_exam_attempts WHERE id=%s',[attempt_id])


def portal_online_exams(request):
    u,resp=_require_user(request)
    if resp:return resp
    if u.get('role')!='student':return HttpResponseForbidden('Student access only.')
    _ensure_online_exam_tables()
   
    student_id = int(u['id'])

    exams = rows("""
        SELECT
            e.id,
            e.title,
            e.subject,
            e.total_marks,
            d.duration_minutes,
            d.results_published,
            c.title AS course_title,

            (
                SELECT MIN(en.id)
                FROM coe_enrollments en
                JOIN coe_batches b ON b.id = en.batch_id
                WHERE en.user_id = %s
                  AND en.status = 'registered'
                  AND b.course_id = e.course_id
            ) AS enrollment_id,

            (
                SELECT a.id
                FROM coe_exam_attempts a
                WHERE a.examination_id = e.id
                  AND a.student_user_id = %s
                LIMIT 1
            ) AS attempt_id,

            (
                SELECT a.status
                FROM coe_exam_attempts a
                WHERE a.examination_id = e.id
                  AND a.student_user_id = %s
                LIMIT 1
            ) AS attempt_status

        FROM coe_examinations e
        JOIN coe_courses c ON c.id = e.course_id
        JOIN coe_exam_delivery d ON d.examination_id = e.id

        WHERE
        (
            d.is_published = 1
            OR
            (
                d.results_published = 1
                AND EXISTS (
                    SELECT 1
                    FROM coe_exam_attempts old_attempt
                    WHERE old_attempt.examination_id = e.id
                      AND old_attempt.student_user_id = %s
                      AND old_attempt.status = 'submitted'
                )
            )
        )

        AND EXISTS (
            SELECT 1
            FROM coe_enrollments en
            JOIN coe_batches b ON b.id = en.batch_id
            WHERE en.user_id = %s
              AND en.status = 'registered'
              AND b.course_id = e.course_id
        )

        ORDER BY e.id DESC
    """, [
        student_id,
        student_id,
        student_id,
        student_id,
        student_id
    ])

    return render(request,'portal/online_exams.html',{'page_title':'My Online Examinations','online_exams':exams})


def portal_online_exam_start(request):
    u,resp=_require_user(request)
    if resp:return resp
    if request.method!='POST' or u.get('role')!='student':return HttpResponseForbidden('Student access only.')
    _ensure_online_exam_tables()
    try:
        exam_id=integer(request.POST,'exam_id'); enrollment_id=integer(request.POST,'enrollment_id')
        en=one("SELECT en.id,b.course_id FROM coe_enrollments en JOIN coe_batches b ON b.id=en.batch_id WHERE en.id=%s AND en.user_id=%s AND en.status='registered'",[enrollment_id,int(u['id'])])
        ex=one('SELECT e.id,d.duration_minutes FROM coe_examinations e JOIN coe_exam_delivery d ON d.examination_id=e.id WHERE e.id=%s AND e.course_id=%s AND d.is_published=1',[exam_id,int(en['course_id']) if en else -1])
        if not en or not ex:raise ValueError('This examination is not available for your registered course.')
        attempt=one('SELECT id FROM coe_exam_attempts WHERE examination_id=%s AND student_user_id=%s',[exam_id,int(u['id'])])
        if not attempt:
            sets=rows('SELECT id FROM coe_exam_sets WHERE examination_id=%s ORDER BY id',[exam_id])
            if not sets:raise ValueError('No examination set is available.')
            chosen=secrets.choice(sets)
            now=datetime.datetime.now(); deadline=now+datetime.timedelta(minutes=int(ex['duration_minutes']))
            execute("INSERT INTO coe_exam_attempts(examination_id,set_id,student_user_id,enrollment_id,status,started_at,deadline_at) VALUES(%s,%s,%s,%s,'in_progress',%s,%s)",[exam_id,int(chosen['id']),int(u['id']),enrollment_id,now,deadline])
            attempt_id=int(value('SELECT LAST_INSERT_ID()'))
        else:attempt_id=int(attempt['id'])
        return redirect(f'/portal/online-exam/take/?attempt={attempt_id}')
    except (ValueError,IntegrityError) as exc:
        messages.error(request,str(exc)); return redirect('/portal/online-exams/')


def portal_online_exam_take(request):
    u,resp=_require_user(request)
    if resp:return resp
    if u.get('role')!='student':return HttpResponseForbidden('Student access only.')
    _ensure_online_exam_tables(); raw=(request.GET.get('attempt') or '').strip()
    if not raw.isdigit():return HttpResponseNotFound('Attempt not found.')
    a=one('SELECT a.*,e.title,e.total_marks,d.instructions,s.set_label FROM coe_exam_attempts a JOIN coe_examinations e ON e.id=a.examination_id JOIN coe_exam_delivery d ON d.examination_id=e.id JOIN coe_exam_sets s ON s.id=a.set_id WHERE a.id=%s AND a.student_user_id=%s',[int(raw),int(u['id'])])
    if not a:return HttpResponseNotFound('Attempt not found.')
    if a['status']=='in_progress' and datetime.datetime.now()>=a['deadline_at']:a=_finish_exam_attempt(int(a['id']))
    if a['status']=='submitted':return redirect(f"/portal/online-exam/result/?attempt={a['id']}")
    qs=rows('SELECT eq.id AS exam_question_id,eq.question_order,q.question_text,eq.options_json FROM coe_exam_questions eq JOIN coe_questions q ON q.id=eq.question_id WHERE eq.set_id=%s ORDER BY eq.question_order',[int(a['set_id'])])
    saved=rows('SELECT exam_question_id,selected_option FROM coe_exam_answers WHERE attempt_id=%s',[int(a['id'])]); mp={int(x['exam_question_id']):x['selected_option'] for x in saved}
    for q in qs:q['options']=json.loads(q['options_json']); q['selected_option']=mp.get(int(q['exam_question_id']),'')
    remain=max(0,int((a['deadline_at']-datetime.datetime.now()).total_seconds()))
    return render(request,'portal/online_exam_take.html',{'page_title':a['title'],'attempt':a,'questions':qs,'remaining_seconds':remain})


def portal_online_exam_save(request):
    u,resp=_require_user(request)
    if resp:return resp
    if request.method!='POST' or u.get('role')!='student':return JsonResponse({'ok':False},status=403)
    _ensure_online_exam_tables()
    try:
        aid=integer(request.POST,'attempt_id'); qid=integer(request.POST,'exam_question_id'); choice=choose(request.POST,'selected_option',('A','B','C','D'))
        a=one('SELECT * FROM coe_exam_attempts WHERE id=%s AND student_user_id=%s',[aid,int(u['id'])])
        if not a or a['status']!='in_progress':return JsonResponse({'ok':False,'error':'Attempt closed.'},status=409)
        if datetime.datetime.now()>=a['deadline_at']:_finish_exam_attempt(aid); return JsonResponse({'ok':False,'error':'Time expired.'},status=409)
        if not one('SELECT id FROM coe_exam_questions WHERE id=%s AND set_id=%s',[qid,int(a['set_id'])]):return JsonResponse({'ok':False,'error':'Invalid question.'},status=400)
        execute('INSERT INTO coe_exam_answers(attempt_id,exam_question_id,selected_option) VALUES(%s,%s,%s) ON DUPLICATE KEY UPDATE selected_option=VALUES(selected_option)',[aid,qid,choice])
        return JsonResponse({'ok':True})
    except ValueError as exc:return JsonResponse({'ok':False,'error':str(exc)},status=400)


def portal_online_exam_submit(request):
    u,resp=_require_user(request)
    if resp:return resp
    if request.method!='POST' or u.get('role')!='student':return HttpResponseForbidden('Student access only.')
    _ensure_online_exam_tables(); raw=(request.POST.get('attempt_id') or '').strip()
    if not raw.isdigit():return HttpResponseNotFound('Attempt not found.')
    a=one('SELECT id FROM coe_exam_attempts WHERE id=%s AND student_user_id=%s',[int(raw),int(u['id'])])
    if not a:return HttpResponseNotFound('Attempt not found.')
    _finish_exam_attempt(int(a['id']))
    return redirect(f"/portal/online-exam/result/?attempt={a['id']}")


def portal_online_exam_result(request):
    u,resp=_require_user(request)
    if resp:return resp
    if u.get('role')!='student':return HttpResponseForbidden('Student access only.')
    _ensure_online_exam_tables(); raw=(request.GET.get('attempt') or '').strip()
    if not raw.isdigit():return HttpResponseNotFound('Result not found.')
    a=one('SELECT a.*,e.title,e.total_marks,d.results_published,c.title AS course_title FROM coe_exam_attempts a JOIN coe_examinations e ON e.id=a.examination_id JOIN coe_exam_delivery d ON d.examination_id=e.id JOIN coe_courses c ON c.id=e.course_id WHERE a.id=%s AND a.student_user_id=%s',[int(raw),int(u['id'])])
    if not a:return HttpResponseNotFound('Result not found.')
    if a['status']!='submitted':return redirect(f"/portal/online-exam/take/?attempt={a['id']}")
    return render(request,'portal/online_exam_result.html',{'page_title':'Examination Result','attempt':a,'result_visible':bool(a['results_published'])})


def portal_exam_results(request):
    u, resp = _require_staff_or_trainer(request)
    if resp:
        return resp

    _ensure_online_exam_tables()
    _ensure_trainer_courses_table()

    is_admin = u.get('role') == 'admin'

    sql = """
        SELECT
            a.id AS attempt_id,
            a.status AS attempt_status,
            a.score,
            a.started_at,
            a.submitted_at,
            e.id AS examination_id,
            e.title AS exam_title,
            e.total_marks,
            c.id AS course_id,
            c.title AS course_title,
            st.name AS student_name,
            st.email AS student_email
        FROM coe_exam_attempts a
        JOIN coe_examinations e ON e.id = a.examination_id
        JOIN coe_courses c ON c.id = e.course_id
        JOIN coe_users st ON st.id = a.student_user_id
    """

    args = []

    if not is_admin:
        assigned_ids = _assigned_course_ids(int(u['id']))

        if not assigned_ids:
            results = []
        else:
            placeholders = ','.join(['%s'] * len(assigned_ids))
            sql += f" WHERE e.course_id IN ({placeholders})"
            args.extend(assigned_ids)
            sql += " ORDER BY a.id DESC"
            results = rows(sql, args)
    else:
        sql += " ORDER BY a.id DESC"
        results = rows(sql)

    for r in results:
        r['percentage'] = None
        r['result_label'] = 'Pending'

        if r['attempt_status'] == 'submitted':
            total = float(r['total_marks'] or 0)
            score = float(r['score'] or 0)

            if total > 0:
                percentage = round((score / total) * 100, 2)
                r['percentage'] = percentage
                r['result_label'] = 'Pass' if percentage >= 40 else 'Fail'
            else:
                r['result_label'] = 'Submitted'

    return render(
        request,
        'portal/exam_results.html',
        {
            'page_title': 'Online Examination Results',
            'results': results,
            'is_admin': is_admin,
            'total_results': len(results),
        }
    )

