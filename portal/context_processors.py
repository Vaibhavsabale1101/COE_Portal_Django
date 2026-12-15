from django.conf import settings
from .services import current_user
from .models import SiteStats

PUBLIC_NAV = [
    ('/', 'Home'),
    ('/about.php', 'About COE'),
    ('/laboratories.php', 'Laboratories'),
    ('/courses.php', 'Courses & Training'),
    ('/projects.php', 'Projects & Innovation'),
    ('/events.php', 'News & Events'),
    ('/gallery.php', 'Gallery'),
    ('/contact.php', 'Contact'),
    ('/portal/', 'Training Portal'),
]

def portal_context(request):
    u = current_user(request)
    role = (u.get('role') if u else '') or ''
    is_admin = role == 'admin'
    is_trainer = role == 'trainer'

    # Get total website visitors from database
    stats = SiteStats.objects.filter(id=1).first()
    total_visitors = stats.total_visitors if stats else 0

    if is_admin:
        nav = [
            ('/portal/', 'Overview'),
            ('/portal/courses.php', 'Courses & fees'),
            ('/portal/batches.php', 'Batches & schedules'),
            ('/portal/trainer.php', 'Trainer workspace'),
            ('/portal/question-banks.php', 'Question Banks'),
            ('/portal/exam-generator.php', 'Online Exam Generator'),
            ('/portal/students.php', 'Student register'),
            ('/portal/referrals.php', 'Referrals & discount'),
            ('/portal/visitors/', 'Visitor log'),
            ('/portal/finance.php', 'Collections & expenses'),
            ('/portal/reports.php', 'Reports'),
            ('/portal/upgrade.php', 'Portal upgrade'),
            ('/portal/audit.php', 'Activity log'),
            ('/portal/marks.php', 'Marks & results'),
        ]
    elif is_trainer:
        nav = [
            ('/portal/trainer.php', 'Trainer workspace'),
            ('/portal/question-banks.php', 'My Question Banks'),
            ('/portal/', 'Overview'),
            ('/portal/batches.php', 'My batches'),
            ('/portal/attendance.php', 'Attendance'),
            ('/portal/marks.php', 'Marks & results'),
            ('/portal/finance.php', 'Fees & collections'),
        ]
    else:
        nav = [
            ('/portal/', 'My dashboard'),
            ('/portal/catalog.php', 'Courses & registration'),
            ('/portal/referrals.php', 'Referrals & discount'),
            ('/portal/online-exams/', 'Online Examinations'),
        ]

    return {
        'portal_user': u,
        'is_admin': is_admin,
        'is_trainer': is_trainer,
        'public_nav': PUBLIC_NAV,
        'portal_nav': nav,
        'current_path': request.path,
        'app_version': getattr(settings, 'APP_VERSION', '1.0'),
        'total_visitors': total_visitors,
    }
