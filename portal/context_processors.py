
import datetime
from django.db import connection
from .services import current_user


def portal_context(request):
    u = current_user(request)
    is_admin = bool(u and u['role'] == 'admin')
    path = request.path

    if is_admin:
        portal_nav = [
            ('/portal/', 'Overview'),
            ('/portal/courses.php', 'Courses & fees'),
            ('/portal/batches.php', 'Batches & schedules'),
            ('/portal/students.php', 'Student register'),
            ('/portal/referrals.php', 'Referrals & discount'),
            ('/portal/visitors/', 'Visitor log'),
            ('/portal/finance.php', 'Collections & expenses'),
            ('/portal/reports.php', 'Reports'),
            ('/portal/upgrade.php', 'Portal upgrade'),
            ('/portal/audit.php', 'Activity log'),
        ]
    else:
        portal_nav = [
            ('/portal/', 'My dashboard'),
            ('/portal/catalog.php', 'Courses & registration'),
            ('/portal/referrals.php', 'Referrals & discount'),
        ]

    public_nav = [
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

    # Get total website visitors
    total_visitors = 0

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT total_visitors FROM coe_site_stats WHERE id = 1"
            )
            result = cursor.fetchone()

            if result:
                total_visitors = result[0]

    except Exception:
        total_visitors = 0

    return {
        'portal_user': u,
        'is_admin': is_admin,
        'portal_nav': portal_nav,
        'public_nav': public_nav,
        'current_path': path,
        'current_year': datetime.date.today().year,
        'now_ist': datetime.datetime.now().strftime('%d %b %Y, %H:%M'),
        'visitor_recorded': bool(
            request.session.get('visitor_recorded') or u
        ),

        # Website visitor counter
        'total_visitors': total_visitors,
    }
