import datetime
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

    return {
        'portal_user': u,
        'is_admin': is_admin,
        'portal_nav': portal_nav,
        'public_nav': public_nav,
        'current_path': path,
        'current_year': datetime.date.today().year,
        'now_ist': datetime.datetime.now().strftime('%d %b %Y, %H:%M'),
        'visitor_recorded': bool(request.session.get('visitor_recorded') or u),
    }
