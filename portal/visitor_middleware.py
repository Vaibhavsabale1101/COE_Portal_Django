
from django.db import connection


class VisitorCounterMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        print("MIDDLEWARE EXECUTED:", request.path)

        if (
            request.method == "GET"
            and not request.path.startswith((
                "/portal/",
                "/static/",
                "/visitor-checkin/"
            ))
            and not request.session.get("site_visit_counted")
        ):
            with connection.cursor() as cursor:
                cursor.execute("""
                    UPDATE coe_site_stats
                    SET total_visitors = total_visitors + 1
                    WHERE id = 1
                """)

            request.session["site_visit_counted"] = True
            print("VISITOR COUNT INCREMENTED")

        response = self.get_response(request)
        return response
