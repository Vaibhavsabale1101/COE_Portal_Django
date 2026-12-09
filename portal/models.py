
from django.db import models


class SiteStats(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True)
    total_visitors = models.BigIntegerField(default=0)

    class Meta:
        db_table = 'coe_site_stats'

    def __str__(self):
        return f"Total Visitors: {self.total_visitors}"
