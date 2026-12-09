
from django.db import migrations


def create_initial_counter(apps, schema_editor):
    SiteStats = apps.get_model('portal', 'SiteStats')

    SiteStats.objects.using(schema_editor.connection.alias).get_or_create(
        id=1,
        defaults={'total_visitors': 0}
    )


class Migration(migrations.Migration):

    dependencies = [
        ('portal', '0001_initial'),
    ]

    operations = [
        migrations.RunPython(
            create_initial_counter,
            migrations.RunPython.noop
        ),
    ]
