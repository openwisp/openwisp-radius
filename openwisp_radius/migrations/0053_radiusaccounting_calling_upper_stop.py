from django.db import migrations, models
from django.db.models.functions import Upper


class Migration(migrations.Migration):
    dependencies = [
        ("openwisp_radius", "0052_alter_radiusaccounting_session_time"),
    ]

    operations = [
        migrations.AddIndex(
            model_name="radiusaccounting",
            index=models.Index(
                Upper("calling_station_id"),
                "stop_time",
                name="radacct_calling_upper_stop",
            ),
        ),
    ]
