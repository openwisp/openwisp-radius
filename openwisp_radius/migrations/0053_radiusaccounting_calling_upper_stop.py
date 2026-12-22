from django.db import migrations, models
from django.db.models.functions import Upper


class AddIndex(migrations.AddIndex):
    def database_forwards(self, app_label, schema_editor, from_state, to_state):
        model = to_state.apps.get_model(app_label, self.model_name)
        if self.allow_migrate_model(schema_editor.connection.alias, model):
            options = self._options(schema_editor)
            schema_editor.add_index(model, self.index, **options)

    def database_backwards(self, app_label, schema_editor, from_state, to_state):
        model = from_state.apps.get_model(app_label, self.model_name)
        if self.allow_migrate_model(schema_editor.connection.alias, model):
            options = self._options(schema_editor)
            schema_editor.remove_index(model, self.index, **options)

    @staticmethod
    def _options(schema_editor):
        if schema_editor.connection.vendor == "postgresql":
            return {"concurrently": True}
        return {}


class Migration(migrations.Migration):
    atomic = False
    dependencies = [
        ("openwisp_radius", "0052_alter_radiusaccounting_session_time"),
    ]

    operations = [
        AddIndex(
            model_name="radiusaccounting",
            index=models.Index(
                Upper("calling_station_id"),
                "stop_time",
                name="radacct_calling_upper_stop",
            ),
        ),
    ]
