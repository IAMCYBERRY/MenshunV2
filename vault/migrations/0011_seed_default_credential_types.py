from django.db import migrations


# Default credential types every install should ship with, so that the
# "Add Entry" form's (required) credential-type dropdown is never empty on a
# fresh deployment. Mirrors the list in
# vault/management/commands/setup_sample_data.py.
DEFAULT_CREDENTIAL_TYPES = [
    ('Database', 'Database server credentials (MySQL, PostgreSQL, etc.)'),
    ('Server', 'Server and system access credentials'),
    ('API Key', 'API keys and tokens for external services'),
    ('Cloud Service', 'Cloud platform credentials (AWS, Azure, GCP)'),
    ('Application', 'Application-specific credentials and service accounts'),
    ('Network Device', 'Network equipment credentials (routers, switches, firewalls)'),
]


def seed_credential_types(apps, schema_editor):
    CredentialType = apps.get_model('vault', 'CredentialType')
    for name, description in DEFAULT_CREDENTIAL_TYPES:
        # Idempotent: only create if a type with this (unique) name is absent.
        # Does not resurrect a type an admin intentionally soft-deleted.
        CredentialType.objects.get_or_create(
            name=name,
            defaults={'description': description},
        )


def unseed_credential_types(apps, schema_editor):
    # Reverse is a no-op: we never created rows that an admin might have since
    # attached vault entries to, so deleting them on rollback is unsafe.
    pass


class Migration(migrations.Migration):

    dependencies = [
        ('vault', '0010_alter_customuser_managers'),
    ]

    operations = [
        migrations.RunPython(seed_credential_types, unseed_credential_types),
    ]
