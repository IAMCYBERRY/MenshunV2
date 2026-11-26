from django.db import migrations, models
import django.db.models.deletion


def backfill_any_null_vaults(apps, schema_editor):
    """
    Defensive: ensure no VaultEntry is left without a vault before we enforce
    NOT NULL. Migration 0013 already moved existing entries into each owner's
    private vault; this catches any stragglers created between 0013 and now.
    """
    VaultEntry = apps.get_model('vault', 'VaultEntry')
    Vault = apps.get_model('vault', 'Vault')
    for entry in VaultEntry.objects.filter(vault__isnull=True):
        vault, _ = Vault.objects.get_or_create(
            owner_id=entry.owner_id, kind='PRIVATE', is_deleted=False,
            defaults={'name': 'Private'},
        )
        entry.vault = vault
        entry.save(update_fields=['vault'])


class Migration(migrations.Migration):

    dependencies = [
        ('vault', '0014_department_customuser_manager_customuser_org_role_and_more'),
    ]

    operations = [
        migrations.RunPython(backfill_any_null_vaults, migrations.RunPython.noop),
        migrations.AlterField(
            model_name='vaultentry',
            name='vault',
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name='entries', to='vault.vault',
            ),
        ),
    ]
