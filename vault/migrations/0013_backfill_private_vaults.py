from django.db import migrations


def backfill_private_vaults(apps, schema_editor):
    """
    Give every existing user a private vault and move each of their existing
    VaultEntry rows into it.

    Decision (docs/tracking-user-types-and-vaults.md §6.4): existing secrets go
    into each owner's PRIVATE vault, so they stay visible only to their owner
    (not even Super Admin) until the user moves them into a standard/shared vault.
    """
    CustomUser = apps.get_model('vault', 'CustomUser')
    VaultModel = apps.get_model('vault', 'Vault')
    VaultEntry = apps.get_model('vault', 'VaultEntry')

    # Map each user -> their (new) private vault.
    private_vault_by_user = {}
    for user in CustomUser.objects.all():
        vault, _ = VaultModel.objects.get_or_create(
            owner=user,
            kind='PRIVATE',
            is_deleted=False,
            defaults={'name': 'Private', 'created_by': user},
        )
        private_vault_by_user[user.id] = vault

    # Move every entry that doesn't yet have a vault into its owner's private vault.
    for entry in VaultEntry.objects.filter(vault__isnull=True):
        vault = private_vault_by_user.get(entry.owner_id)
        if vault is None:
            # Owner somehow missing above (shouldn't happen) — create on demand.
            vault, _ = VaultModel.objects.get_or_create(
                owner_id=entry.owner_id,
                kind='PRIVATE',
                is_deleted=False,
                defaults={'name': 'Private'},
            )
            private_vault_by_user[entry.owner_id] = vault
        entry.vault = vault
        entry.save(update_fields=['vault'])


def reverse_backfill(apps, schema_editor):
    # Clear the vault FK; leave the created private vaults in place (harmless,
    # and avoids deleting a vault a user may since have added entries to).
    VaultEntry = apps.get_model('vault', 'VaultEntry')
    VaultEntry.objects.update(vault=None)


class Migration(migrations.Migration):

    dependencies = [
        ('vault', '0012_vault_vaultentry_vault_vaultshare_and_more'),
    ]

    operations = [
        migrations.RunPython(backfill_private_vaults, reverse_backfill),
    ]
