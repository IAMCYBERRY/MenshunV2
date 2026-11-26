"""Signal handlers for the vault app."""
from django.db.models.signals import post_save
from django.dispatch import receiver

from .models import CustomUser, Vault


@receiver(post_save, sender=CustomUser)
def ensure_private_vault_for_user(sender, instance, created, **kwargs):
    """
    Every user gets exactly one private vault. Created lazily on first save of a
    new user so no account is ever without one.

    Note: data migrations use historical models and do NOT fire this signal, so
    the backfill migration creates private vaults for pre-existing users itself.
    """
    if created and not instance.is_deleted:
        Vault.ensure_private_vault(instance)
