from django.contrib.auth.models import AbstractUser, Group, UserManager
from django.db import models
from django.utils import timezone
import json

from .constants import Roles
from .fields import EncryptedCharField


def has_global_standard_read(user):
    """
    Whether `user` gets read access to ALL standard vaults (never to private
    vaults — those stay owner-only). True for Super Admin (`is_superuser`) and
    for members of the Vault Admin group. Centralized so the rule lives in one
    place for both Vault.permission_for and VaultQuerySet.visible_to.
    """
    if user is None or not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'is_superuser', False):
        return True
    return user.groups.filter(name=Roles.ADMIN).exists()


class CustomUserManager(UserManager):
    def get_by_natural_key(self, username):
        # Case-insensitive so "Admin" and "admin" log in as the same account.
        # This also makes UserCreationForm.clean_username() (Django admin's
        # "add user" page) reject case-variant duplicates, since it calls
        # this same method to check for an existing user.
        return self.get(**{f'{self.model.USERNAME_FIELD}__iexact': username})


class CustomUser(AbstractUser):
    """
    Extended User model for Microsoft Entra integration
    """
    # Org role is orthogonal to is_superuser (Super Admin). Gates who may create
    # Department collections (Manager/Director/superuser). See tracking §6b.
    ORG_STANDARD = 'STANDARD'
    ORG_MANAGER = 'MANAGER'
    ORG_DIRECTOR = 'DIRECTOR'
    ORG_ROLE_CHOICES = [
        (ORG_STANDARD, 'Standard'),
        (ORG_MANAGER, 'Manager'),
        (ORG_DIRECTOR, 'Director'),
    ]

    source = models.CharField(max_length=50, default='local')
    aad_object_id = models.CharField(max_length=255, blank=True, null=True, unique=True)
    org_role = models.CharField(
        max_length=10, choices=ORG_ROLE_CHOICES, default=ORG_STANDARD
    )
    department = models.ForeignKey(
        'Department', on_delete=models.SET_NULL, null=True, blank=True,
        related_name='members'
    )
    manager = models.ForeignKey(
        'self', on_delete=models.SET_NULL, null=True, blank=True,
        related_name='reports'
    )
    # Grants access to the DRF browsable API ("API Browser"). Off by default;
    # an admin activates it per user. Super Admins always have access.
    api_browser_enabled = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(blank=True, null=True)

    objects = CustomUserManager()

    @property
    def can_create_department_collection(self):
        return self.is_superuser or self.org_role in (self.ORG_MANAGER, self.ORG_DIRECTOR)

    @property
    def can_use_api_browser(self):
        """Super Admins always; others only if an admin activated it for them."""
        return bool(self.is_superuser or self.api_browser_enabled)

    def save(self, *args, **kwargs):
        # Normalize to lowercase so the DB's unique constraint on username
        # actually enforces case-insensitive uniqueness — "Admin" and "admin"
        # can never both exist, regardless of which code path creates the user.
        if self.username:
            self.username = self.username.lower()
        super().save(*args, **kwargs)

    def soft_delete(self):
        """Soft delete the user"""
        self.is_deleted = True
        self.deleted_at = timezone.now()
        self.is_active = False
        self.save()

    def restore(self):
        """Restore a soft deleted user"""
        self.is_deleted = False
        self.deleted_at = None
        self.is_active = True
        self.save()

    class Meta:
        db_table = 'vault_customuser'


class CredentialType(models.Model):
    """
    Different types of credentials (e.g., Database, Server, API Key, etc.)
    """
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(blank=True, null=True)

    def soft_delete(self):
        """Soft delete the credential type"""
        self.is_deleted = True
        self.deleted_at = timezone.now()
        self.save()

    def restore(self):
        """Restore a soft deleted credential type"""
        self.is_deleted = False
        self.deleted_at = None
        self.save()

    def __str__(self):
        return self.name

    class Meta:
        db_table = 'vault_credentialtype'
        ordering = ['name']


class VaultQuerySet(models.QuerySet):
    """Queryset helpers that centralize vault visibility rules."""

    def active(self):
        return self.filter(is_deleted=False)

    def visible_to(self, user):
        """
        Return the vaults `user` is allowed to view.

        This is the single source of truth for vault visibility — views and
        permission classes should go through this (or ``Vault.permission_for``)
        rather than re-deriving access with ad-hoc filters. Keeping it in one
        place is deliberate: the earlier IDOR came from access logic duplicated
        and subtly diverging across endpoints.

        Rules:
          - A user always sees their own vaults (private + standard).
          - Standard vaults shared directly with the user (VaultShare).
          - Super Admin sees every standard vault, but NEVER another user's
            private vault.
        """
        if user is None or not getattr(user, 'is_authenticated', False):
            return self.none()

        cond = models.Q(owner=user)
        cond |= models.Q(kind=Vault.KIND_STANDARD, shares__shared_with=user)
        if has_global_standard_read(user):
            # Super Admin and Vault Admin group read every standard vault.
            cond |= models.Q(kind=Vault.KIND_STANDARD)
        # Collection-granted access: standard vaults in a collection the user
        # is a member of (Department-by-attribute or Team-by-list).
        member_collections = Collection.collections_for_member(user)
        cond |= models.Q(
            kind=Vault.KIND_STANDARD,
            vault_collections__collection__in=member_collections,
        )
        return self.filter(is_deleted=False).filter(cond).distinct()


class Vault(models.Model):
    """
    A container that groups credentials (VaultEntry rows).

    Every user owns exactly one PRIVATE vault (visible only to them, Super Admin
    included — see permission_for) plus any number of STANDARD vaults they
    create, which can be shared with other users via VaultShare.
    """
    KIND_PRIVATE = 'PRIVATE'
    KIND_STANDARD = 'STANDARD'
    KIND_CHOICES = [
        (KIND_PRIVATE, 'Private'),
        (KIND_STANDARD, 'Standard'),
    ]

    # Permission levels a user can hold on a vault, lowest to highest.
    PERMISSION_VIEW = 'VIEW'
    PERMISSION_EDIT = 'EDIT'
    _PERM_RANK = {None: 0, PERMISSION_VIEW: 1, PERMISSION_EDIT: 2}

    name = models.CharField(max_length=255)
    description = models.TextField(blank=True, null=True)
    kind = models.CharField(max_length=10, choices=KIND_CHOICES, default=KIND_STANDARD)
    owner = models.ForeignKey(
        'CustomUser',
        on_delete=models.CASCADE,
        related_name='vaults'
    )

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='created_vaults'
    )
    updated_by = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='updated_vaults'
    )

    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(blank=True, null=True)
    deleted_by = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='deleted_vaults'
    )

    objects = VaultQuerySet.as_manager()

    class Meta:
        db_table = 'vault_vault'
        ordering = ['name']
        constraints = [
            # One (non-deleted) private vault per user.
            models.UniqueConstraint(
                fields=['owner'],
                condition=models.Q(kind='PRIVATE', is_deleted=False),
                name='unique_active_private_vault_per_owner',
            ),
        ]

    def __str__(self):
        return f"{self.name} ({self.get_kind_display()})"

    @property
    def is_private(self):
        return self.kind == self.KIND_PRIVATE

    @classmethod
    def _max_perm(cls, a, b):
        return a if cls._PERM_RANK[a] >= cls._PERM_RANK[b] else b

    def permission_for(self, user):
        """
        Highest permission `user` holds on this vault: 'EDIT', 'VIEW', or None.

        None means no access at all. Private vaults resolve to None for everyone
        except the owner — Super Admin included.
        """
        if user is None or not getattr(user, 'is_authenticated', False):
            return None
        if self.is_deleted:
            return None

        # Owner has full control of their own vault.
        if self.owner_id == user.id:
            return self.PERMISSION_EDIT

        # Private vaults are owner-only. No share, superuser, or collection can
        # ever grant access to someone else's private vault.
        if self.kind == self.KIND_PRIVATE:
            return None

        # Standard vault, not owned by this user.
        best = None
        share = self.shares.filter(shared_with=user).first()
        if share:
            best = self._max_perm(best, share.permission)
        if has_global_standard_read(user):
            # Super Admin and Vault Admin group get read (VIEW) on all standard
            # vaults; this never upgrades to EDIT and never touches private vaults.
            best = self._max_perm(best, self.PERMISSION_VIEW)
        # Collection-granted access: any member-collection containing this vault
        # grants its member_permission (VIEW/EDIT). Additive, highest-wins.
        member_perms = (
            Collection.collections_for_member(user)
            .filter(collection_vaults__vault=self)
            .values_list('member_permission', flat=True)
        )
        for perm in member_perms:
            best = self._max_perm(best, perm)
        return best

    def can_view(self, user):
        return self.permission_for(user) is not None

    def can_edit(self, user):
        return self.permission_for(user) == self.PERMISSION_EDIT

    @classmethod
    def ensure_private_vault(cls, user):
        """Return the user's private vault, creating it if absent. Idempotent."""
        vault, _ = cls.objects.get_or_create(
            owner=user,
            kind=cls.KIND_PRIVATE,
            is_deleted=False,
            defaults={'name': 'Private', 'created_by': user},
        )
        return vault

    def soft_delete(self, user=None):
        self.is_deleted = True
        self.deleted_at = timezone.now()
        if user:
            self.deleted_by = user
        self.save()

    def restore(self):
        self.is_deleted = False
        self.deleted_at = None
        self.deleted_by = None
        self.save()


class VaultShare(models.Model):
    """
    Grants a user access to another user's STANDARD vault. Private vaults can
    never be shared.
    """
    PERMISSION_VIEW = Vault.PERMISSION_VIEW
    PERMISSION_EDIT = Vault.PERMISSION_EDIT
    PERMISSION_CHOICES = [
        (PERMISSION_VIEW, 'View'),
        (PERMISSION_EDIT, 'Edit'),
    ]

    vault = models.ForeignKey(
        Vault,
        on_delete=models.CASCADE,
        related_name='shares'
    )
    shared_with = models.ForeignKey(
        'CustomUser',
        on_delete=models.CASCADE,
        related_name='vault_shares'
    )
    permission = models.CharField(
        max_length=10, choices=PERMISSION_CHOICES, default=PERMISSION_VIEW
    )
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='created_vault_shares'
    )

    class Meta:
        db_table = 'vault_vaultshare'
        unique_together = ('vault', 'shared_with')

    def clean(self):
        from django.core.exceptions import ValidationError
        if self.vault_id and self.vault.kind == Vault.KIND_PRIVATE:
            raise ValidationError('Private vaults cannot be shared.')
        if self.vault_id and self.shared_with_id == self.vault.owner_id:
            raise ValidationError("A vault cannot be shared with its own owner.")

    def save(self, *args, **kwargs):
        # Guard at the data layer too, so a private vault can never be shared
        # even if a caller skips form validation.
        if self.vault.kind == Vault.KIND_PRIVATE:
            from django.core.exceptions import ValidationError
            raise ValidationError('Private vaults cannot be shared.')
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.vault.name} -> {self.shared_with} ({self.permission})"


class Department(models.Model):
    """Org unit used for the user `department` attribute and Department collections."""
    name = models.CharField(max_length=150, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(blank=True, null=True)

    class Meta:
        db_table = 'vault_department'
        ordering = ['name']

    def __str__(self):
        return self.name

    def soft_delete(self):
        self.is_deleted = True
        self.deleted_at = timezone.now()
        self.save()


class Collection(models.Model):
    """
    Groups standard vaults and grants its members access to them.

    Two kinds:
      - DEPARTMENT: members = everyone whose user.department == this department.
                    Creatable only by Manager/Director/superuser.
      - TEAM:       members = an explicit list (CollectionMember). Any user.

    Membership grants `member_permission` (VIEW or EDIT) on every standard vault
    in the collection. Private vaults can never be added.
    """
    KIND_DEPARTMENT = 'DEPARTMENT'
    KIND_TEAM = 'TEAM'
    KIND_CHOICES = [(KIND_DEPARTMENT, 'Department'), (KIND_TEAM, 'Team')]

    name = models.CharField(max_length=255)
    kind = models.CharField(max_length=12, choices=KIND_CHOICES)
    member_permission = models.CharField(
        max_length=10, choices=VaultShare.PERMISSION_CHOICES,
        default=Vault.PERMISSION_VIEW
    )
    department = models.ForeignKey(
        Department, on_delete=models.CASCADE, null=True, blank=True,
        related_name='collections',
        help_text='Required for DEPARTMENT collections; defines the member set.'
    )
    owner = models.ForeignKey(
        'CustomUser', on_delete=models.CASCADE, related_name='collections'
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(blank=True, null=True)

    class Meta:
        db_table = 'vault_collection'
        ordering = ['name']

    def __str__(self):
        return f"{self.name} ({self.get_kind_display()})"

    def clean(self):
        from django.core.exceptions import ValidationError
        if self.kind == self.KIND_DEPARTMENT and self.department_id is None:
            raise ValidationError('A Department collection must reference a department.')

    @classmethod
    def collections_for_member(cls, user):
        """Non-deleted collections `user` is a member of (drives granted access)."""
        if user is None or not getattr(user, 'is_authenticated', False):
            return cls.objects.none()
        cond = models.Q(kind=cls.KIND_TEAM, collection_members__user=user)
        if getattr(user, 'department_id', None):
            cond |= models.Q(kind=cls.KIND_DEPARTMENT, department_id=user.department_id)
        return cls.objects.filter(is_deleted=False).filter(cond).distinct()

    def is_member(self, user):
        if user is None or not getattr(user, 'is_authenticated', False):
            return False
        if self.kind == self.KIND_DEPARTMENT:
            return bool(user.department_id) and user.department_id == self.department_id
        return self.collection_members.filter(user=user).exists()

    def member_users(self):
        """Queryset of users who are members of this collection."""
        if self.kind == self.KIND_DEPARTMENT:
            if not self.department_id:
                return CustomUser.objects.none()
            return CustomUser.objects.filter(department_id=self.department_id, is_deleted=False)
        return CustomUser.objects.filter(
            collection_memberships__collection=self, is_deleted=False
        )

    def soft_delete(self, user=None):
        self.is_deleted = True
        self.deleted_at = timezone.now()
        self.save()


class CollectionMember(models.Model):
    """Explicit membership for TEAM collections (DEPARTMENT members are implicit)."""
    collection = models.ForeignKey(
        Collection, on_delete=models.CASCADE, related_name='collection_members'
    )
    user = models.ForeignKey(
        'CustomUser', on_delete=models.CASCADE, related_name='collection_memberships'
    )
    added_at = models.DateTimeField(auto_now_add=True)
    added_by = models.ForeignKey(
        'CustomUser', on_delete=models.SET_NULL, null=True, blank=True,
        related_name='added_collection_members'
    )

    class Meta:
        db_table = 'vault_collectionmember'
        unique_together = ('collection', 'user')


class CollectionVault(models.Model):
    """Which standard vaults belong to a collection (many-to-many)."""
    collection = models.ForeignKey(
        Collection, on_delete=models.CASCADE, related_name='collection_vaults'
    )
    vault = models.ForeignKey(
        Vault, on_delete=models.CASCADE, related_name='vault_collections'
    )
    added_at = models.DateTimeField(auto_now_add=True)
    added_by = models.ForeignKey(
        'CustomUser', on_delete=models.SET_NULL, null=True, blank=True,
        related_name='added_collection_vaults'
    )

    class Meta:
        db_table = 'vault_collectionvault'
        unique_together = ('collection', 'vault')

    def save(self, *args, **kwargs):
        # A private vault can never be placed in a collection.
        if self.vault.kind == Vault.KIND_PRIVATE:
            from django.core.exceptions import ValidationError
            raise ValidationError('Private vaults cannot be added to a collection.')
        super().save(*args, **kwargs)


class VaultEntry(models.Model):
    """
    Stored credentials with metadata
    """
    name = models.CharField(max_length=255)
    username = models.CharField(max_length=255)
    password = EncryptedCharField()  # Encrypted at rest with FIELD_ENCRYPTION_KEY
    credential_type = models.ForeignKey(
        CredentialType,
        on_delete=models.PROTECT,
        related_name='vault_entries'
    )
    # The vault this credential lives in. Backfilled to each owner's private
    # vault in migration 0013; required thereafter (VaultEntry.save defaults it
    # to the owner's private vault if a caller omits it).
    vault = models.ForeignKey(
        'Vault',
        on_delete=models.CASCADE,
        related_name='entries',
    )
    owner = models.ForeignKey(
        'CustomUser',
        on_delete=models.CASCADE,
        related_name='vault_entries'
    )
    url = models.URLField(blank=True, null=True)
    notes = models.TextField(blank=True, null=True)
    
    # Audit fields
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        related_name='created_vault_entries'
    )
    updated_by = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        related_name='updated_vault_entries'
    )
    
    # Soft delete fields
    is_deleted = models.BooleanField(default=False)
    deleted_at = models.DateTimeField(blank=True, null=True)
    deleted_by = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        related_name='deleted_vault_entries'
    )

    # Access tracking
    last_accessed = models.DateTimeField(blank=True, null=True)
    access_count = models.PositiveIntegerField(default=0)
    
    # Admin account tagging
    is_admin_account = models.BooleanField(default=False)
    admin_account_type = models.CharField(max_length=50, blank=True, null=True)  # e.g., 'Entra_admin', 'Proxmox_admin'
    source_integration = models.CharField(max_length=50, blank=True, null=True)  # e.g., 'Entra', 'Proxmox'
    tags = models.JSONField(default=list, blank=True)  # Additional flexible tagging

    def save(self, *args, **kwargs):
        # Every entry must live in a vault. If a caller doesn't specify one,
        # default to the owner's private vault (created on demand). This keeps
        # the legacy create paths (AJAX create, create_admin_account) working
        # until the UI lets users pick a vault explicitly.
        if self.vault_id is None and self.owner_id:
            self.vault = Vault.ensure_private_vault(self.owner)
        super().save(*args, **kwargs)

    def can_view(self, user):
        """
        Whether `user` may view this entry. Governed by the entry's vault
        (single source of truth). Falls back to owner-only if the entry somehow
        has no vault (legacy rows are backfilled, but be defensive).
        """
        if self.vault_id:
            return self.vault.can_view(user)
        uid = getattr(user, 'id', None)
        return self.owner_id == uid or bool(getattr(user, 'is_superuser', False))

    def can_edit(self, user):
        """Whether `user` may modify/delete this entry (vault EDIT permission)."""
        if self.vault_id:
            return self.vault.can_edit(user)
        return self.owner_id == getattr(user, 'id', None)

    def soft_delete(self, user=None):
        """Soft delete the vault entry"""
        self.is_deleted = True
        self.deleted_at = timezone.now()
        if user:
            self.deleted_by = user
        self.save()

    def restore(self):
        """Restore a soft deleted vault entry"""
        self.is_deleted = False
        self.deleted_at = None
        self.deleted_by = None
        self.save()

    def record_access(self, user=None):
        """Record access to the vault entry"""
        self.last_accessed = timezone.now()
        self.access_count += 1
        self.save(update_fields=['last_accessed', 'access_count'])
        
        # Create access log entry
        VaultAccessLog.objects.create(
            vault_entry=self,
            accessed_by=user,
            access_type='VIEW'
        )
    
    @classmethod
    def create_admin_account(cls, username, password, admin_type, integration_source, 
                           display_name=None, created_by=None, notes=None):
        """
        Create a vault entry for an admin account with proper tagging
        
        Args:
            username: The admin account username/email
            password: The admin account password
            admin_type: Type of admin account (e.g., 'Entra_admin', 'Proxmox_admin')
            integration_source: Source integration (e.g., 'Entra', 'Proxmox')
            display_name: Friendly name for the vault entry
            created_by: User who created this entry
            notes: Additional notes
        """
        from .models import CredentialType
        
        # Get or create the admin credential type
        admin_cred_type, created = CredentialType.objects.get_or_create(
            name='Admin Account',
            defaults={
                'description': 'Administrative user accounts for various systems'
            }
        )
        
        # Create the vault entry
        vault_entry = cls.objects.create(
            name=display_name or f"{admin_type}: {username}",
            username=username,
            password=password,
            credential_type=admin_cred_type,
            owner=created_by or cls._get_system_user(),
            created_by=created_by,
            notes=notes or f"Auto-generated {admin_type} account",
            is_admin_account=True,
            admin_account_type=admin_type,
            source_integration=integration_source,
            tags=[admin_type, integration_source, 'auto-generated']
        )
        
        return vault_entry
    
    @classmethod
    def _get_system_user(cls):
        """Get or create a system user for automated operations"""
        from .models import CustomUser
        system_user, created = CustomUser.objects.get_or_create(
            username='system',
            defaults={
                'first_name': 'System',
                'last_name': 'Account',
                'email': 'system@menshun.local',
                'is_active': False,
                'source': 'system'
            }
        )
        return system_user

    def __str__(self):
        return f"{self.name} ({self.credential_type.name})"

    class Meta:
        db_table = 'vault_vaultentry'
        ordering = ['-updated_at']
        verbose_name_plural = 'Vault entries'


class SystemAuditLog(models.Model):
    """
    Comprehensive audit log for all system events
    """
    # Categories of audit events
    CATEGORY_CHOICES = [
        ('AUTH', 'Authentication'),
        ('USER', 'User Management'),
        ('VAULT', 'Vault Entry'),
        ('CRED_TYPE', 'Credential Type'),
        ('PERMISSION', 'Permission'),
        ('SYSTEM', 'System'),
        ('SECURITY', 'Security'),
    ]
    
    # Action types
    ACTION_CHOICES = [
        # Authentication actions
        ('LOGIN_SUCCESS', 'Login Success'),
        ('LOGIN_FAILED', 'Login Failed'),
        ('LOGOUT', 'Logout'),
        ('TOKEN_REFRESH', 'Token Refresh'),
        ('SESSION_EXPIRED', 'Session Expired'),
        
        # User management actions
        ('USER_CREATE', 'User Created'),
        ('USER_UPDATE', 'User Updated'),
        ('USER_DELETE', 'User Deleted'),
        ('USER_ACTIVATE', 'User Activated'),
        ('USER_DEACTIVATE', 'User Deactivated'),
        ('USER_GROUP_ADD', 'User Added to Group'),
        ('USER_GROUP_REMOVE', 'User Removed from Group'),
        ('PASSWORD_CHANGE', 'Password Changed'),
        ('PASSWORD_RESET', 'Password Reset'),
        
        # Vault entry actions
        ('VAULT_CREATE', 'Vault Entry Created'),
        ('VAULT_VIEW', 'Vault Entry Viewed'),
        ('VAULT_UPDATE', 'Vault Entry Updated'),
        ('VAULT_DELETE', 'Vault Entry Deleted'),
        ('VAULT_RESTORE', 'Vault Entry Restored'),
        ('VAULT_PASSWORD_VIEW', 'Vault Entry Password Viewed'),
        ('VAULT_EXPORT', 'Vault Entry Exported'),

        # Vault container & collection actions
        ('VAULT_CONTAINER_CREATE', 'Vault Created'),
        ('VAULT_CONTAINER_DELETE', 'Vault Deleted'),
        ('VAULT_SHARE', 'Vault Shared'),
        ('VAULT_UNSHARE', 'Vault Unshared'),
        ('COLLECTION_CREATE', 'Collection Created'),
        ('COLLECTION_UPDATE', 'Collection Updated'),
        ('COLLECTION_DELETE', 'Collection Deleted'),
        
        # Credential type actions
        ('CRED_TYPE_CREATE', 'Credential Type Created'),
        ('CRED_TYPE_UPDATE', 'Credential Type Updated'),
        ('CRED_TYPE_DELETE', 'Credential Type Deleted'),
        
        # Permission actions
        ('PERMISSION_GRANT', 'Permission Granted'),
        ('PERMISSION_REVOKE', 'Permission Revoked'),
        ('GROUP_CREATE', 'Group Created'),
        ('GROUP_UPDATE', 'Group Updated'),
        ('GROUP_DELETE', 'Group Deleted'),
        
        # System actions
        ('SYSTEM_CONFIG', 'System Configuration Changed'),
        ('BACKUP_CREATE', 'Backup Created'),
        ('BACKUP_RESTORE', 'Backup Restored'),
        
        # Security actions
        ('FAILED_ACCESS', 'Failed Access Attempt'),
        ('SUSPICIOUS_ACTIVITY', 'Suspicious Activity Detected'),
        ('SECURITY_VIOLATION', 'Security Policy Violation'),
        ('API_KEY_CREATE', 'API Key Created'),
        ('API_KEY_REVOKE', 'API Key Revoked'),
    ]
    
    # Severity levels
    SEVERITY_CHOICES = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]
    
    # Core audit fields
    category = models.CharField(max_length=20, choices=CATEGORY_CHOICES)
    action = models.CharField(max_length=30, choices=ACTION_CHOICES)
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES, default='MEDIUM')
    timestamp = models.DateTimeField(auto_now_add=True)
    
    # User information
    user = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_logs'
    )
    username = models.CharField(max_length=255, blank=True, null=True)  # Store username even if user is deleted
    
    # Session and request information
    session_id = models.CharField(max_length=255, blank=True, null=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    user_agent = models.TextField(blank=True, null=True)
    
    # Event details
    description = models.TextField()  # Human-readable description
    details = models.JSONField(blank=True, null=True)  # Structured event data
    
    # Resource information (what was affected)
    resource_type = models.CharField(max_length=50, blank=True, null=True)  # e.g., 'VaultEntry', 'User'
    resource_id = models.CharField(max_length=50, blank=True, null=True)   # ID of affected resource
    resource_name = models.CharField(max_length=255, blank=True, null=True) # Name of affected resource
    
    # Security context
    success = models.BooleanField(default=True)  # Whether the action succeeded
    risk_score = models.IntegerField(default=0)  # Risk assessment score (0-100)
    
    def __str__(self):
        user_info = self.username or 'Anonymous'
        return f"{self.timestamp.strftime('%Y-%m-%d %H:%M:%S')} - {user_info}: {self.get_action_display()}"
    
    @classmethod
    def log(cls, category, action, user=None, description=None, details=None, 
            resource_type=None, resource_id=None, resource_name=None,
            severity='MEDIUM', success=True, ip_address=None, user_agent=None,
            session_id=None, risk_score=0):
        """
        Convenience method to create audit log entries
        """
        return cls.objects.create(
            category=category,
            action=action,
            user=user,
            username=user.username if user else None,
            description=description or f"{action.replace('_', ' ').title()}",
            details=details,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            resource_name=resource_name,
            severity=severity,
            success=success,
            ip_address=ip_address,
            user_agent=user_agent,
            session_id=session_id,
            risk_score=risk_score,
        )
    
    class Meta:
        db_table = 'vault_systemauditlog'
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['category', 'action']),
            models.Index(fields=['user', 'timestamp']),
            models.Index(fields=['ip_address']),
            models.Index(fields=['resource_type', 'resource_id']),
            models.Index(fields=['success']),
            models.Index(fields=['severity']),
        ]


class VaultAccessLog(models.Model):
    """
    Audit log for vault entry access (kept for backward compatibility)
    """
    ACCESS_TYPES = [
        ('VIEW', 'View'),
        ('CREATE', 'Create'),
        ('UPDATE', 'Update'),
        ('DELETE', 'Delete'),
    ]

    vault_entry = models.ForeignKey(
        VaultEntry,
        on_delete=models.CASCADE,
        related_name='access_logs'
    )
    accessed_by = models.ForeignKey(
        'CustomUser',
        on_delete=models.SET_NULL,
        null=True,
        related_name='vault_access_logs'
    )
    access_type = models.CharField(max_length=10, choices=ACCESS_TYPES)
    timestamp = models.DateTimeField(auto_now_add=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    user_agent = models.TextField(blank=True, null=True)

    def __str__(self):
        return f"{self.accessed_by} {self.access_type} {self.vault_entry.name} at {self.timestamp}"

    class Meta:
        db_table = 'vault_vaultaccesslog'
        ordering = ['-timestamp']


# ===============================
# Integration Models
# ===============================

class IntegrationConfig(models.Model):
    """
    Configuration settings for external integrations
    """
    INTEGRATION_TYPES = [
        ('ENTRA', 'Microsoft Entra ID'),
        ('PROXMOX', 'Proxmox VE'),
        ('AWS', 'Amazon Web Services'),
        ('AZURE', 'Microsoft Azure'),
        ('GOOGLE', 'Google Cloud Platform'),
    ]
    
    name = models.CharField(max_length=100, unique=True)
    integration_type = models.CharField(max_length=20, choices=INTEGRATION_TYPES)
    is_enabled = models.BooleanField(default=False)
    configuration = models.JSONField(default=dict)  # Encrypted configuration data
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True)
    
    def __str__(self):
        return f"{self.name} ({self.get_integration_type_display()})"
    
    def get_config_value(self, key: str, default=None):
        """Get a configuration value safely"""
        return self.configuration.get(key, default)
    
    def set_config_value(self, key: str, value):
        """Set a configuration value"""
        self.configuration[key] = value
        self.save()
    
    class Meta:
        db_table = 'vault_integrationconfig'
        ordering = ['name']


class EntraUser(models.Model):
    """
    Cached information about Entra ID users
    """
    STATUS_CHOICES = [
        ('ACTIVE', 'Active'),
        ('DISABLED', 'Disabled'),
        ('DELETED', 'Deleted'),
        ('UNKNOWN', 'Unknown'),
    ]
    
    entra_user_id = models.CharField(max_length=255, unique=True)  # Object ID from Entra
    user_principal_name = models.CharField(max_length=255, unique=True)
    display_name = models.CharField(max_length=255)
    email = models.EmailField(blank=True, null=True)
    job_title = models.CharField(max_length=255, blank=True, null=True)
    department = models.CharField(max_length=255, blank=True, null=True)
    account_enabled = models.BooleanField(default=True)
    created_datetime = models.DateTimeField(blank=True, null=True)
    last_sign_in = models.DateTimeField(blank=True, null=True)
    
    # Internal tracking
    local_user = models.OneToOneField('CustomUser', on_delete=models.SET_NULL, null=True, blank=True, related_name='entra_profile')
    sync_status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='ACTIVE')
    last_sync = models.DateTimeField(auto_now=True)
    sync_metadata = models.JSONField(default=dict)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"{self.display_name} ({self.user_principal_name})"
    
    def sync_with_local_user(self):
        """Create or update corresponding local user"""
        if not self.local_user:
            # Create new local user
            self.local_user = CustomUser.objects.create(
                username=self.user_principal_name,
                email=self.email or '',
                first_name=self.display_name.split(' ')[0] if ' ' in self.display_name else self.display_name,
                last_name=' '.join(self.display_name.split(' ')[1:]) if ' ' in self.display_name else '',
                source='entra',
                aad_object_id=self.entra_user_id,
                is_active=self.account_enabled
            )
            self.save()
        else:
            # Update existing user
            self.local_user.email = self.email or ''
            self.local_user.is_active = self.account_enabled
            self.local_user.save()
    
    class Meta:
        db_table = 'vault_entrauser'
        ordering = ['display_name']


class EntraRole(models.Model):
    """
    Cached information about Entra ID directory roles
    """
    entra_role_id = models.CharField(max_length=255, unique=True)
    role_template_id = models.CharField(max_length=255, blank=True, null=True)
    display_name = models.CharField(max_length=255)
    description = models.TextField(blank=True, null=True)
    is_built_in = models.BooleanField(default=True)
    is_enabled = models.BooleanField(default=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    last_sync = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return self.display_name
    
    class Meta:
        db_table = 'vault_entrarole'
        ordering = ['display_name']


class EntraRoleAssignment(models.Model):
    """
    Track role assignments in Entra ID
    """
    ASSIGNMENT_TYPES = [
        ('PERMANENT', 'Permanent'),
        ('ELIGIBLE', 'Eligible (PIM)'),
        ('ACTIVE', 'Active (PIM)'),
    ]
    
    user = models.ForeignKey(EntraUser, on_delete=models.CASCADE, related_name='role_assignments')
    role = models.ForeignKey(EntraRole, on_delete=models.CASCADE, related_name='user_assignments')
    assignment_type = models.CharField(max_length=20, choices=ASSIGNMENT_TYPES)
    
    # Assignment details
    assigned_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True, related_name='entra_assignments_made')
    assignment_reason = models.TextField(blank=True, null=True)
    start_datetime = models.DateTimeField(blank=True, null=True)
    end_datetime = models.DateTimeField(blank=True, null=True)
    
    # PIM specific fields
    pim_request_id = models.CharField(max_length=255, blank=True, null=True)
    is_active = models.BooleanField(default=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"{self.user.display_name} -> {self.role.display_name} ({self.assignment_type})"
    
    def is_expired(self):
        """Check if assignment is expired"""
        if self.end_datetime:
            return timezone.now() > self.end_datetime
        return False
    
    class Meta:
        db_table = 'vault_entraroleassignment'
        unique_together = ['user', 'role', 'assignment_type']
        ordering = ['-created_at']


class EntraServicePrincipal(models.Model):
    """
    Track service principals and applications in Entra ID
    """
    APPLICATION_TYPES = [
        ('WEB', 'Web Application'),
        ('SPA', 'Single Page Application'),
        ('NATIVE', 'Native Application'),
        ('API', 'API Application'),
    ]
    
    entra_app_id = models.CharField(max_length=255, unique=True)  # Application ID
    entra_object_id = models.CharField(max_length=255, unique=True)  # Service Principal Object ID
    display_name = models.CharField(max_length=255)
    app_display_name = models.CharField(max_length=255)
    application_type = models.CharField(max_length=20, choices=APPLICATION_TYPES)
    
    # Application details
    home_page_url = models.URLField(blank=True, null=True)
    sign_in_audience = models.CharField(max_length=100, blank=True, null=True)
    service_principal_type = models.CharField(max_length=50, blank=True, null=True)
    
    # Permissions
    app_roles = models.JSONField(default=list)
    api_permissions = models.JSONField(default=list)
    delegated_permissions = models.JSONField(default=list)
    
    # Internal tracking
    created_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True, related_name='created_service_principals')
    is_managed = models.BooleanField(default=True)  # Whether this was created through Menshun
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    last_sync = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"{self.display_name} ({self.entra_app_id})"
    
    class Meta:
        db_table = 'vault_entraserviceprincipal'
        ordering = ['display_name']


class IntegrationTask(models.Model):
    """
    Track long-running integration tasks
    """
    TASK_TYPES = [
        ('USER_SYNC', 'User Synchronization'),
        ('ROLE_SYNC', 'Role Synchronization'),
        ('USER_CREATE', 'User Creation'),
        ('ROLE_ASSIGN', 'Role Assignment'),
        ('ROLE_REMOVE', 'Role Removal'),
        ('ACCOUNT_DISABLE', 'Account Disable'),
        ('ACCOUNT_ENABLE', 'Account Enable'),
        ('SP_CREATE', 'Service Principal Creation'),
        ('API_PERMISSION', 'API Permission Assignment'),
    ]
    
    STATUSES = [
        ('PENDING', 'Pending'),
        ('IN_PROGRESS', 'In Progress'),
        ('COMPLETED', 'Completed'),
        ('FAILED', 'Failed'),
        ('CANCELLED', 'Cancelled'),
    ]
    
    task_id = models.CharField(max_length=100, unique=True)
    task_type = models.CharField(max_length=20, choices=TASK_TYPES)
    integration_type = models.CharField(max_length=20, choices=IntegrationConfig.INTEGRATION_TYPES)
    status = models.CharField(max_length=20, choices=STATUSES, default='PENDING')
    
    # Task details
    initiated_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True)
    target_resource = models.CharField(max_length=255, blank=True, null=True)  # User ID, Role ID, etc.
    task_parameters = models.JSONField(default=dict)
    
    # Results
    result_data = models.JSONField(blank=True, null=True)
    error_message = models.TextField(blank=True, null=True)
    
    # Timing
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(blank=True, null=True)
    completed_at = models.DateTimeField(blank=True, null=True)
    
    def __str__(self):
        return f"{self.task_type} - {self.status} ({self.task_id})"
    
    def mark_started(self):
        """Mark task as started"""
        self.status = 'IN_PROGRESS'
        self.started_at = timezone.now()
        self.save()
    
    def mark_completed(self, result_data=None):
        """Mark task as completed"""
        self.status = 'COMPLETED'
        self.completed_at = timezone.now()
        if result_data:
            self.result_data = result_data
        self.save()
    
    def mark_failed(self, error_message):
        """Mark task as failed"""
        self.status = 'FAILED'
        self.completed_at = timezone.now()
        self.error_message = error_message
        self.save()
    
    class Meta:
        db_table = 'vault_integrationtask'
        ordering = ['-created_at']


# ===============================
# Service Identity Models
# ===============================

class ServiceAccount(models.Model):
    """
    Service accounts for automation and system integrations
    """
    ACCOUNT_TYPES = [
        ('AUTOMATION', 'Automation Account'),
        ('INTEGRATION', 'Integration Account'),
        ('MONITORING', 'Monitoring Account'),
        ('BACKUP', 'Backup Account'),
        ('API', 'API Service Account'),
    ]
    
    STATUS_CHOICES = [
        ('ACTIVE', 'Active'),
        ('DISABLED', 'Disabled'),
        ('PENDING', 'Pending Creation'),
        ('EXPIRED', 'Expired'),
        ('SUSPENDED', 'Suspended'),
    ]
    
    # Service Account Identification
    employee_id = models.CharField(max_length=20, unique=True)  # SAxxxxx format
    service_name = models.CharField(max_length=255)  # Friendly name
    description = models.TextField()
    account_type = models.CharField(max_length=20, choices=ACCOUNT_TYPES, default='AUTOMATION')
    
    # Entra ID Integration
    entra_user_id = models.CharField(max_length=255, blank=True, null=True, unique=True)
    user_principal_name = models.CharField(max_length=255, unique=True)
    display_name = models.CharField(max_length=255)
    
    # Service Account Details
    job_title = models.CharField(max_length=255, default='Service Account')
    department = models.CharField(max_length=255, blank=True, null=True)
    employee_type = models.CharField(max_length=50, default='Automation')
    
    # Management
    manager = models.ForeignKey('EntraUser', on_delete=models.SET_NULL, null=True, related_name='managed_service_accounts')
    owner = models.ForeignKey('CustomUser', on_delete=models.CASCADE, related_name='owned_service_accounts')
    
    # Status and Lifecycle
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='PENDING')
    password_last_set = models.DateTimeField(blank=True, null=True)
    password_expires_at = models.DateTimeField(blank=True, null=True)
    next_rotation_date = models.DateTimeField(blank=True, null=True)
    
    # Vault Integration
    vault_entry = models.OneToOneField('VaultEntry', on_delete=models.SET_NULL, null=True, blank=True, related_name='service_account')
    
    # Audit Fields
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True, related_name='created_service_accounts')
    
    # Metadata
    tags = models.JSONField(default=list, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    
    @classmethod
    def generate_employee_id(cls):
        """Generate next available SAxxxxx employee ID"""
        import re
        # Get the highest existing SA number
        existing_ids = cls.objects.filter(
            employee_id__regex=r'^SA\d{5}$'
        ).values_list('employee_id', flat=True)
        
        max_num = 0
        for emp_id in existing_ids:
            match = re.match(r'^SA(\d{5})$', emp_id)
            if match:
                num = int(match.group(1))
                max_num = max(max_num, num)
        
        next_num = max_num + 1
        return f"SA{next_num:05d}"
    
    def schedule_password_rotation(self):
        """Schedule password rotation 90 days from now"""
        from datetime import timedelta
        if self.password_last_set:
            self.next_rotation_date = self.password_last_set + timedelta(days=90)
            self.password_expires_at = self.password_last_set + timedelta(days=90)
            self.save()
    
    def needs_password_rotation(self):
        """Check if password rotation is needed"""
        if not self.next_rotation_date:
            return True
        return timezone.now() >= self.next_rotation_date
    
    def __str__(self):
        return f"{self.employee_id} - {self.service_name}"
    
    class Meta:
        db_table = 'vault_serviceaccount'
        ordering = ['employee_id']


class ServicePrincipal(models.Model):
    """
    Enhanced Service Principal management with secret lifecycle
    """
    APPLICATION_TYPES = [
        ('WEB', 'Web Application'),
        ('SPA', 'Single Page Application'),
        ('NATIVE', 'Native Application'),
        ('API', 'API Application'),
        ('DAEMON', 'Daemon/Service Application'),
    ]
    
    STATUS_CHOICES = [
        ('ACTIVE', 'Active'),
        ('DISABLED', 'Disabled'),
        ('PENDING', 'Pending Creation'),
        ('EXPIRED', 'Expired'),
        ('SUSPENDED', 'Suspended'),
    ]
    
    # Application Identity
    application_name = models.CharField(max_length=255)
    description = models.TextField()
    application_type = models.CharField(max_length=20, choices=APPLICATION_TYPES)
    
    # Entra ID Integration
    entra_app_id = models.CharField(max_length=255, unique=True)  # Application ID
    entra_object_id = models.CharField(max_length=255, unique=True)  # Service Principal Object ID
    client_id = models.CharField(max_length=255)  # Same as app_id, for clarity
    tenant_id = models.CharField(max_length=255)
    
    # Application Details
    home_page_url = models.URLField(blank=True, null=True)
    redirect_uris = models.JSONField(default=list, blank=True)
    
    # Permissions
    app_roles = models.JSONField(default=list, blank=True)
    api_permissions = models.JSONField(default=list, blank=True)
    delegated_permissions = models.JSONField(default=list, blank=True)
    
    # Management
    owner = models.ForeignKey('CustomUser', on_delete=models.CASCADE, related_name='owned_identity_service_principals')
    owner_entra_id = models.CharField(max_length=255, blank=True, null=True, help_text='Entra user ID of the owner')
    service_account = models.ForeignKey('ServiceAccount', on_delete=models.SET_NULL, null=True, blank=True, related_name='service_principals')
    
    # Status
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='PENDING')
    
    # Vault Integration
    vault_entry = models.OneToOneField('VaultEntry', on_delete=models.SET_NULL, null=True, blank=True, related_name='service_principal')
    
    # Audit Fields
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True, related_name='created_identity_service_principals')
    
    # Metadata
    tags = models.JSONField(default=list, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    
    def __str__(self):
        return f"{self.application_name} ({self.client_id})"
    
    class Meta:
        db_table = 'vault_serviceprincipal'
        ordering = ['application_name']


class ServicePrincipalSecret(models.Model):
    """
    Manage Service Principal secrets with lifecycle tracking
    """
    SECRET_TYPES = [
        ('CLIENT_SECRET', 'Client Secret'),
        ('CERTIFICATE', 'Certificate'),
    ]
    
    STATUS_CHOICES = [
        ('ACTIVE', 'Active'),
        ('EXPIRED', 'Expired'),
        ('REVOKED', 'Revoked'),
        ('PENDING_ROTATION', 'Pending Rotation'),
    ]
    
    service_principal = models.ForeignKey('ServicePrincipal', on_delete=models.CASCADE, related_name='secrets')
    
    # Secret Details
    secret_type = models.CharField(max_length=20, choices=SECRET_TYPES, default='CLIENT_SECRET')
    secret_id = models.CharField(max_length=255)  # Azure secret ID
    display_name = models.CharField(max_length=255)
    description = models.TextField(blank=True, null=True)
    
    # Secret Value (encrypted)
    secret_value = models.TextField()  # Encrypted client secret value
    
    # Lifecycle
    created_date = models.DateTimeField()
    expires_at = models.DateTimeField()
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='ACTIVE')
    
    # Rotation
    rotation_scheduled = models.BooleanField(default=False)
    rotation_date = models.DateTimeField(blank=True, null=True)
    days_before_expiry_alert = models.IntegerField(default=30)
    
    # Vault Integration
    vault_entry = models.OneToOneField('VaultEntry', on_delete=models.SET_NULL, null=True, blank=True, related_name='sp_secret')
    
    # Audit
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True)
    
    def is_expiring_soon(self):
        """Check if secret is expiring within alert threshold"""
        if not self.expires_at:
            return False
        days_until_expiry = (self.expires_at - timezone.now()).days
        return days_until_expiry <= self.days_before_expiry_alert
    
    def is_expired(self):
        """Check if secret is expired"""
        if not self.expires_at:
            return False
        return timezone.now() >= self.expires_at
    
    def days_until_expiry(self):
        """Get days until expiry"""
        if not self.expires_at:
            return None
        delta = self.expires_at - timezone.now()
        return delta.days if delta.days > 0 else 0
    
    def schedule_rotation(self, days_before_expiry=30):
        """Schedule secret rotation"""
        from datetime import timedelta
        if self.expires_at:
            self.rotation_date = self.expires_at - timedelta(days=days_before_expiry)
            self.rotation_scheduled = True
            self.save()
    
    def __str__(self):
        return f"{self.service_principal.application_name} - {self.display_name}"
    
    class Meta:
        db_table = 'vault_serviceprincipalsecret'
        ordering = ['-created_at']
        unique_together = ['service_principal', 'secret_id']


# ===============================
# Microsoft Sentinel Integration Models
# ===============================

class SentinelIntegration(models.Model):
    """
    Microsoft Sentinel integration configuration and status
    """
    CONNECTOR_TYPES = [
        ('LOG_ANALYTICS', 'Log Analytics Workspace'),
        ('EVENT_HUB', 'Azure Event Hub'),
        ('SYSLOG', 'Syslog Integration'),
    ]
    
    STATUS_CHOICES = [
        ('ACTIVE', 'Active'),
        ('INACTIVE', 'Inactive'),
        ('ERROR', 'Error'),
        ('CONFIGURING', 'Configuring'),
    ]
    
    # Configuration
    workspace_id = models.CharField(max_length=255, help_text='Log Analytics Workspace ID')
    data_collection_endpoint = models.URLField(help_text='Data Collection Endpoint URL')
    data_collection_rule_id = models.CharField(max_length=255, help_text='Data Collection Rule ID')
    stream_name = models.CharField(max_length=255, default='Custom-MenshunPAM_CL')
    tenant_id = models.CharField(max_length=255, help_text='Azure Tenant ID')
    
    # Connection settings
    connector_type = models.CharField(max_length=20, choices=CONNECTOR_TYPES, default='LOG_ANALYTICS')
    batch_size = models.PositiveIntegerField(default=100, help_text='Events per batch')
    batch_timeout = models.PositiveIntegerField(default=60, help_text='Batch timeout in seconds')
    retry_attempts = models.PositiveIntegerField(default=3)
    
    # Status and monitoring
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='INACTIVE')
    last_successful_send = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True, null=True)
    events_sent_today = models.PositiveIntegerField(default=0)
    total_events_sent = models.PositiveIntegerField(default=0)
    
    # Feature flags
    enabled = models.BooleanField(default=False)
    send_auth_events = models.BooleanField(default=True)
    send_vault_events = models.BooleanField(default=True)
    send_service_identity_events = models.BooleanField(default=True)
    send_privileged_access_events = models.BooleanField(default=True)
    
    # Audit fields
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True, related_name='created_sentinel_configs')
    updated_by = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True, related_name='updated_sentinel_configs')
    
    def __str__(self):
        return f"Sentinel Integration ({self.workspace_id})"
    
    def is_configured(self):
        """Check if Sentinel integration is properly configured"""
        required_fields = [self.workspace_id, self.data_collection_endpoint, 
                         self.data_collection_rule_id, self.tenant_id]
        return all(required_fields) and self.enabled
    
    def update_stats(self, events_count=1, success=True, error_message=None):
        """Update integration statistics"""
        if success:
            self.last_successful_send = timezone.now()
            self.events_sent_today += events_count
            self.total_events_sent += events_count
            self.status = 'ACTIVE'
            self.last_error = None
        else:
            self.status = 'ERROR'
            self.last_error = error_message
        self.save()
    
    class Meta:
        db_table = 'vault_sentinelintegration'
        verbose_name = 'Sentinel Integration'
        verbose_name_plural = 'Sentinel Integrations'


class SentinelEvent(models.Model):
    """
    Track Sentinel events for monitoring and debugging
    """
    EVENT_TYPES = [
        ('AUTHENTICATION', 'Authentication'),
        ('VAULT_ACCESS', 'Vault Access'),
        ('SERVICE_IDENTITY', 'Service Identity'),
        ('PRIVILEGED_ACCESS', 'Privileged Access'),
        ('SYSTEM', 'System'),
        ('SECURITY', 'Security'),
    ]
    
    STATUS_CHOICES = [
        ('PENDING', 'Pending'),
        ('SENT', 'Sent'),
        ('FAILED', 'Failed'),
        ('RETRY', 'Retry'),
    ]
    
    # Event details
    event_type = models.CharField(max_length=20, choices=EVENT_TYPES)
    event_subtype = models.CharField(max_length=50, blank=True)
    user = models.ForeignKey('CustomUser', on_delete=models.SET_NULL, null=True, blank=True)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    
    # Event data
    event_data = models.JSONField(help_text='Complete event data in JSON format')
    severity = models.CharField(max_length=20, choices=[
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ], default='MEDIUM')
    
    # Processing status
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default='PENDING')
    retry_count = models.PositiveIntegerField(default=0)
    sent_at = models.DateTimeField(null=True, blank=True)
    error_message = models.TextField(blank=True, null=True)
    
    # Metadata
    created_at = models.DateTimeField(auto_now_add=True)
    processed_at = models.DateTimeField(null=True, blank=True)
    
    def __str__(self):
        return f"{self.event_type} - {self.created_at}"
    
    def mark_sent(self):
        """Mark event as successfully sent"""
        self.status = 'SENT'
        self.sent_at = timezone.now()
        self.processed_at = timezone.now()
        self.save()
    
    def mark_failed(self, error_message):
        """Mark event as failed"""
        self.status = 'FAILED'
        self.error_message = error_message
        self.processed_at = timezone.now()
        self.retry_count += 1
        self.save()
    
    def can_retry(self, max_retries=3):
        """Check if event can be retried"""
        return self.retry_count < max_retries and self.status in ['FAILED', 'RETRY']
    
    class Meta:
        db_table = 'vault_sentinelevent'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['event_type', 'created_at']),
            models.Index(fields=['status', 'created_at']),
            models.Index(fields=['user', 'event_type']),
        ]

