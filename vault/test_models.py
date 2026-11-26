import pytest
from django.test import TestCase
from django.contrib.auth.models import Group
from django.utils import timezone
from factory import django, Faker, SubFactory
from .models import CustomUser, CredentialType, VaultEntry, VaultAccessLog, Vault, VaultShare


class CustomUserFactory(django.DjangoModelFactory):
    """Factory for creating test users"""
    class Meta:
        model = CustomUser
    
    username = Faker('user_name')
    email = Faker('email')
    first_name = Faker('first_name')
    last_name = Faker('last_name')
    source = 'local'
    is_active = True


class CredentialTypeFactory(django.DjangoModelFactory):
    """Factory for creating test credential types"""
    class Meta:
        model = CredentialType
    
    name = Faker('word')
    description = Faker('text', max_nb_chars=200)


class VaultEntryFactory(django.DjangoModelFactory):
    """Factory for creating test vault entries"""
    class Meta:
        model = VaultEntry
    
    name = Faker('catch_phrase')
    username = Faker('user_name')
    password = Faker('password', length=12, special_chars=True, digits=True, upper_case=True, lower_case=True)
    credential_type = SubFactory(CredentialTypeFactory)
    owner = SubFactory(CustomUserFactory)
    url = Faker('url')
    notes = Faker('text', max_nb_chars=500)


@pytest.mark.django_db
class TestCustomUser:
    """Test cases for CustomUser model"""
    
    def test_create_user(self):
        """Test creating a user"""
        user = CustomUserFactory()
        assert user.pk is not None
        assert user.source == 'local'
        assert user.is_active is True
        assert user.is_deleted is False
    
    def test_soft_delete_user(self):
        """Test soft deleting a user"""
        user = CustomUserFactory()
        assert user.is_deleted is False
        assert user.deleted_at is None
        assert user.is_active is True
        
        user.soft_delete()
        
        assert user.is_deleted is True
        assert user.deleted_at is not None
        assert user.is_active is False
    
    def test_restore_user(self):
        """Test restoring a soft deleted user"""
        user = CustomUserFactory()
        user.soft_delete()
        
        assert user.is_deleted is True
        assert user.is_active is False
        
        user.restore()
        
        assert user.is_deleted is False
        assert user.deleted_at is None
        assert user.is_active is True
    
    def test_entra_user_creation(self):
        """Test creating an Entra user"""
        user = CustomUserFactory(
            source='entra',
            aad_object_id='12345-67890-abcdef'
        )
        
        assert user.source == 'entra'
        assert user.aad_object_id == '12345-67890-abcdef'


@pytest.mark.django_db
class TestCredentialType:
    """Test cases for CredentialType model"""
    
    def test_create_credential_type(self):
        """Test creating a credential type"""
        # Use a name not in the default-seeded set (migration 0011) so the
        # unique-name constraint doesn't collide with shipped defaults.
        cred_type = CredentialTypeFactory(name="Custom Test Type")
        assert cred_type.pk is not None
        assert cred_type.name == "Custom Test Type"
        assert cred_type.is_deleted is False
    
    def test_credential_type_str(self):
        """Test string representation"""
        cred_type = CredentialTypeFactory(name="Custom API Key Type")
        assert str(cred_type) == "Custom API Key Type"
    
    def test_soft_delete_credential_type(self):
        """Test soft deleting a credential type"""
        cred_type = CredentialTypeFactory()
        assert cred_type.is_deleted is False
        
        cred_type.soft_delete()
        
        assert cred_type.is_deleted is True
        assert cred_type.deleted_at is not None
    
    def test_restore_credential_type(self):
        """Test restoring a soft deleted credential type"""
        cred_type = CredentialTypeFactory()
        cred_type.soft_delete()
        
        cred_type.restore()
        
        assert cred_type.is_deleted is False
        assert cred_type.deleted_at is None


@pytest.mark.django_db
class TestVaultEntry:
    """Test cases for VaultEntry model"""
    
    def test_create_vault_entry(self):
        """Test creating a vault entry"""
        entry = VaultEntryFactory()
        assert entry.pk is not None
        assert entry.is_deleted is False
        assert entry.access_count == 0
        assert entry.last_accessed is None
    
    def test_vault_entry_str(self):
        """Test string representation"""
        cred_type = CredentialTypeFactory(name="Custom DB Type")
        entry = VaultEntryFactory(name="Production DB", credential_type=cred_type)
        assert str(entry) == "Production DB (Custom DB Type)"
    
    def test_soft_delete_vault_entry(self):
        """Test soft deleting a vault entry"""
        user = CustomUserFactory()
        entry = VaultEntryFactory()
        
        assert entry.is_deleted is False
        assert entry.deleted_at is None
        assert entry.deleted_by is None
        
        entry.soft_delete(user)
        
        assert entry.is_deleted is True
        assert entry.deleted_at is not None
        assert entry.deleted_by == user
    
    def test_restore_vault_entry(self):
        """Test restoring a soft deleted vault entry"""
        user = CustomUserFactory()
        entry = VaultEntryFactory()
        entry.soft_delete(user)
        
        entry.restore()
        
        assert entry.is_deleted is False
        assert entry.deleted_at is None
        assert entry.deleted_by is None
    
    def test_record_access(self):
        """Test recording access to a vault entry"""
        user = CustomUserFactory()
        entry = VaultEntryFactory()
        
        assert entry.access_count == 0
        assert entry.last_accessed is None
        
        entry.record_access(user)
        
        assert entry.access_count == 1
        assert entry.last_accessed is not None
        
        # Check that access log was created
        access_log = VaultAccessLog.objects.get(vault_entry=entry, accessed_by=user)
        assert access_log.access_type == 'VIEW'
    
    def test_multiple_access_records(self):
        """Test multiple access records"""
        user = CustomUserFactory()
        entry = VaultEntryFactory()
        
        # Record multiple accesses
        entry.record_access(user)
        entry.record_access(user)
        entry.record_access(user)
        
        assert entry.access_count == 3
        assert VaultAccessLog.objects.filter(vault_entry=entry, accessed_by=user).count() == 3


@pytest.mark.django_db
class TestVaultAccessLog:
    """Test cases for VaultAccessLog model"""
    
    def test_create_access_log(self):
        """Test creating an access log"""
        user = CustomUserFactory()
        entry = VaultEntryFactory()
        
        log = VaultAccessLog.objects.create(
            vault_entry=entry,
            accessed_by=user,
            access_type='VIEW',
            ip_address='192.168.1.1',
            user_agent='Test Browser'
        )
        
        assert log.pk is not None
        assert log.vault_entry == entry
        assert log.accessed_by == user
        assert log.access_type == 'VIEW'
        assert log.ip_address == '192.168.1.1'
    
    def test_access_log_str(self):
        """Test string representation"""
        user = CustomUserFactory(username='testuser')
        entry = VaultEntryFactory(name='Test Entry')
        
        log = VaultAccessLog.objects.create(
            vault_entry=entry,
            accessed_by=user,
            access_type='VIEW'
        )
        
        assert 'testuser VIEW Test Entry' in str(log)
    
    def test_access_log_ordering(self):
        """Test that access logs are ordered by timestamp descending"""
        user = CustomUserFactory()
        entry = VaultEntryFactory()
        
        # Create logs with slight time differences
        log1 = VaultAccessLog.objects.create(
            vault_entry=entry,
            accessed_by=user,
            access_type='VIEW'
        )
        
        log2 = VaultAccessLog.objects.create(
            vault_entry=entry,
            accessed_by=user,
            access_type='UPDATE'
        )
        
        logs = VaultAccessLog.objects.all()
        assert logs[0] == log2  # Most recent first
        assert logs[1] == log1


@pytest.mark.django_db
class TestModelRelationships:
    """Test model relationships and cascading"""
    
    def test_vault_entry_owner_cascade(self):
        """Test that vault entries are deleted when owner is deleted"""
        user = CustomUserFactory()
        entry = VaultEntryFactory(owner=user)
        
        assert VaultEntry.objects.filter(owner=user).count() == 1
        
        user.delete()
        
        assert VaultEntry.objects.filter(pk=entry.pk).count() == 0
    
    def test_credential_type_protection(self):
        """Test that credential types are protected from deletion when in use"""
        cred_type = CredentialTypeFactory()
        entry = VaultEntryFactory(credential_type=cred_type)
        
        with pytest.raises(Exception):  # Should raise ProtectedError
            cred_type.delete()
    
    def test_access_log_cascade(self):
        """Test that access logs are deleted when vault entry is deleted"""
        user = CustomUserFactory()
        entry = VaultEntryFactory()
        
        log = VaultAccessLog.objects.create(
            vault_entry=entry,
            accessed_by=user,
            access_type='VIEW'
        )
        
        assert VaultAccessLog.objects.filter(vault_entry=entry).count() == 1
        
        entry.delete()
        
        assert VaultAccessLog.objects.filter(pk=log.pk).count() == 0

@pytest.mark.django_db
class TestVaultAccess:
    """
    Access rules for the Vault container model (Phase A).
    See docs/tracking-user-types-and-vaults.md §4-§6.
    """

    def _superuser(self):
        return CustomUserFactory(username='root', is_superuser=True, is_staff=True)

    def test_new_user_gets_a_private_vault(self):
        """The post_save signal auto-creates exactly one private vault."""
        user = CustomUserFactory()
        privs = Vault.objects.filter(owner=user, kind=Vault.KIND_PRIVATE)
        assert privs.count() == 1

    def test_only_one_active_private_vault_per_user(self):
        """The unique constraint / ensure_private_vault keep it idempotent."""
        user = CustomUserFactory()
        v1 = Vault.ensure_private_vault(user)
        v2 = Vault.ensure_private_vault(user)
        assert v1.pk == v2.pk
        assert Vault.objects.filter(owner=user, kind=Vault.KIND_PRIVATE,
                                    is_deleted=False).count() == 1

    def test_private_vault_owner_has_edit(self):
        user = CustomUserFactory()
        priv = Vault.ensure_private_vault(user)
        assert priv.permission_for(user) == Vault.PERMISSION_EDIT
        assert priv.can_edit(user) is True

    def test_private_vault_invisible_to_other_user(self):
        owner = CustomUserFactory()
        other = CustomUserFactory()
        priv = Vault.ensure_private_vault(owner)
        assert priv.permission_for(other) is None
        assert priv.can_view(other) is False

    def test_private_vault_invisible_to_super_admin(self):
        """The core guarantee: Super Admin cannot see anyone's private vault."""
        owner = CustomUserFactory()
        admin = self._superuser()
        priv = Vault.ensure_private_vault(owner)
        assert priv.permission_for(admin) is None
        assert priv.can_view(admin) is False
        assert priv.id not in set(
            Vault.objects.visible_to(admin).values_list('id', flat=True)
        )

    def test_standard_vault_owner_edit_and_superuser_view(self):
        owner = CustomUserFactory()
        admin = self._superuser()
        sv = Vault.objects.create(owner=owner, kind=Vault.KIND_STANDARD, name='Team')
        assert sv.permission_for(owner) == Vault.PERMISSION_EDIT
        # Super Admin sees every standard vault (view-level).
        assert sv.permission_for(admin) == Vault.PERMISSION_VIEW

    def test_vault_admin_group_reads_all_standard_but_not_private(self):
        """
        A Vault Admin group member (NOT a superuser) gets VIEW on every standard
        vault, but is still blocked from other users' private vaults.
        """
        admin_group = Group.objects.create(name='Vault Admin')
        vault_admin = CustomUserFactory(username='vadmin')
        vault_admin.groups.add(admin_group)
        owner = CustomUserFactory()

        sv = Vault.objects.create(owner=owner, kind=Vault.KIND_STANDARD, name='Team')
        priv = Vault.ensure_private_vault(owner)

        assert vault_admin.is_superuser is False
        assert sv.permission_for(vault_admin) == Vault.PERMISSION_VIEW
        assert sv.can_edit(vault_admin) is False  # read-only, not edit
        assert priv.permission_for(vault_admin) is None  # private stays owner-only

        visible = set(Vault.objects.visible_to(vault_admin).values_list('id', flat=True))
        assert sv.id in visible
        assert priv.id not in visible

    def test_standard_vault_share_view_and_edit(self):
        owner = CustomUserFactory()
        viewer = CustomUserFactory()
        editor = CustomUserFactory()
        sv = Vault.objects.create(owner=owner, kind=Vault.KIND_STANDARD, name='Team')
        VaultShare.objects.create(vault=sv, shared_with=viewer, permission=Vault.PERMISSION_VIEW)
        VaultShare.objects.create(vault=sv, shared_with=editor, permission=Vault.PERMISSION_EDIT)
        assert sv.permission_for(viewer) == Vault.PERMISSION_VIEW
        assert sv.permission_for(editor) == Vault.PERMISSION_EDIT
        assert sv.can_edit(viewer) is False
        assert sv.can_edit(editor) is True

    def test_permission_is_highest_wins(self):
        """A VIEW share + superuser VIEW shouldn't downgrade an EDIT share."""
        owner = CustomUserFactory()
        admin = self._superuser()
        sv = Vault.objects.create(owner=owner, kind=Vault.KIND_STANDARD, name='Team')
        # Even though super admin also gets VIEW globally, an EDIT share wins.
        VaultShare.objects.create(vault=sv, shared_with=admin, permission=Vault.PERMISSION_EDIT)
        assert sv.permission_for(admin) == Vault.PERMISSION_EDIT

    def test_cannot_share_private_vault(self):
        from django.core.exceptions import ValidationError
        owner = CustomUserFactory()
        other = CustomUserFactory()
        priv = Vault.ensure_private_vault(owner)
        with pytest.raises(ValidationError):
            VaultShare(vault=priv, shared_with=other).save()

    def test_visible_to_scopes_correctly(self):
        owner = CustomUserFactory()
        shared_user = CustomUserFactory()
        stranger = CustomUserFactory()
        priv = Vault.ensure_private_vault(owner)
        sv = Vault.objects.create(owner=owner, kind=Vault.KIND_STANDARD, name='Team')
        VaultShare.objects.create(vault=sv, shared_with=shared_user, permission=Vault.PERMISSION_VIEW)

        owner_ids = set(Vault.objects.visible_to(owner).values_list('id', flat=True))
        shared_ids = set(Vault.objects.visible_to(shared_user).values_list('id', flat=True))
        stranger_ids = set(Vault.objects.visible_to(stranger).values_list('id', flat=True))

        assert {priv.id, sv.id} <= owner_ids
        assert sv.id in shared_ids and priv.id not in shared_ids
        assert sv.id not in stranger_ids and priv.id not in stranger_ids

    def test_vault_entry_defaults_to_owners_private_vault(self):
        """An entry created without a vault lands in the owner's private vault."""
        owner = CustomUserFactory()
        entry = VaultEntryFactory(owner=owner, vault=None)
        assert entry.vault is not None
        assert entry.vault.kind == Vault.KIND_PRIVATE
        assert entry.vault.owner_id == owner.id


@pytest.mark.django_db
class TestCollectionAccess:
    """Phase C2: collections grant member access to their standard vaults."""

    def _import(self):
        from .models import Department, Collection, CollectionMember, CollectionVault
        return Department, Collection, CollectionMember, CollectionVault

    def test_can_create_department_collection_property(self):
        std = CustomUserFactory(org_role=CustomUser.ORG_STANDARD)
        mgr = CustomUserFactory(org_role=CustomUser.ORG_MANAGER)
        dir_ = CustomUserFactory(org_role=CustomUser.ORG_DIRECTOR)
        su = CustomUserFactory(is_superuser=True)
        assert std.can_create_department_collection is False
        assert mgr.can_create_department_collection is True
        assert dir_.can_create_department_collection is True
        assert su.can_create_department_collection is True

    def test_department_collection_grants_access_by_attribute(self):
        Department, Collection, _, CollectionVault = self._import()
        dept = Department.objects.create(name='Engineering')
        member = CustomUserFactory(department=dept)
        outsider = CustomUserFactory()  # no department
        owner = CustomUserFactory()

        sv = Vault.objects.create(owner=owner, kind=Vault.KIND_STANDARD, name='Eng Vault')
        coll = Collection.objects.create(
            name='Eng', kind=Collection.KIND_DEPARTMENT, department=dept,
            member_permission=Vault.PERMISSION_EDIT, owner=owner,
        )
        CollectionVault.objects.create(collection=coll, vault=sv)

        # Member of the department gets EDIT via the collection.
        assert sv.permission_for(member) == Vault.PERMISSION_EDIT
        assert sv.id in set(Vault.objects.visible_to(member).values_list('id', flat=True))
        # A user not in the department gets nothing.
        assert sv.permission_for(outsider) is None
        assert sv.id not in set(Vault.objects.visible_to(outsider).values_list('id', flat=True))

    def test_team_collection_grants_access_to_explicit_members_only(self):
        Department, Collection, CollectionMember, CollectionVault = self._import()
        owner = CustomUserFactory()
        teammate = CustomUserFactory()
        stranger = CustomUserFactory()

        sv = Vault.objects.create(owner=owner, kind=Vault.KIND_STANDARD, name='Team Vault')
        coll = Collection.objects.create(
            name='Squad', kind=Collection.KIND_TEAM,
            member_permission=Vault.PERMISSION_VIEW, owner=owner,
        )
        CollectionVault.objects.create(collection=coll, vault=sv)
        CollectionMember.objects.create(collection=coll, user=teammate)

        assert sv.permission_for(teammate) == Vault.PERMISSION_VIEW
        assert sv.can_edit(teammate) is False
        assert sv.permission_for(stranger) is None

    def test_collection_access_is_highest_wins(self):
        Department, Collection, CollectionMember, CollectionVault = self._import()
        owner = CustomUserFactory()
        user = CustomUserFactory()
        sv = Vault.objects.create(owner=owner, kind=Vault.KIND_STANDARD, name='V')
        # Direct VIEW share...
        VaultShare.objects.create(vault=sv, shared_with=user, permission=Vault.PERMISSION_VIEW)
        # ...plus a team collection granting EDIT -> EDIT wins.
        coll = Collection.objects.create(
            name='T', kind=Collection.KIND_TEAM,
            member_permission=Vault.PERMISSION_EDIT, owner=owner)
        CollectionVault.objects.create(collection=coll, vault=sv)
        CollectionMember.objects.create(collection=coll, user=user)
        assert sv.permission_for(user) == Vault.PERMISSION_EDIT

    def test_private_vault_cannot_be_added_to_collection(self):
        from django.core.exceptions import ValidationError
        Department, Collection, _, CollectionVault = self._import()
        owner = CustomUserFactory()
        priv = Vault.ensure_private_vault(owner)
        coll = Collection.objects.create(name='T', kind=Collection.KIND_TEAM, owner=owner)
        with pytest.raises(ValidationError):
            CollectionVault.objects.create(collection=coll, vault=priv)

    def test_department_collection_requires_department(self):
        from django.core.exceptions import ValidationError
        _, Collection, _, _ = self._import()
        owner = CustomUserFactory()
        c = Collection(name='X', kind=Collection.KIND_DEPARTMENT, owner=owner)
        with pytest.raises(ValidationError):
            c.clean()
