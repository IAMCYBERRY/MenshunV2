import pytest
from django.test import TestCase, Client
from django.contrib.auth.models import Group
from django.urls import reverse
from rest_framework.test import APIClient
from rest_framework import status
from rest_framework_simplejwt.tokens import RefreshToken
import json

from .models import CustomUser, CredentialType, VaultEntry, Vault, VaultShare, Collection, CollectionMember, CollectionVault, Department
from .test_models import CustomUserFactory, CredentialTypeFactory, VaultEntryFactory


@pytest.mark.django_db
class TestAuthentication:
    """Test authentication endpoints"""
    
    def setup_method(self):
        self.client = APIClient()
    
    def test_login_with_valid_credentials(self):
        """Test login with valid credentials"""
        user = CustomUserFactory()
        user.set_password('testpassword123')
        user.save()
        
        url = reverse('vault:token_obtain_pair')
        data = {
            'username': user.username,
            'password': 'testpassword123'
        }
        
        response = self.client.post(url, data)
        
        assert response.status_code == status.HTTP_200_OK
        assert 'access' in response.data
        assert 'refresh' in response.data
        assert 'user' in response.data
        assert response.data['user']['username'] == user.username
    
    def test_login_with_invalid_credentials(self):
        """Test login with invalid credentials"""
        url = reverse('vault:token_obtain_pair')
        data = {
            'username': 'nonexistent',
            'password': 'wrongpassword'
        }
        
        response = self.client.post(url, data)
        
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    
    def test_token_refresh(self):
        """Test token refresh"""
        user = CustomUserFactory()
        refresh = RefreshToken.for_user(user)
        
        url = reverse('vault:token_refresh')
        data = {'refresh': str(refresh)}
        
        response = self.client.post(url, data)
        
        assert response.status_code == status.HTTP_200_OK
        assert 'access' in response.data
    
    def test_logout(self):
        """Test logout endpoint"""
        user = CustomUserFactory()
        refresh = RefreshToken.for_user(user)
        
        url = reverse('vault:logout')
        data = {'refresh_token': str(refresh)}
        
        response = self.client.post(url, data)
        
        assert response.status_code == status.HTTP_200_OK
        assert 'message' in response.data


@pytest.mark.django_db
class TestVaultEntryAPI:
    """Test VaultEntry API endpoints"""
    
    def setup_method(self):
        self.client = APIClient()
        
        # Create groups
        self.vault_admin_group = Group.objects.create(name='Vault Admin')
        self.vault_editor_group = Group.objects.create(name='Vault Editor')
        self.vault_viewer_group = Group.objects.create(name='Vault Viewer')
        
        # Create users with different roles
        self.admin_user = CustomUserFactory()
        self.admin_user.groups.add(self.vault_admin_group)
        
        self.editor_user = CustomUserFactory()
        self.editor_user.groups.add(self.vault_editor_group)
        
        self.viewer_user = CustomUserFactory()
        self.viewer_user.groups.add(self.vault_viewer_group)
        
        self.regular_user = CustomUserFactory()  # No groups
        
        # Create test data
        self.credential_type = CredentialTypeFactory()
        self.vault_entry = VaultEntryFactory(
            owner=self.admin_user,
            credential_type=self.credential_type
        )
    
    def authenticate_user(self, user):
        """Helper to authenticate a user"""
        refresh = RefreshToken.for_user(user)
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {refresh.access_token}')
    
    def test_list_vault_entries_as_admin(self):
        """Test listing vault entries as admin"""
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:vaultentry-list')
        response = self.client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['results']) >= 1
        
        # Admin should see password length but not actual password in list view
        entry_data = response.data['results'][0]
        assert 'password_length' in entry_data
        assert 'password' not in entry_data
    
    def test_list_vault_entries_as_viewer(self):
        """Test listing vault entries as viewer (should only see own entries)"""
        # Create an entry owned by the viewer
        viewer_entry = VaultEntryFactory(
            owner=self.viewer_user,
            credential_type=self.credential_type
        )
        
        self.authenticate_user(self.viewer_user)
        
        url = reverse('vault:vaultentry-list')
        response = self.client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        # Should only see their own entry, not the admin's entry
        assert len(response.data['results']) == 1
        assert response.data['results'][0]['id'] == viewer_entry.id
    
    def test_list_vault_entries_unauthorized(self):
        """Test listing vault entries without authentication"""
        url = reverse('vault:vaultentry-list')
        response = self.client.get(url)
        
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    
    def test_list_vault_entries_no_groups(self):
        """Test listing vault entries with user that has no vault groups"""
        self.authenticate_user(self.regular_user)
        
        url = reverse('vault:vaultentry-list')
        response = self.client.get(url)
        
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_retrieve_vault_entry_as_admin(self):
        """Test retrieving a specific vault entry as admin"""
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:vaultentry-detail', kwargs={'pk': self.vault_entry.pk})
        response = self.client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        # Detail view should include password for authorized users
        assert 'password' in response.data
        assert response.data['name'] == self.vault_entry.name
    
    def test_create_vault_entry_as_editor(self):
        """Test creating a vault entry as editor"""
        self.authenticate_user(self.editor_user)
        
        url = reverse('vault:vaultentry-list')
        data = {
            'name': 'New Test Entry',
            'username': 'testuser',
            'password': 'securepassword123',
            'credential_type_id': self.credential_type.id,
            'url': 'https://example.com',
            'notes': 'Test notes'
        }
        
        response = self.client.post(url, data)
        
        assert response.status_code == status.HTTP_201_CREATED
        assert response.data['name'] == 'New Test Entry'
        assert response.data['owner']['id'] == self.editor_user.id
        
        # Verify entry was created in database
        entry = VaultEntry.objects.get(pk=response.data['id'])
        assert entry.owner == self.editor_user
        assert entry.created_by == self.editor_user
    
    def test_create_vault_entry_as_viewer(self):
        """Test creating a vault entry as viewer (should be forbidden)"""
        self.authenticate_user(self.viewer_user)
        
        url = reverse('vault:vaultentry-list')
        data = {
            'name': 'New Test Entry',
            'username': 'testuser',
            'password': 'securepassword123',
            'credential_type_id': self.credential_type.id
        }
        
        response = self.client.post(url, data)
        
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_update_vault_entry_as_editor(self):
        """
        An editor can update an entry in a vault they can EDIT (here, their own).
        Access is governed by the vault, not group membership.
        """
        own_entry = VaultEntryFactory(
            owner=self.editor_user, credential_type=self.credential_type
        )
        self.authenticate_user(self.editor_user)

        url = reverse('vault:vaultentry-detail', kwargs={'pk': own_entry.pk})
        data = {
            'name': 'Updated Entry Name',
            'username': own_entry.username,
            'password': own_entry.password,
            'credential_type_id': self.credential_type.id
        }

        response = self.client.put(url, data)

        assert response.status_code == status.HTTP_200_OK
        assert response.data['name'] == 'Updated Entry Name'

        own_entry.refresh_from_db()
        assert own_entry.name == 'Updated Entry Name'
        assert own_entry.updated_by == self.editor_user

    def test_editor_cannot_update_entry_in_others_private_vault(self):
        """
        New model: an editor has NO access to another user's private vault, so
        cannot update an entry in it (admin_user owns self.vault_entry).
        """
        self.authenticate_user(self.editor_user)
        url = reverse('vault:vaultentry-detail', kwargs={'pk': self.vault_entry.pk})
        response = self.client.put(url, {
            'name': 'Hacked',
            'username': 'x',
            'password': 'y',
            'credential_type_id': self.credential_type.id,
        })
        assert response.status_code in (status.HTTP_403_FORBIDDEN, status.HTTP_404_NOT_FOUND)
        self.vault_entry.refresh_from_db()
        assert self.vault_entry.name != 'Hacked'
    
    def test_delete_vault_entry_as_admin(self):
        """Test deleting a vault entry as admin"""
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:vaultentry-detail', kwargs={'pk': self.vault_entry.pk})
        response = self.client.delete(url)
        
        assert response.status_code == status.HTTP_204_NO_CONTENT
        
        # Verify entry was deleted
        with pytest.raises(VaultEntry.DoesNotExist):
            VaultEntry.objects.get(pk=self.vault_entry.pk)
    
    def test_delete_vault_entry_as_editor(self):
        """Test deleting a vault entry as editor (should be forbidden for others' entries)"""
        self.authenticate_user(self.editor_user)
        
        url = reverse('vault:vaultentry-detail', kwargs={'pk': self.vault_entry.pk})
        response = self.client.delete(url)
        
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_password_endpoint(self):
        """Test the password-specific endpoint"""
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:vaultentry-password', kwargs={'pk': self.vault_entry.pk})
        response = self.client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        assert 'password' in response.data
        assert response.data['password'] == self.vault_entry.password
    
    def test_access_logs_endpoint(self):
        """Test the access logs endpoint"""
        # Record some access
        self.vault_entry.record_access(self.admin_user)
        
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:vaultentry-access-logs', kwargs={'pk': self.vault_entry.pk})
        response = self.client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        assert len(response.data) >= 1
        assert response.data[0]['access_type'] == 'VIEW'
    
    def test_filtering_by_credential_type(self):
        """Test filtering vault entries by credential type"""
        other_type = CredentialTypeFactory(name='Other Type')
        other_entry = VaultEntryFactory(
            owner=self.admin_user,
            credential_type=other_type
        )
        
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:vaultentry-list')
        response = self.client.get(url, {'credential_type': self.credential_type.id})
        
        assert response.status_code == status.HTTP_200_OK
        # Should only return entries with the specified credential type
        for entry in response.data['results']:
            assert entry['credential_type']['id'] == self.credential_type.id
    
    def test_searching_vault_entries(self):
        """Test searching vault entries"""
        searchable_entry = VaultEntryFactory(
            owner=self.admin_user,
            name='Searchable Entry',
            credential_type=self.credential_type
        )
        
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:vaultentry-list')
        response = self.client.get(url, {'search': 'Searchable'})
        
        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['results']) >= 1
        assert any(entry['name'] == 'Searchable Entry' for entry in response.data['results'])


@pytest.mark.django_db
class TestCredentialTypeAPI:
    """Test CredentialType API endpoints"""
    
    def setup_method(self):
        self.client = APIClient()
        
        # Create groups
        self.vault_admin_group = Group.objects.create(name='Vault Admin')
        self.vault_viewer_group = Group.objects.create(name='Vault Viewer')
        
        # Create users
        self.admin_user = CustomUserFactory()
        self.admin_user.groups.add(self.vault_admin_group)
        
        self.viewer_user = CustomUserFactory()
        self.viewer_user.groups.add(self.vault_viewer_group)
        
        self.credential_type = CredentialTypeFactory()
    
    def authenticate_user(self, user):
        """Helper to authenticate a user"""
        refresh = RefreshToken.for_user(user)
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {refresh.access_token}')
    
    def test_list_credential_types(self):
        """Test listing credential types"""
        self.authenticate_user(self.viewer_user)
        
        url = reverse('vault:credentialtype-list')
        response = self.client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['results']) >= 1
    
    def test_create_credential_type_as_admin(self):
        """Test creating credential type as admin"""
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:credentialtype-list')
        data = {
            'name': 'New Credential Type',
            'description': 'Test description'
        }
        
        response = self.client.post(url, data)
        
        assert response.status_code == status.HTTP_201_CREATED
        assert response.data['name'] == 'New Credential Type'
    
    def test_create_credential_type_as_viewer(self):
        """Test creating credential type as viewer (should be forbidden)"""
        self.authenticate_user(self.viewer_user)
        
        url = reverse('vault:credentialtype-list')
        data = {
            'name': 'New Credential Type',
            'description': 'Test description'
        }
        
        response = self.client.post(url, data)
        
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_update_credential_type_as_admin(self):
        """Test updating credential type as admin"""
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:credentialtype-detail', kwargs={'pk': self.credential_type.pk})
        data = {
            'name': 'Updated Type Name',
            'description': self.credential_type.description
        }
        
        response = self.client.put(url, data)
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['name'] == 'Updated Type Name'
    
    def test_delete_credential_type_as_admin(self):
        """Test deleting credential type as admin"""
        deletable_type = CredentialTypeFactory()
        
        self.authenticate_user(self.admin_user)
        
        url = reverse('vault:credentialtype-detail', kwargs={'pk': deletable_type.pk})
        response = self.client.delete(url)
        
        assert response.status_code == status.HTTP_204_NO_CONTENT

@pytest.mark.django_db
class TestGetVaultEntryAjaxIDOR:
    """
    Regression tests for the AJAX endpoint `get_vault_entry`
    (GET /ajax/vault-entry/<id>/get/, url name vault:ajax_get_vault_entry).

    Guards against the IDOR documented in docs/pentest-lab-idor-vault-entry.md:
    a Vault Viewer must NOT be able to read a vault entry owned by someone else,
    even though the endpoint returns the plaintext password. The bug was an
    ownership check incorrectly OR'd with a 'Vault Viewer' group membership
    check, which let any Viewer bypass ownership entirely.
    """

    def setup_method(self):
        # Session-auth (web UI) endpoint, so use the standard Django test client.
        self.client = Client()

        self.vault_admin_group = Group.objects.create(name='Vault Admin')
        self.vault_editor_group = Group.objects.create(name='Vault Editor')
        self.vault_viewer_group = Group.objects.create(name='Vault Viewer')

        self.owner = CustomUserFactory(username='entry_owner')
        self.other_viewer = CustomUserFactory(username='other_viewer')
        self.other_viewer.groups.add(self.vault_viewer_group)

        self.editor = CustomUserFactory(username='an_editor')
        self.editor.groups.add(self.vault_editor_group)

        # Entry owned by `owner`, NOT by `other_viewer`.
        self.entry = VaultEntryFactory(owner=self.owner, password='SuperSecret123!')

    def _get(self, entry_id):
        return self.client.get(
            reverse('vault:ajax_get_vault_entry', kwargs={'entry_id': entry_id})
        )

    def test_viewer_cannot_read_other_users_entry(self):
        """A Vault Viewer must be denied an entry they do not own (the IDOR)."""
        self.client.force_login(self.other_viewer)
        response = self._get(self.entry.id)

        assert response.status_code == 403
        body = json.loads(response.content)
        assert body['success'] is False
        # The plaintext password must never be disclosed on a denied request.
        assert 'SuperSecret123!' not in response.content.decode()

    def test_owner_can_read_own_entry(self):
        """The owner can still read their own entry (no regression)."""
        self.client.force_login(self.owner)
        response = self._get(self.entry.id)

        assert response.status_code == 200
        body = json.loads(response.content)
        assert body['success'] is True
        assert body['data']['password'] == 'SuperSecret123!'

    def test_editor_cannot_read_entry_in_others_private_vault(self):
        """
        Under the vault model, a Vault Editor group has no access to another
        user's PRIVATE vault. The default entry lives in the owner's private
        vault, so an editor who is not the owner (and has no share) is denied.
        (Access is governed by the vault now, not group membership.)
        """
        self.client.force_login(self.editor)
        response = self._get(self.entry.id)

        assert response.status_code == 403
        assert 'SuperSecret123!' not in response.content.decode()


@pytest.mark.django_db
class TestVaultScopedAjaxAccess:
    """
    Phase B: the AJAX get_vault_entry endpoint grants access based on the
    entry's vault (ownership / shares / superuser-for-standard), not groups.
    """

    def setup_method(self):
        self.client = Client()
        self.owner = CustomUserFactory(username='sv_owner')
        self.shared = CustomUserFactory(username='sv_shared')
        self.stranger = CustomUserFactory(username='sv_stranger')
        self.admin = CustomUserFactory(username='sv_admin', is_superuser=True, is_staff=True)

        # A standard vault owned by `owner`, with one entry, VIEW-shared with `shared`.
        self.sv = Vault.objects.create(
            owner=self.owner, kind=Vault.KIND_STANDARD, name='Shared Team Vault'
        )
        VaultShare.objects.create(
            vault=self.sv, shared_with=self.shared, permission=Vault.PERMISSION_VIEW
        )
        self.std_entry = VaultEntryFactory(
            owner=self.owner, vault=self.sv, password='StdSecret!1'
        )
        # An entry in the owner's PRIVATE vault.
        self.priv_entry = VaultEntryFactory(
            owner=self.owner, vault=Vault.ensure_private_vault(self.owner),
            password='PrivSecret!1'
        )

    def _get(self, entry_id):
        return self.client.get(
            reverse('vault:ajax_get_vault_entry', kwargs={'entry_id': entry_id})
        )

    def test_owner_reads_standard_entry(self):
        self.client.force_login(self.owner)
        assert self._get(self.std_entry.id).status_code == 200

    def test_view_shared_user_reads_standard_entry(self):
        self.client.force_login(self.shared)
        r = self._get(self.std_entry.id)
        assert r.status_code == 200
        assert json.loads(r.content)['data']['password'] == 'StdSecret!1'

    def test_stranger_denied_standard_entry(self):
        self.client.force_login(self.stranger)
        assert self._get(self.std_entry.id).status_code == 403

    def test_superadmin_reads_standard_entry(self):
        self.client.force_login(self.admin)
        assert self._get(self.std_entry.id).status_code == 200

    def test_superadmin_denied_private_entry(self):
        """The core guarantee at the endpoint layer."""
        self.client.force_login(self.admin)
        r = self._get(self.priv_entry.id)
        assert r.status_code == 403
        assert 'PrivSecret!1' not in r.content.decode()


@pytest.mark.django_db
class TestVaultManagementEndpoints:
    """Phase C: create / list / share / unshare vaults + vault-scoped entry create."""

    def setup_method(self):
        self.client = Client()
        self.owner = CustomUserFactory(username='vm_owner')
        self.friend = CustomUserFactory(username='vm_friend')
        self.stranger = CustomUserFactory(username='vm_stranger')
        self.credential_type = CredentialTypeFactory()

    def _post(self, name, payload):
        return self.client.post(
            reverse(name) if '/' not in name else name,
            data=json.dumps(payload), content_type='application/json',
        )

    def test_any_user_can_create_vault(self):
        self.client.force_login(self.owner)
        r = self.client.post(reverse('vault:ajax_create_vault'),
                             data=json.dumps({'name': 'My Team Vault'}),
                             content_type='application/json')
        assert r.status_code == 200
        body = json.loads(r.content)
        assert body['success'] is True
        assert Vault.objects.filter(owner=self.owner, kind=Vault.KIND_STANDARD,
                                    name='My Team Vault').exists()

    def test_create_vault_name_too_short(self):
        self.client.force_login(self.owner)
        r = self.client.post(reverse('vault:ajax_create_vault'),
                             data=json.dumps({'name': 'ab'}),
                             content_type='application/json')
        assert r.status_code == 400

    def test_list_vaults_scopes_to_visible(self):
        self.client.force_login(self.owner)
        sv = Vault.objects.create(owner=self.owner, kind=Vault.KIND_STANDARD, name='Owned')
        # a vault owned by someone else, not shared -> must not appear
        Vault.objects.create(owner=self.stranger, kind=Vault.KIND_STANDARD, name='Hidden')
        r = self.client.get(reverse('vault:ajax_list_vaults'))
        names = {v['name'] for v in json.loads(r.content)['vaults']}
        assert 'Owned' in names
        assert 'Hidden' not in names
        assert 'Private' in names  # the owner's private vault

    def test_owner_can_share_and_friend_gains_access(self):
        self.client.force_login(self.owner)
        sv = Vault.objects.create(owner=self.owner, kind=Vault.KIND_STANDARD, name='Shared')
        r = self.client.post(
            reverse('vault:ajax_share_vault', kwargs={'vault_id': sv.id}),
            data=json.dumps({'username': 'vm_friend', 'permission': 'EDIT'}),
            content_type='application/json')
        assert r.status_code == 200
        assert VaultShare.objects.filter(vault=sv, shared_with=self.friend,
                                         permission='EDIT').exists()
        assert sv.can_edit(self.friend) is True

    def test_non_owner_cannot_share(self):
        sv = Vault.objects.create(owner=self.owner, kind=Vault.KIND_STANDARD, name='Shared')
        self.client.force_login(self.stranger)
        r = self.client.post(
            reverse('vault:ajax_share_vault', kwargs={'vault_id': sv.id}),
            data=json.dumps({'username': 'vm_friend', 'permission': 'VIEW'}),
            content_type='application/json')
        assert r.status_code == 403

    def test_cannot_share_private_vault(self):
        priv = Vault.ensure_private_vault(self.owner)
        self.client.force_login(self.owner)
        r = self.client.post(
            reverse('vault:ajax_share_vault', kwargs={'vault_id': priv.id}),
            data=json.dumps({'username': 'vm_friend', 'permission': 'VIEW'}),
            content_type='application/json')
        assert r.status_code == 400
        assert VaultShare.objects.filter(vault=priv).count() == 0

    def test_unshare(self):
        sv = Vault.objects.create(owner=self.owner, kind=Vault.KIND_STANDARD, name='Shared')
        VaultShare.objects.create(vault=sv, shared_with=self.friend, permission='VIEW')
        self.client.force_login(self.owner)
        r = self.client.post(
            reverse('vault:ajax_unshare_vault', kwargs={'vault_id': sv.id}),
            data=json.dumps({'user_id': self.friend.id}),
            content_type='application/json')
        assert r.status_code == 200
        assert not VaultShare.objects.filter(vault=sv, shared_with=self.friend).exists()

    def test_create_entry_into_edit_shared_vault(self):
        """A friend with EDIT can add an entry to the shared vault."""
        sv = Vault.objects.create(owner=self.owner, kind=Vault.KIND_STANDARD, name='Shared')
        VaultShare.objects.create(vault=sv, shared_with=self.friend, permission='EDIT')
        self.client.force_login(self.friend)
        r = self.client.post(
            reverse('vault:ajax_create_vault_entry'),
            data=json.dumps({'name': 'Shared Entry', 'username': 'u',
                             'password': 'password123', 'credential_type': self.credential_type.id,
                             'vault': sv.id}),
            content_type='application/json')
        assert r.status_code == 200, r.content
        entry = VaultEntry.objects.get(name='Shared Entry')
        assert entry.vault_id == sv.id

    def test_create_entry_into_vault_without_access_denied(self):
        sv = Vault.objects.create(owner=self.owner, kind=Vault.KIND_STANDARD, name='Private to owner')
        self.client.force_login(self.stranger)
        r = self.client.post(
            reverse('vault:ajax_create_vault_entry'),
            data=json.dumps({'name': 'Sneaky Entry', 'username': 'u',
                             'password': 'password123', 'credential_type': self.credential_type.id,
                             'vault': sv.id}),
            content_type='application/json')
        assert r.status_code == 403
        assert not VaultEntry.objects.filter(name='Sneaky Entry').exists()


@pytest.mark.django_db
class TestCollectionEndpoints:
    """Phase C2: collection create/share/membership endpoints + creation rules."""

    def setup_method(self):
        from .models import Department
        self.client = Client()
        self.dept = Department.objects.create(name='Engineering')
        self.manager = CustomUserFactory(username='c_mgr', org_role='MANAGER')
        self.standard = CustomUserFactory(username='c_std', org_role='STANDARD')
        self.member = CustomUserFactory(username='c_member', department=self.dept)
        self.credential_type = CredentialTypeFactory()

    def _jpost(self, url, payload):
        return self.client.post(url, data=json.dumps(payload), content_type='application/json')

    def test_anyone_can_create_team_collection(self):
        self.client.force_login(self.standard)
        r = self._jpost(reverse('vault:ajax_create_collection'),
                        {'name': 'My Squad', 'kind': 'TEAM', 'member_permission': 'VIEW'})
        assert r.status_code == 200, r.content
        assert Collection.objects.filter(name='My Squad', kind='TEAM').exists()

    def test_standard_user_cannot_create_department_collection(self):
        self.client.force_login(self.standard)
        r = self._jpost(reverse('vault:ajax_create_collection'),
                        {'name': 'Eng Dept', 'kind': 'DEPARTMENT',
                         'department_id': self.dept.id})
        assert r.status_code == 403
        assert not Collection.objects.filter(name='Eng Dept').exists()

    def test_manager_can_create_department_collection(self):
        self.client.force_login(self.manager)
        r = self._jpost(reverse('vault:ajax_create_collection'),
                        {'name': 'Eng Dept', 'kind': 'DEPARTMENT',
                         'department_id': self.dept.id, 'member_permission': 'EDIT'})
        assert r.status_code == 200, r.content
        assert Collection.objects.filter(name='Eng Dept', kind='DEPARTMENT').exists()

    def test_add_vault_to_collection_grants_member_access(self):
        # Manager owns a vault and a department collection; adding the vault
        # grants the department member access to it.
        self.client.force_login(self.manager)
        sv = Vault.objects.create(owner=self.manager, kind=Vault.KIND_STANDARD, name='Eng Secrets')
        coll = Collection.objects.create(name='Eng', kind='DEPARTMENT', department=self.dept,
                                         member_permission='VIEW', owner=self.manager)
        r = self._jpost(reverse('vault:ajax_add_vault_to_collection', kwargs={'collection_id': coll.id}),
                        {'vault_id': sv.id})
        assert r.status_code == 200, r.content
        # self.member is in Engineering -> now sees the vault.
        assert sv.permission_for(self.member) == Vault.PERMISSION_VIEW

    def test_add_vault_requires_edit_on_vault(self):
        # standard user is a TEAM member but has no edit rights on manager's vault.
        coll = Collection.objects.create(name='Squad', kind='TEAM', member_permission='VIEW',
                                         owner=self.standard)
        sv = Vault.objects.create(owner=self.manager, kind=Vault.KIND_STANDARD, name='Not yours')
        self.client.force_login(self.standard)
        r = self._jpost(reverse('vault:ajax_add_vault_to_collection', kwargs={'collection_id': coll.id}),
                        {'vault_id': sv.id})
        assert r.status_code == 403

    def test_team_membership_add_and_access(self):
        coll = Collection.objects.create(name='Squad', kind='TEAM', member_permission='EDIT',
                                         owner=self.standard)
        sv = Vault.objects.create(owner=self.standard, kind=Vault.KIND_STANDARD, name='Squad Vault')
        CollectionVault.objects.create(collection=coll, vault=sv)
        self.client.force_login(self.standard)
        r = self._jpost(reverse('vault:ajax_add_collection_member', kwargs={'collection_id': coll.id}),
                        {'username': 'c_member'})
        assert r.status_code == 200, r.content
        assert sv.permission_for(self.member) == Vault.PERMISSION_EDIT

    def test_create_department_only_by_superuser(self):
        self.client.force_login(self.manager)
        r = self._jpost(reverse('vault:ajax_create_department'), {'name': 'Finance'})
        assert r.status_code == 403
        su = CustomUserFactory(username='c_su', is_superuser=True)
        self.client.force_login(su)
        r = self._jpost(reverse('vault:ajax_create_department'), {'name': 'Finance'})
        assert r.status_code == 200


@pytest.mark.django_db
class TestCreateUserOrgAttributes:
    """create_user accepts the new user-type / org attributes (redesigned form)."""

    def setup_method(self):
        self.client = Client()
        self.admin = CustomUserFactory(username='cu_admin', is_superuser=True, is_staff=True)
        self.dept = Department.objects.create(name='Security')
        self.boss = CustomUserFactory(username='cu_boss')

    def _create(self, payload):
        self.client.force_login(self.admin)
        return self.client.post(reverse('vault:ajax_create_user'),
                                data=json.dumps(payload), content_type='application/json')

    def test_create_standard_user_with_org_attrs(self):
        r = self._create({
            'username': 'newbie', 'email': 'newbie@x.com', 'password': 'StrongPass!99',
            'is_active': True, 'is_superuser': False, 'is_staff': False,
            'org_role': 'MANAGER', 'department_id': self.dept.id, 'manager_id': self.boss.id,
        })
        assert r.status_code == 200, r.content
        u = CustomUser.objects.get(username='newbie')
        assert u.is_superuser is False
        assert u.org_role == 'MANAGER'
        assert u.department_id == self.dept.id
        assert u.manager_id == self.boss.id
        assert u.can_create_department_collection is True

    def test_create_super_admin(self):
        r = self._create({
            'username': 'root2', 'email': 'root2@x.com', 'password': 'StrongPass!99',
            'is_active': True, 'is_superuser': True, 'is_staff': True, 'org_role': 'STANDARD',
        })
        assert r.status_code == 200, r.content
        u = CustomUser.objects.get(username='root2')
        assert u.is_superuser is True and u.is_staff is True

    def test_invalid_org_role_ignored(self):
        r = self._create({
            'username': 'oddrole', 'email': 'odd@x.com', 'password': 'StrongPass!99',
            'org_role': 'WIZARD',
        })
        assert r.status_code == 200, r.content
        assert CustomUser.objects.get(username='oddrole').org_role == 'STANDARD'


@pytest.mark.django_db
class TestFollowupEndpoints:
    """update_collection, delete_department, update_user org attrs, manager_username."""

    def setup_method(self):
        self.client = Client()
        self.su = CustomUserFactory(username='fu_su', is_superuser=True, is_staff=True)
        self.owner = CustomUserFactory(username='fu_owner')
        self.other = CustomUserFactory(username='fu_other')
        self.dept = Department.objects.create(name='Ops')

    def _jpost(self, url, payload):
        return self.client.post(url, data=json.dumps(payload), content_type='application/json')

    def test_update_collection_rename_and_permission(self):
        coll = Collection.objects.create(name='Old', kind='TEAM', member_permission='VIEW', owner=self.owner)
        self.client.force_login(self.owner)
        r = self._jpost(reverse('vault:ajax_update_collection', kwargs={'collection_id': coll.id}),
                        {'name': 'New Name', 'member_permission': 'EDIT'})
        assert r.status_code == 200, r.content
        coll.refresh_from_db()
        assert coll.name == 'New Name' and coll.member_permission == 'EDIT'

    def test_update_collection_denied_for_non_owner(self):
        coll = Collection.objects.create(name='Old', kind='TEAM', owner=self.owner)
        self.client.force_login(self.other)
        r = self._jpost(reverse('vault:ajax_update_collection', kwargs={'collection_id': coll.id}),
                        {'name': 'Hijack'})
        assert r.status_code == 403

    def test_delete_department_detaches_members(self):
        self.other.department = self.dept
        self.other.save()
        self.client.force_login(self.su)
        r = self._jpost(reverse('vault:ajax_delete_department', kwargs={'dept_id': self.dept.id}), {})
        assert r.status_code == 200, r.content
        self.dept.refresh_from_db(); self.other.refresh_from_db()
        assert self.dept.is_deleted is True
        assert self.other.department_id is None

    def test_delete_department_requires_superuser(self):
        self.client.force_login(self.owner)
        r = self._jpost(reverse('vault:ajax_delete_department', kwargs={'dept_id': self.dept.id}), {})
        assert r.status_code == 403

    def test_update_user_persists_org_attrs_via_manager_username(self):
        target = CustomUserFactory(username='fu_target')
        self.client.force_login(self.su)
        r = self._jpost(reverse('vault:ajax_update_user', kwargs={'user_id': target.id}), {
            'org_role': 'DIRECTOR', 'department_id': self.dept.id,
            'manager_username': 'fu_owner',
        })
        assert r.status_code == 200, r.content
        target.refresh_from_db()
        assert target.org_role == 'DIRECTOR'
        assert target.department_id == self.dept.id
        assert target.manager_id == self.owner.id

    def test_update_user_cannot_be_own_manager(self):
        target = CustomUserFactory(username='fu_self')
        self.client.force_login(self.su)
        r = self._jpost(reverse('vault:ajax_update_user', kwargs={'user_id': target.id}),
                        {'manager_username': 'fu_self'})
        assert r.status_code == 200, r.content
        target.refresh_from_db()
        assert target.manager_id is None

    def test_create_user_with_manager_username(self):
        self.client.force_login(self.su)
        r = self._jpost(reverse('vault:ajax_create_user'), {
            'username': 'fu_new', 'email': 'fu_new@x.com', 'password': 'StrongPass!99',
            'manager_username': 'fu_owner', 'org_role': 'MANAGER',
        })
        assert r.status_code == 200, r.content
        u = CustomUser.objects.get(username='fu_new')
        assert u.manager_id == self.owner.id and u.org_role == 'MANAGER'


@pytest.mark.django_db
class TestCloudAdminsFilter:
    """Cloud Admins must list real admin-creation events, not ordinary users."""

    def setup_method(self):
        from .models import SystemAuditLog
        self.SystemAuditLog = SystemAuditLog
        self.client = Client()
        self.admin = CustomUserFactory(username='ca_admin', is_superuser=True, is_staff=True)

    def _get(self):
        self.client.force_login(self.admin)
        r = self.client.get(reverse('vault:ajax_cloud_admins'))
        return r, json.loads(r.content)

    def test_user_create_does_not_appear_as_admin(self):
        # An ordinary user-creation audit event (what create_user logs).
        self.SystemAuditLog.log(
            category='USER', action='USER_CREATE', user=self.admin,
            description='User carol created by admin', success=True,
        )
        r, body = self._get()
        assert r.status_code == 200
        names = [a.get('name', '') for a in body.get('accounts', [])]
        assert not any('admin_' in str(n) for n in names)
        assert body.get('total_admins', len(body.get('accounts', []))) == 0

    def test_real_admin_create_is_listed(self):
        self.SystemAuditLog.log(
            category='SECURITY', action='ADMIN_CREATE', user=self.admin,
            description='Created admin account: svc_admin@contoso.com',
            details={'platform': 'entra', 'user_principal_name': 'svc_admin@contoso.com'},
            success=True,
        )
        r, body = self._get()
        assert r.status_code == 200
        accounts = body.get('accounts', [])
        assert len(accounts) == 1
        assert 'svc_admin@contoso.com' in json.dumps(accounts)


@pytest.mark.django_db
class TestApiBrowserGate:
    """API Browser (DRF browsable API) is gated per-user; admins activate it."""

    def setup_method(self):
        self.client = Client()
        self.admin = CustomUserFactory(username='ab_admin', is_superuser=True, is_staff=True)
        self.plain = CustomUserFactory(username='ab_plain')          # not enabled
        self.granted = CustomUserFactory(username='ab_granted', api_browser_enabled=True)

    def test_can_use_api_browser_property(self):
        assert self.admin.can_use_api_browser is True       # superuser always
        assert self.granted.can_use_api_browser is True     # flag on
        assert self.plain.can_use_api_browser is False

    def _browse(self, user):
        self.client.force_login(user)
        return self.client.get('/api/', HTTP_ACCEPT='text/html')

    def test_non_enabled_user_denied_browsable_api(self):
        r = self._browse(self.plain)
        assert b'API Browser not enabled' in r.content

    def test_admin_gets_browsable_api(self):
        r = self._browse(self.admin)
        assert b'API Browser not enabled' not in r.content

    def test_granted_user_gets_browsable_api(self):
        r = self._browse(self.granted)
        assert b'API Browser not enabled' not in r.content

    def test_json_api_unaffected_by_flag(self):
        # A user with a vault group but WITHOUT the browser flag still gets JSON:
        # the flag only gates the browsable HTML, not programmatic access.
        from rest_framework.test import APIClient
        from rest_framework_simplejwt.tokens import RefreshToken
        grp = Group.objects.create(name='Vault Viewer')
        self.plain.groups.add(grp)
        assert self.plain.api_browser_enabled is False
        c = APIClient()
        c.credentials(HTTP_AUTHORIZATION=f'Bearer {RefreshToken.for_user(self.plain).access_token}')
        r = c.get('/api/vault-entries/')
        assert r.status_code == 200  # JSON works despite the browser flag being off

    def test_admin_can_grant_and_revoke_via_update_user(self):
        self.client.force_login(self.admin)
        url = reverse('vault:ajax_update_user', kwargs={'user_id': self.plain.id})
        self.client.post(url, data=json.dumps({'api_browser_enabled': True, 'email': self.plain.email, 'is_active': True}),
                         content_type='application/json')
        self.plain.refresh_from_db(); assert self.plain.api_browser_enabled is True
        self.client.post(url, data=json.dumps({'api_browser_enabled': False, 'email': self.plain.email, 'is_active': True}),
                         content_type='application/json')
        self.plain.refresh_from_db(); assert self.plain.api_browser_enabled is False
