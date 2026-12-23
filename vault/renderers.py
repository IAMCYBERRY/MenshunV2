"""Custom DRF renderers."""
from rest_framework.renderers import BrowsableAPIRenderer


class GatedBrowsableAPIRenderer(BrowsableAPIRenderer):
    """
    The DRF browsable API ("API Browser") is a privileged dev tool. Only Super
    Admins and users an admin has explicitly activated (`api_browser_enabled`)
    get the interactive HTML interface. Everyone else who requests it in a
    browser gets a short "not enabled" page instead.

    This gates only the *HTML* interface — programmatic JSON access is
    unaffected (it uses JSONRenderer and the usual DRF permissions), so API
    clients and integrations keep working regardless of this flag.
    """

    _DENIED_HTML = (
        "<!doctype html><html><head><title>API Browser</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;"
        "display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}"
        ".c{max-width:460px;padding:32px;text-align:center}a{color:#3b82f6}</style></head>"
        "<body><div class='c'><h2>API Browser not enabled</h2>"
        "<p>The interactive API browser is a restricted tool. Ask an administrator "
        "to enable API Browser access for your account.</p>"
        "<p><a href='/dashboard/'>Back to dashboard</a></p></div></body></html>"
    )

    def _user_allowed(self, renderer_context):
        if not renderer_context:
            return False
        request = renderer_context.get('request')
        user = getattr(request, 'user', None)
        return bool(user and user.is_authenticated and getattr(user, 'can_use_api_browser', False))

    def render(self, data, accepted_media_type=None, renderer_context=None):
        if not self._user_allowed(renderer_context):
            response = renderer_context.get('response') if renderer_context else None
            if response is not None:
                response['Content-Type'] = 'text/html; charset=utf-8'
            return self._DENIED_HTML
        return super().render(data, accepted_media_type, renderer_context)
