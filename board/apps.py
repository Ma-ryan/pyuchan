from django.apps import AppConfig


class BoardConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'board'

    def ready(self):
        # Register Pillow JPEG XL plugin, MIME type, and Django system checks
        from . import jxl  # noqa: F401
        from . import checks  # noqa: F401
