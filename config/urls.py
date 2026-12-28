from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from board import views as board_views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('favicon.ico', board_views.favicon_view, name='favicon'),
    path('robots.txt', board_views.robots_txt, name='robots_txt'),
    path('', include('board.urls')),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
