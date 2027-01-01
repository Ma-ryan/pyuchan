from django.urls import path
from . import api, views

app_name = 'board'

urlpatterns = [
    # Root route & Frames layout
    path('', views.root_index, name='root'),
    path('frames/', views.frames_view, name='frames'),
    path('frames/nav/', views.frames_nav, name='frames_nav'),

    # Read-only JSON API
    path('boards.json', api.api_boards, name='api_boards'),
    path('<slug:uri>/catalog.json', api.api_catalog, name='api_catalog'),
    path('<slug:uri>/threads.json', api.api_threads, name='api_threads'),
    path('<slug:uri>/<int:page>.json', api.api_page, name='api_page'),
    path('<slug:uri>/res/<int:thread_id>.json', api.api_thread, name='api_thread'),
    path('<slug:uri>/archive.json', api.api_archive, name='api_archive'),

    # Overboard & RSS feeds
    path('overboard/', views.overboard, name='overboard'),
    path('overboard/<int:page>/', views.overboard, name='overboard_paginated'),
    path('rss.xml', views.site_rss_feed, name='site_rss'),

    # Staff poster dossier (keyed by privacy-preserving ip_hash)
    path('mod/poster/<str:ip_hash>/', views.mod_poster_dossier, name='mod_poster_dossier'),
    path('mod/poster/<str:ip_hash>/note/delete/<int:note_id>/', views.mod_delete_poster_note, name='mod_delete_poster_note'),

    # Utility endpoints
    path('prefs/', views.set_preferences, name='set_prefs'),
    path('captcha/', views.captcha_image, name='captcha_image'),
    path('bans/', views.public_bans, name='public_bans'),
    path('appeal/<int:ban_id>/', views.submit_ban_appeal, name='submit_ban_appeal'),

    # Board views
    path('<slug:uri>/', views.board_index, name='index'),
    path('<slug:uri>/<int:page>/', views.board_index, name='index_paginated'),
    path('<slug:uri>/catalog/', views.catalog, name='catalog'),
    path('<slug:uri>/archive/', views.archive_view, name='archive'),
    path('<slug:uri>/search/', views.board_search, name='search'),
    path('<slug:uri>/rules/', views.board_rules, name='rules'),
    path('<slug:uri>/rss.xml', views.board_rss_feed, name='board_rss'),
    path('<slug:uri>/res/<int:thread_id>/', views.thread_detail, name='thread'),
    path('<slug:uri>/res/<int:thread_id>/updates/', views.thread_updates, name='thread_updates'),

    # Post deletion, reporting, and no-JS post actions
    path('<slug:uri>/post/<int:post_id>/actions/', views.post_actions, name='post_actions'),
    path('<slug:uri>/delete/', views.delete_post_view, name='delete_post'),
    path('<slug:uri>/report/', views.report_post, name='report_post'),

    # Staff moderation actions
    path('<slug:uri>/mod/delete/', views.mod_delete_post, name='mod_delete'),
    path('<slug:uri>/mod/spoiler/', views.mod_spoiler_post, name='mod_spoiler'),
    path('<slug:uri>/mod/purge/', views.mod_purge_poster, name='mod_purge_poster'),
    path('<slug:uri>/mod/ban/', views.mod_ban_user, name='mod_ban'),
    path('<slug:uri>/mod/notice/', views.mod_notice_post, name='mod_notice'),
    path('<slug:uri>/mod/thread/<int:thread_id>/move/', views.mod_move_thread, name='mod_move_thread'),
    path('<slug:uri>/mod/thread/<int:thread_id>/<str:action>/', views.mod_toggle_thread, name='mod_toggle_thread'),
]
