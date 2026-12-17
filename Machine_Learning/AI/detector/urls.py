from django.contrib.auth import views as auth_views
from django.urls import path

from . import views

app_name = "detector"

urlpatterns = [
    path("", views.home, name="home"),
    path("register/", views.register, name="register"),
    path("login/", auth_views.LoginView.as_view(template_name="detector/login.html"), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("analyze/sms/", views.analyze, {"detection_type": "sms"}, name="sms"),
    path("analyze/call/", views.analyze, {"detection_type": "call"}, name="call"),
    path("analyze/url/", views.analyze, {"detection_type": "url"}, name="url"),
]