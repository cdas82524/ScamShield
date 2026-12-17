import json
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.db.models import Count
from django.shortcuts import redirect, render
from django.utils import timezone

from .forms import AnalysisForm, RegistrationForm
from .ml.predict import analyze_text, analyze_url
from .models import DetectionHistory, ModelMetrics, UserProfile


def home(request):
    return render(request, "detector/home.html")


def register(request):
    form = RegistrationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        UserProfile.objects.get_or_create(user=user)
        login(request, user)
        messages.success(request, "Your account is ready.")
        return redirect("detector:dashboard")
    return render(request, "detector/register.html", {"form": form})


@login_required
def dashboard(request):
    records = DetectionHistory.objects.filter(user=request.user)
    counts = {label: records.filter(predicted_label=label).count() for label in range(3)}
    since = timezone.localdate() - timedelta(days=6)
    daily = records.filter(created_at__date__gte=since).extra(
        select={"day": "date(created_at)"}
    ).values("day").annotate(total=Count("id"))
    by_day = {row["day"]: row["total"] for row in daily}
    days = [(since + timedelta(days=index)).isoformat() for index in range(7)]
    categories = list(records.exclude(scam_category="").values("scam_category").annotate(total=Count("id")).order_by("-total")[:6])
    context = {
        "total_count": records.count(),
        "scam_count": counts[2],
        "suspicious_count": counts[1],
        "genuine_count": counts[0],
        "recent_records": records[:8],
        "chart_days": json.dumps(days),
        "chart_values": json.dumps([by_day.get(day, 0) for day in days]),
        "category_labels": json.dumps([row["scam_category"] for row in categories]),
        "category_values": json.dumps([row["total"] for row in categories]),
        "has_categories": bool(categories),
        "model_metrics": ModelMetrics.objects.all(),
    }
    return render(request, "detector/dashboard.html", context)


def analyze(request, detection_type):
    templates = {
        "sms": "detector/sms_detector.html",
        "call": "detector/call_detector.html",
        "url": "detector/url_detector.html",
    }
    if detection_type not in templates:
        return redirect("detector:home")
    form = AnalysisForm(request.POST or None, detection_type=detection_type)
    result = None
    if request.method == "POST" and form.is_valid():
        submitted = form.cleaned_data["text"]
        result = analyze_url(submitted) if detection_type == "url" else analyze_text(submitted, detection_type)
        if request.user.is_authenticated:
            DetectionHistory.objects.create(
                user=request.user,
                submitted_text=submitted if form.cleaned_data["save_content"] else "",
                detection_type=detection_type,
                predicted_label=result["label"],
                risk_score=result["risk_score"],
                language=result["language"],
                scam_category=result["category"],
            )
    return render(request, templates[detection_type], {"form": form, "result": result, "detection_type": detection_type})