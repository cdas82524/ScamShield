from django.contrib import admin

from .models import DetectionHistory, ModelMetrics, ScamDatasetRecord, UserProfile


@admin.register(DetectionHistory)
class DetectionHistoryAdmin(admin.ModelAdmin):
    list_display = ("detection_type", "predicted_label", "risk_score", "language", "scam_category", "created_at")
    list_filter = ("detection_type", "predicted_label", "created_at")
    search_fields = ("scam_category",)
    exclude = ("submitted_text", "user")
    readonly_fields = ("detection_type", "predicted_label", "risk_score", "language", "scam_category", "created_at")


admin.site.register(UserProfile)
admin.site.register(ModelMetrics)


@admin.register(ScamDatasetRecord)
class ScamDatasetRecordAdmin(admin.ModelAdmin):
    list_display = ("message_id", "language", "scam_category", "label")
    list_filter = ("language", "label", "scam_category")
    search_fields = ("message_text", "scam_category")