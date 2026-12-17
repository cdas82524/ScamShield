from django.conf import settings
from django.db import models


class UserProfile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Profile for {self.user.username}"


class DetectionHistory(models.Model):
    class Label(models.IntegerChoices):
        GENUINE = 0, "Safe / Likely Genuine"
        SUSPICIOUS = 1, "Suspicious"
        SCAM = 2, "Potential Scam"

    class DetectionType(models.TextChoices):
        SMS = "sms", "UPI SMS"
        CALL = "call", "Call transcript"
        URL = "url", "URL"

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    submitted_text = models.TextField(blank=True, default="")
    detection_type = models.CharField(max_length=12, choices=DetectionType.choices)
    predicted_label = models.PositiveSmallIntegerField(choices=Label.choices)
    risk_score = models.PositiveSmallIntegerField()
    language = models.CharField(max_length=24, default="Unknown")
    scam_category = models.CharField(max_length=80, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.get_detection_type_display()} analysis ({self.get_predicted_label_display()})"


class ModelMetrics(models.Model):
    model_name = models.CharField(max_length=80, unique=True)
    precision = models.FloatField()
    recall = models.FloatField()
    f1_score = models.FloatField()
    accuracy = models.FloatField()
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.model_name


class ScamDatasetRecord(models.Model):
    message_id = models.PositiveIntegerField(unique=True)
    message_text = models.TextField()
    language = models.CharField(max_length=24)
    scam_category = models.CharField(max_length=80)
    label = models.PositiveSmallIntegerField(choices=DetectionHistory.Label.choices)

    class Meta:
        ordering = ["message_id"]

    def __str__(self):
        return f"Dataset record {self.message_id} ({self.get_label_display()})"