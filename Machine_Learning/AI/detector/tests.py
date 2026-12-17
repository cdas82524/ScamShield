from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from detector.ml.predict import analyze_text, analyze_url
from detector.models import DetectionHistory


class AnalyzerTests(TestCase):
    def test_context_free_text_is_not_labeled_genuine(self):
        result = analyze_text("A short note with no context or suspicious terms.")
        self.assertEqual(result["label"], 1)

    def test_hinglish_otp_request_is_potential_scam(self):
        result = analyze_text("Aapka account block ho jayega, OTP bata dijiye abhi.")
        self.assertEqual(result["label"], 2)
        self.assertIn("OTP theft", result["category"])

    def test_click_to_verify_message_is_suspicious(self):
        result = analyze_text("Your UPI payment has been received. Click here to verify your account.")
        self.assertGreaterEqual(result["label"], 1)
        self.assertIn("Click-to-verify phishing", result["category"])

    def test_devanagari_account_block_threat_is_detected(self):
        result = analyze_text("आपका बैंक खाता आज बंद हो जाएगा।")
        self.assertGreaterEqual(result["label"], 1)

    def test_payment_receipt_has_positive_genuine_context(self):
        result = analyze_text("UPI transaction successful. Rs 450 paid to Riya. UPI ref 284701926531.")
        self.assertIn(result["label"], (0, 1))

    def test_call_digital_arrest_language_is_high_risk(self):
        result = analyze_text("Police called about digital arrest; transfer money to a safe account now.", "call")
        self.assertEqual(result["label"], 2)

    def test_ip_address_url_is_flagged_without_network_access(self):
        result = analyze_url("http://127.0.0.1/login")
        self.assertIn("IP address", result["category"])
        self.assertGreaterEqual(result["label"], 1)


class DetectionViewTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="reader", password="A-secure-test-pass-71")

    def test_home_and_public_analysis_pages_render(self):
        self.assertEqual(self.client.get(reverse("detector:home")).status_code, 200)
        self.assertEqual(self.client.get(reverse("detector:sms")).status_code, 200)
        self.assertEqual(self.client.get(reverse("detector:call")).status_code, 200)
        self.assertEqual(self.client.get(reverse("detector:url")).status_code, 200)

    def test_anonymous_analysis_is_not_persisted(self):
        response = self.client.post(reverse("detector:sms"), {"text": "Aapka account block ho jayega, OTP bata dijiye."})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(DetectionHistory.objects.exists())

    def test_signed_in_analysis_saves_derived_data_by_default(self):
        self.client.force_login(self.user)
        text = "Aapka account block ho jayega, OTP bata dijiye."
        self.client.post(reverse("detector:sms"), {"text": text})
        record = DetectionHistory.objects.get(user=self.user)
        self.assertEqual(record.submitted_text, "")
        self.assertEqual(record.predicted_label, 2)

    def test_message_content_is_saved_only_after_explicit_opt_in(self):
        self.client.force_login(self.user)
        text = "Aapka account block ho jayega, OTP bata dijiye."
        self.client.post(reverse("detector:sms"), {"text": text, "save_content": "on"})
        self.assertEqual(DetectionHistory.objects.get(user=self.user).submitted_text, text)

    def test_dashboard_requires_login_and_renders_for_user(self):
        response = self.client.get(reverse("detector:dashboard"))
        self.assertEqual(response.status_code, 302)
        self.client.force_login(self.user)
        response = self.client.get(reverse("detector:dashboard"))
        self.assertEqual(response.status_code, 200)