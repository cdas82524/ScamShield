# ScamShield AI

ScamShield AI is a Django and SQLite application for advisory checks of Indian UPI/SMS messages, manually entered call transcripts, and URLs. It recognizes English, Hindi, and Hinglish patterns. It never records calls and never opens submitted links.

The included messages are carefully curated **synthetic examples** for demonstrating the workflow. They do not represent real-world scam frequency or model performance in production. Results are risk assessments, not proof of fraud. A message without scam keywords is not automatically considered genuine; likely-genuine results require a recognizable transaction-notification context.

## Setup (Windows PowerShell)

From the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python manage.py migrate
python manage.py createsuperuser
```

If PowerShell blocks virtual-environment activation, use the Python executable at `.venv\Scripts\python.exe` directly for the commands below.

## Dataset and model

The CSV is `detector/data/messages.csv`. Its columns are `message_id`, `message_text`, `language`, `scam_category`, and `label` (`0` likely genuine, `1` suspicious, `2` potential scam). Add varied examples across all three labels and languages; do not treat these synthetic records as prevalence evidence.

Import or update CSV records in SQLite, then train and compare the models:

```powershell
python manage.py import_scam_dataset
python -m detector.ml.train_model
```

The import command updates rows with matching IDs and leaves other admin-managed records intact. Training reads the SQLite dataset records, uses a stratified holdout and 3-fold stratified cross-validation, and compares Multinomial Naive Bayes, Logistic Regression, Linear SVM, and Random Forest. TF-IDF word (1-2) and character (2-5) n-grams are fitted inside each pipeline, preventing vectorizer leakage across folds. The model is selected by training-fold CV macro-F1, then measured once on the holdout. Training writes `detector/ml/scam_model.pkl`, `detector/ml/tfidf_vectorizer.pkl`, and `detector/ml/training_report.json`, and stores measured metrics in SQLite. No probability or confidence score is displayed.

## Run

```powershell
python manage.py runserver
```

Open `http://127.0.0.1:8000/`. Register to use the personal dashboard. The Django admin is at `/admin/`; staff can manage users, anonymized detection records, dataset examples, and model metrics.

## Privacy and safety

- Signed-in analyses save derived result fields only by default. The submitted text is stored only when the explicit save-content checkbox is selected.
- Anonymous analyses are not persisted.
- Admin detection history omits usernames and submitted message text.
- Never enter an OTP, UPI PIN, password, full account number, or other secret.
- A UPI PIN authorizes sending money; it is not needed to receive money.
- URL checks inspect the supplied string only and perform no network requests.
- Call transcripts must be entered manually; there is no recording feature.

## Verify

```powershell
python manage.py check
python manage.py test detector
```