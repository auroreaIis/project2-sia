---
title: LMS
sdk: docker
app_port: 7860
---
Simple LMS: admin uploads learning materials, students view, download and play them. Flask + SQLite.
Set ADMIN_EMAIL, ADMIN_PASSWORD and SECRET_KEY as environment variables.
Run locally: `pip install -r requirements.txt && python app.py`
Railway: deploy from GitHub (uses the Dockerfile), add a Volume mounted at /data, set the same env vars.

## Turn-ins and quizzes
When uploading or editing a material, **Student response** can be:
- **Nothing**: view / download only (as before)
- **Student can turn in**: students may attach any files and/or a note, or just turn in as is. Admin sees them in the **Submissions** tab.
- **Google Forms quiz**: paste the form link. Open the material, expand *Connect this quiz to Google Forms* and follow the steps (paste the generated Apps Script into the form). Scores arrive in the **Scores** tab.

The site must be reachable from the internet (e.g. on Render) for Google to deliver scores. Existing data is migrated automatically.
