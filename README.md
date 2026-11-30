---
title: LMS
sdk: docker
app_port: 7860
---
Simple LMS: admin uploads learning materials, students view, download and play them. Flask + SQLite.
Set ADMIN_EMAIL, ADMIN_PASSWORD and SECRET_KEY as environment variables.
Run locally: `pip install -r requirements.txt && python app.py`
Railway: deploy from GitHub (uses the Dockerfile), add a Volume mounted at /data, set the same env vars.
