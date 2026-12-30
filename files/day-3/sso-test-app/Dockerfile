# Recipe for the SSO test app box.
# Small Python base image (about 45 MB to download).
FROM python:3.12-slim

# Work inside the folder /app in the box.
WORKDIR /app

# 1) Install the Python helpers listed in requirements.txt.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 2) Copy our program in.
COPY app.py .

# The app listens on door 8000 inside the box.
EXPOSE 8000

# Start it with gunicorn: 1 worker + 4 threads = tiny RAM use.
# (1 worker on purpose: the app keeps logins in memory.)
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "4", "--access-logfile", "-", "app:app"]
