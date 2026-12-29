FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# The application runs as an unprivileged user. Ownership is set explicitly so that
# restrictive file modes in the build context cannot make the code unreadable.
# A new volume takes over the owner of the directory it is mounted on, so the backups can be written.
RUN useradd --system --no-create-home sentinel && mkdir /backups && chown sentinel:sentinel /backups
COPY --chown=sentinel:sentinel app ./app
USER sentinel

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
