# Static Go binary: runs on python:slim, multi-arch resolved by buildx. Bump the tag deliberately.
FROM aquasec/trivy:0.77.0 AS trivy

# Static docker CLI only (no daemon): used for `docker exec` when the socket is opted in.
FROM docker:29-cli AS dockercli

FROM python:3.12-slim
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
