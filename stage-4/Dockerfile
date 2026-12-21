FROM python:3.12-slim
WORKDIR /app
COPY service.py validation.py storage.py versions.py dependencies.py planning.py timeline.py /app/
COPY dashboard.html dashboard.css dashboard.js /app/
RUN mkdir /data && chown 65532:65532 /data
USER 65532:65532
ENV PORT=8080 EXPOSURE_DB=/data/exposure.sqlite3 PYTHONUNBUFFERED=1
CMD ["python", "service.py"]
