FROM python@sha256:d09d15e60962ca365d1cd544a48773bac9d33f2fb1b00f2aa0deec78ade7dc31 AS lab
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN mkdir /data /ipc && chown 10001:10001 /data /ipc
COPY --chmod=0644 lab.py console.py lab_socket.py ./
USER 10001:10001
CMD ["python","lab_socket.py"]
FROM lab AS deps
USER root
COPY requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt && pip check
FROM deps AS server
RUN mkdir /state && chown 10001:10001 /state
RUN apk add --no-cache android-tools-adb=35.0.2-r21
ENV USER=towerbridge HOME=/state/adb ADB_MDNS_AUTO_CONNECT=0
COPY --chmod=0644 android_tv.py tv_discovery.py ./
# Only include an independently built APK when explicitly supplied in the context.
RUN --mount=type=bind,source=.,target=/src \
    apkfile=/src/android/app/build/outputs/apk/debug/app-debug.apk && \
    if [ -f "$apkfile" ]; then cp "$apkfile" /app/diagnostics.apk; fi
RUN pip install --no-cache-dir --only-binary=:all: regex==2026.12.23
COPY --chmod=0644 device_policy.py activity.py transfers.py url_read.py remote_search.py sessions.py ledger.py host.py hostfiles.py vmcommon.py direct.py server.py terminal.py tasks.py bridge.py ./
USER 10001:10001
CMD ["python","server.py"]

FROM lab AS documents
USER root
RUN apk add --no-cache poppler-utils=25.12.0-r1 tesseract-ocr=5.5.2-r0 tesseract-ocr-data-deu=5.5.2-r0 tesseract-ocr-data-eng=5.5.2-r0 font-dejavu
ENV OMP_THREAD_LIMIT=1
COPY requirements-documents.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements-documents.txt && pip check
COPY --chmod=0644 documents.py docworker.py ./
USER 10001:10001
CMD ["python","docworker.py"]
