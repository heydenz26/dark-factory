FROM python:3.12.8-slim-bookworm
WORKDIR /app
COPY server.py /app/server.py
COPY dashboard.html /app/dashboard.html
ENV PORT=8080 DATA_FILE=/data/exposure.json
VOLUME ["/data"]
EXPOSE 8080
CMD ["python3", "-u", "/app/server.py"]
