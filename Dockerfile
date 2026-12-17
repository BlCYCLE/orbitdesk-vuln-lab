# Orbitdesk vulnerable lab: web (5000) only. 0.0.0.0 inside the container; compose publishes it on 127.0.0.1 only
FROM python:3.11-slim
COPY requirements.txt /requirements.txt
RUN pip install --no-cache-dir -r /requirements.txt \
 && useradd -m -s /bin/bash www
COPY app /app
RUN chown -R www:www /app
# ORIGIN is the address used from the host (base for OAuth redirect_uri and webhook URLs)
ENV HOST=0.0.0.0 PORT=5000 ORIGIN=http://127.0.0.1:8082
EXPOSE 5000
USER www
CMD ["python", "/app/app.py"]
