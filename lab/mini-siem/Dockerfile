# Mini SIEM + mock-llm share this image; compose picks the command.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY config.yaml /config/config.yaml
RUN useradd -m -u 10001 siem
USER siem
EXPOSE 5601 9200 55000 11434
HEALTHCHECK --interval=10s --timeout=3s --retries=6 \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('HEALTH_PORT','5601')+os.environ.get('HEALTH_PATH','/sim/health'),timeout=2)"
CMD ["python", "-m", "app.main"]
