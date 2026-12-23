FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
ENV PORT=8080
# shell form so $PORT (set by the host) is expanded
CMD gunicorn --bind 0.0.0.0:$PORT app:app
