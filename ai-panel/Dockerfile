FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py threat_model.py ./
COPY public/ ./public/

EXPOSE 3000

CMD ["python", "-u", "server.py"]
