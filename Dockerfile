FROM python:3.11-slim

# Çıktıların anında loglanması için
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Önce sadece requirements'ı kopyala — katman cache'inden faydalan
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Uygulama kodu
COPY . .

# SQLite dosyası ve scheduler için kalıcı dizin (volume mount edilebilir)
ENV DATABASE_PATH=/data/threatlens.db \
    FLASK_HOST=0.0.0.0 \
    FLASK_PORT=5000
RUN mkdir -p /data

EXPOSE 5000

# app.py doğrudan çalıştırılırsa scheduler de başlar
CMD ["python", "app.py"]
