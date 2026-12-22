FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY navireader navireader
COPY donnees donnees
# /data appartient à l'utilisateur du service : le volume en hérite à sa création.
RUN useradd -r -u 10001 navireader && install -d -o navireader -m 700 /data
USER navireader
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-m", "navireader.app"]
