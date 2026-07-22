FROM python:3.13-slim

# Sécurité : ne pas écrire de .pyc, sortie non bufferisée pour les logs
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Dépendances d'abord (cache de build)
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ /app/app/
COPY bin/ /app/bin/
COPY wsgi.py /app/wsgi.py

# Utilisateur non privilégié. L'uid 1000 correspond au propriétaire des volumes
# montés (data/, secrets/) : sans ça, l'application ne pourrait pas écrire sa base.
RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin npmm \
    && mkdir -p /app/data /app/secrets \
    && chown -R npmm:npmm /app/data /app/secrets
USER npmm

EXPOSE 5000

# 2 workers : suffisant pour un usage personnel. Attention, la limitation des
# tentatives de connexion est par worker (voir README).
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", \
     "--timeout", "60", "--access-logfile", "-", "--error-logfile", "-", \
     "wsgi:application"]
