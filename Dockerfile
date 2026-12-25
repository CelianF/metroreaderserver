# sqlcipher3 n'est livré qu'en source pour Python 3.13 : on le compile à part, sans
# embarquer le compilateur. -O1 garde la mémoire basse, la machine n'ayant pas de swap.
FROM python:3.13 AS roues
COPY requirements.txt .
RUN CFLAGS="-O1 -g0" pip wheel --no-cache-dir -w /roues -r requirements.txt

FROM python:3.13-slim
WORKDIR /app
COPY --from=roues /roues /tmp/roues
RUN pip install --no-cache-dir --no-index /tmp/roues/*.whl && rm -rf /tmp/roues
COPY navireader navireader
COPY donnees donnees
# Les tables de l'app, rangées pour le panneau : trop lourdes à relire dans les 160 Mo du conteneur.
RUN python -m navireader.catalogue
# /data appartient à l'utilisateur du service : le volume en hérite à sa création.
RUN useradd -r -u 10001 navireader && install -d -o navireader -m 700 /data
USER navireader
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-m", "navireader.app"]
