FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home sluice \
    && mkdir /data && chown sluice /data
USER sluice
ENV SLUICE_DB=/data/sluice.db
EXPOSE 8700
HEALTHCHECK CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8700/healthz')"
ENTRYPOINT ["sluice"]
CMD ["serve", "/app/src/sluice/demo/support-desk.yaml", "--host", "0.0.0.0"]
