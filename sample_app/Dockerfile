# Educational Dockerfile fixture with intentional hardening gaps for static audit testing.
FROM python:latest

WORKDIR /app
ENV SECRET_KEY=container-baked-secret-value-12345

COPY . /app
USER root

EXPOSE 5000
CMD ["python", "app.py"]
