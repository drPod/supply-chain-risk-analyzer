FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000

COPY requirements.txt jac.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY main.jac ./
COPY services ./services
COPY data ./data

EXPOSE 8000

CMD ["jac", "start", "main.jac", "-p", "8000", "--host", "0.0.0.0"]
