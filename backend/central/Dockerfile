FROM python:3.11-slim

WORKDIR /app
ENV PYTHONPATH=/app

COPY requirements.txt ./central/requirements.txt
RUN pip install --no-cache-dir -r central/requirements.txt

COPY . ./central/

EXPOSE 8443

CMD ["uvicorn", "central.main:app", "--host", "0.0.0.0", "--port", "8443"]