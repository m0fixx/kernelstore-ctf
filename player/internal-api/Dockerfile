FROM python:3.12-slim
WORKDIR /app
COPY server.py .
RUN useradd -r app
USER app
EXPOSE 9000
CMD ["python", "server.py"]
