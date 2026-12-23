FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY nhi ./nhi
RUN pip install --no-cache-dir ".[server]"
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["nhi", "serve", "--host", "0.0.0.0"]
