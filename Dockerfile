FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd -m vigil
USER vigil
WORKDIR /home/vigil
# Generates the labelled demo month on first start, then serves the dashboard for it.
# To scan your own log instead: docker run -v /var/log:/logs:ro -p 8800:8800 vigil serve /logs/auth.log --host 0.0.0.0
EXPOSE 8800
ENTRYPOINT ["vigil"]
CMD ["demo", "--host", "0.0.0.0"]
