FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --uid 10001 guard
USER guard
WORKDIR /work
ENTRYPOINT ["composeguard"]
CMD ["check", "/work"]
