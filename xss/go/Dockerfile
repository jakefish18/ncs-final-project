FROM golang:1.24

RUN groupadd -r appgroup && useradd -r -g appgroup -m -s /bin/bash appuser

COPY ./src /app/src

WORKDIR /app/src

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
  CMD curl --fail http://localhost:8000/ || exit 1

RUN chown -R appuser:appgroup /app

USER appuser

CMD ["go", "run", "main.go"]
