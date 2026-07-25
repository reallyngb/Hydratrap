FROM python:3.12-slim

# Design decision: single-stage build. This is a portfolio deployable,
# not a hyper-optimised production image — a multi-stage build would add
# complexity without a payoff at this size. gcc/libpq-dev are needed to
# build psycopg2-binary's transitive deps on some platforms.
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libpq-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --create-home hydratrap && chown -R hydratrap:hydratrap /app
USER hydratrap

EXPOSE 2222 2121 8080 8000

CMD ["python", "run.py"]
