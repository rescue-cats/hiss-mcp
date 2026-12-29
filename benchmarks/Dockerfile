# syntax=docker/dockerfile:1.7

ARG HISS_IMAGE=hiss-mcp:latest
FROM ${HISS_IMAGE} AS hiss-bin

FROM python:3.12.9-slim AS runtime
WORKDIR /bench

# Install tiktoken with BuildKit pip cache for exact o200k_base / cl100k_base BPE counts
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --no-cache-dir tiktoken==0.9.0 && \
    groupadd --system --gid 10001 bench && \
    useradd --system --uid 10001 --gid bench --create-home --shell /usr/sbin/nologin bench

COPY --from=hiss-bin /usr/local/bin/hiss-mcp /usr/local/bin/hiss-mcp
COPY generate_corpus.py grader.py bench_deterministic.py ./

USER bench
ENTRYPOINT ["python3", "/bench/bench_deterministic.py"]
CMD ["--hiss-bin", "/usr/local/bin/hiss-mcp", "--repeats", "3"]
