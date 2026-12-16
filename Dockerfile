FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends python3 openssh-server \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 65532 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin auditlab
WORKDIR /app
COPY audit /app/audit
COPY tests /app/tests
USER 65532:65532
CMD ["python3", "-m", "unittest", "discover", "-s", "tests", "-v"]
