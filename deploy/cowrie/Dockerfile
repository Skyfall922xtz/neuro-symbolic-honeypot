# GNSR + Cowrie — the adaptive shell inside the reference honeypot.
#
# Built from python:3.13-slim rather than FROM cowrie/cowrie, for a concrete
# reason: the published image ships no shell and no pip, so numpy (which the
# semantic arm needs) cannot be added to it. Building from source also makes the
# whole thing reproducible from a commit.
#
# Cowrie generates its own SSH host keys into var/lib/cowrie on first start, so
# none are baked in here.
FROM python:3.13-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends git build-essential libssl-dev libffi-dev \
 && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/cowrie/cowrie.git /cowrie/cowrie-git

# Cowrie refuses to start as root, and the published image runs as this user.
RUN useradd --create-home --shell /usr/sbin/nologin cowrie

RUN python3 -m venv /cowrie/cowrie-env \
 && /cowrie/cowrie-env/bin/pip install --no-cache-dir --upgrade pip setuptools wheel \
 && /cowrie/cowrie-env/bin/pip install --no-cache-dir numpy \
 && /cowrie/cowrie-env/bin/pip install --no-cache-dir -e /cowrie/cowrie-git

# The semantic arm talks to an embedding server. host.docker.internal is the host
# as seen from the container, so the container reuses the host's Ollama rather
# than needing its own. If it is unreachable the arm degrades to granular-only.
ENV GNSR_SRC=/gnsr/src \
    GNSR_PROCESSED_DIR=/gnsr/data/processed \
    PYTHONPATH=/cowrie/cowrie-git/src:/gnsr/src \
    OLLAMA_HOST=http://host.docker.internal:11434

WORKDIR /cowrie/cowrie-git

COPY src/gnsr /gnsr/src/gnsr
COPY data/processed /gnsr/data/processed
COPY deploy/cowrie/cowrie.cfg /cowrie/cowrie-git/etc/cowrie.cfg
COPY deploy/cowrie/userdb.txt /cowrie/cowrie-git/etc/userdb.txt
COPY deploy/cowrie/gnsr_entrypoint.py /gnsr/gnsr_entrypoint.py

# Cowrie writes its host keys and logs under var/lib/cowrie, and the backend
# reads the artifacts, so both trees must belong to the runtime user.
RUN chown -R cowrie:cowrie /cowrie /gnsr

USER cowrie

EXPOSE 2222
ENTRYPOINT ["/cowrie/cowrie-env/bin/python3"]
CMD ["/gnsr/gnsr_entrypoint.py"]
