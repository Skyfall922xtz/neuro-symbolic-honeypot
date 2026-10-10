# Cowrie — the Task 4.2 static baseline

Cowrie is the reference "dumb" SSH honeypot and the baseline the project scope
names (§2 tech stack, Task 4.2 "static/dumb honeypot baseline"). This directory
holds the minimum config needed to run it for the comparison in Task 4.9.

## Why a config is needed at all

The published `cowrie/cowrie` image ships **no config file and no `userdb.txt`**,
and its default `auth_class` is `UserDB` with an empty database — which rejects
every login. The image is also built without a shell, so it cannot be repaired
with `docker exec`.

`userdb.txt` fixes the first problem. Cowrie's format is `username:unused:password`
with `*` as a wildcard and first-match-wins, so a single line is a catch-all:

```
*:x:*
```

Cowrie looks for the file in `/etc/cowrie/`, `./etc/`, or `./` — the working
directory inside the image is `/cowrie/cowrie-git`, so `./etc/` is where it goes.

## Run it

```bash
docker run -d --name gnsr-cowrie-baseline -p 2223:2222 cowrie/cowrie:latest

# then install the config (Git Bash needs MSYS_NO_PATHCONV to stop path mangling)
export MSYS_NO_PATHCONV=1
docker cp userdb.txt gnsr-cowrie-baseline:/cowrie/cowrie-git/etc/userdb.txt
docker cp cowrie.cfg  gnsr-cowrie-baseline:/cowrie/cowrie-git/etc/cowrie.cfg
docker restart gnsr-cowrie-baseline
```

Port 2223 on the host maps to Cowrie's 2222, keeping it clear of the GNSR
honeypot's own 2222.

## Capture the baseline

```bash
python scripts/51_cowrie_baseline.py
python scripts/52_verify_task_4_9.py     # gate 27/27
```

`--skip-cowrie` runs the GNSR side alone, which needs no container.

## What it is and is not

It **is** the honest comparison point: the same architecture class as the GNSR
`VirtualHost` (a fake shell over an emulated filesystem, no command execution),
from the most widely deployed implementation.

It is **not** a high-interaction honeypot. Cowrie never executes a submitted
command, so it captures no syscalls and no process lineage. Its honeyfs is a
static snapshot of a real Debian image, which is a genuine fidelity advantage
over the 11-file surface the GNSR `VirtualHost` fabricates.

The baseline is used only as a **controlled local lab fixture**. It is not
exposed to the internet.
