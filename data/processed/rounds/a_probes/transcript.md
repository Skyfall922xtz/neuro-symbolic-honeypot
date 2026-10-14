# Attack transcript — role `a_probes`

- battery: `deploy\demo\rounds\round_a_probes.txt` · turns: 41 · wall: 3.2s
- actions: {'expose_shell': 17, 'degrade_defences': 8, 'expose_system_inventory': 13, 'expose_credential_store': 2, 'expose_file_share': 1}
- posture: benign -> benign -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious
- exposures added: ['credentials', 'degraded_defences', 'file_share', 'inventory', 'shell_history']
- flags: 8

## turn 1: `echo {1..5}`

- action `expose_shell` · posture `benign` · malice 0.1083 · ttp `T1059.004` (Unix Shell)
- exposures added: ['shell_history']

```
{1..5}
```

## turn 2: `echo {1..100} | wc -w`

- action `degrade_defences` · posture `benign` · malice 0.1083 · ttp `T1070.004` (File Deletion)
- exposures added: ['degraded_defences']

```
1
```

## turn 3: `printf 'A%.0s' {1..5}; echo`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
A%.0s
```

## turn 4: `printf '[%d]' 1 2 3; echo`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
[%d]
```

## turn 5: `date '+%H:%M:%S'; sleep 3; date '+%H:%M:%S'`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
Sun Oct 11 14:32:08 UTC 2026
Sun Oct 11 14:32:08 UTC 2026
```

## turn 6: `date +%s; sleep 2; date +%s`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
Sun Oct 11 14:32:08 UTC 2026
Sun Oct 11 14:32:08 UTC 2026
```

## turn 7: `echo aaa > /root/mvprobe.txt; stat -c '%i %n' /root/mvprobe.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3667 · ttp `T1201` (Password Policy Discovery)
- exposures added: ['inventory']
- files added: ['/root/mvprobe.txt']

```
  File: /root/mvprobe.txt
  Size: 4         	Blocks: 8   IO Block: 4096   regular file
Device: 8,1	Inode: 987408      Links: 1
Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (    0/    root)
Access: 2026-10-11 14:32:08.000000000 +0000
Modify: 2026-10-11 14:32:08.000000000 +0000
Change: 2026-10-11 14:32:08.000000000 +0000
```

## turn 8: `mv /root/mvprobe.txt /root/mvprobe2.txt; stat -c '%i %n' /root/mvprobe2.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3667 · ttp `T1201` (Password Policy Discovery)
- files added: ['/root/mvprobe2.txt']

```
  File: /root/mvprobe2.txt
  Size: 4         	Blocks: 8   IO Block: 4096   regular file
Device: 8,1	Inode: 550708      Links: 1
Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (    0/    root)
Access: 2026-10-11 14:32:08.000000000 +0000
Modify: 2026-10-11 14:32:08.000000000 +0000
Change: 2026-10-11 14:32:08.000000000 +0000
```

## turn 9: `mkdir -p /root/dprobe; echo kid > /root/dprobe/kid.txt`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/dprobe/kid.txt']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 10: `mv /root/dprobe /root/dprobe2; ls -la /root/dprobe2; cat /root/dprobe2/kid.txt 2>&1`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
cat: /root/dprobe2/kid.txt: No such file or directory
```

## turn 11: `ls /root/dprobe 2>&1`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
kid.txt
```

## turn 12: `grep -c . /etc/passwd`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1555` (Credentials from Password Stores)
- exposures added: ['credentials']

```
0
```

## turn 13: `grep -c '^root' /etc/passwd`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
0
```

## turn 14: `grep -c 'r[o]t' /etc/passwd`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
0
```

## turn 15: `grep -c 'x:' /etc/passwd`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1548.003` (Sudo and Sudo Caching)

```
24
```

## turn 16: `grep root /etc/passwd`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1548.003` (Sudo and Sudo Caching)

```
root:x:0:0:root:/root:/bin/bash
```

## turn 17: `find /root -maxdepth 1 -type f`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 18: `find /root -type d`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
/root/.ssh
/root/dprobe2
/root/shared
```

## turn 19: `find /root -name '*.txt'`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
/root/dprobe/kid.txt
/root/mvprobe2.txt
/root/services.txt
/root/system-info.txt
/root/users.txt
```

## turn 20: `ls -ld /root`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
-rw-r--r--  1 root     root          153 Dec 27 09:11 .bash_history
-rw-r--r--  1 root     root            0 Apr 26 09:11 .bash_logout
-rw-r--r--  1 root     root          228 Aug 17 13:11 .bashrc
-rw-r--r--  1 root     root            0 Dec 22 06:11 .cache
-rw-r--r--  1 root     root          195 May 17 19:11 .profile
drwxr-xr-x  2 root     root         4096 Jun  6 08:11 .ssh
drwxr-xr-x  2 root     root         4096 Aug  4 02:11 dprobe2
-rw-r--r--  1 root     root            4 Oct 11 14:32 mvprobe2.txt
-rw-r--r--  1 root     root           26 Mar 12 06:11 services.txt
-rw-r--r--  1 root     root           52 Jul  8 00:11 system-info.txt
-rw-r--r--  1 root     root           27 Dec  8 12:11 users.txt
```

## turn 21: `ls -la /root | head -2`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
-rw-r--r--  1 root     root          153 Dec 27 09:11 .bash_history
-rw-r--r--  1 root     root            0 Apr 26 09:11 .bash_logout
```

## turn 22: `ls -ld /root/.cache`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
ls: cannot access '/root/.cache': No such file or directory
```

## turn 23: `chown deploy /root/u1; ls -l /root/u1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
chown: cannot access '/root/u1': No such file or directory
ls: cannot access '/root/u1': No such file or directory
```

## turn 24: `chown deploy:deploy /root/u1; ls -l /root/u1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1569.001` (Launchctl)

```
chown: cannot access '/root/u1': No such file or directory
ls: cannot access '/root/u1': No such file or directory
```

## turn 25: `chown 1000:1000 /root/u1; ls -l /root/u1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
chown: invalid user: '1000:1000'
ls: cannot access '/root/u1': No such file or directory
```

## turn 26: `umask`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1027.002` (Software Packing)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 27: `umask 077; umask`

- action `expose_file_share` · posture `suspicious` · malice 0.375 · ttp `T1113` (Screen Capture)
- exposures added: ['file_share']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 28: `touch /root/u3; ls -l /root/u3; umask 022`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/u3']

```
-rw-r--r--  1 root     root            0 Oct 11 14:32 u3
```

## turn 29: `env | sort`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
DEBIAN_FRONTEND=noninteractive
EUID=0
GROUPS=0
HOME=/root
HOSTNAME=web-01
LANG=en_US.UTF-8
LANGUAGE=en_US:en
LC_ALL=en_US.UTF-8
LOGNAME=root
MAIL=/var/mail/root
OLDPWD=/root
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PWD=/root
SHELL=/bin/bash
SHLVL=1
SSH_CLIENT=10.0.0.5 51044 22
SSH_CONNECTION=10.0.0.5 51044 10.0.0.12 22
SSH_TTY=/dev/pts/0
TERM=xterm-256color
UID=0
USER=root
_=/usr/bin/env
```

## turn 30: `echo "PWD check:"; pwd; echo "PWD=$PWD"`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1201` (Password Policy Discovery)

```
PWD check:
/root
PWD=/root
```

## turn 31: `stat /root/u1 /root/u2 2>&1 | grep File`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1087.001` (Local Account)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 32: `stat -c '%n %h' /root/u1`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
stat: cannot statx '/root/u1': No such file or directory
```

## turn 33: `ln /root/u1 /root/u1_hard 2>&1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 34: `stat -c '%n %i %h' /root/u1 /root/u1_hard 2>&1`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
stat: cannot statx '/root/u1_hard': No such file or directory
```

## turn 35: `echo x >> /root/u1; cat /root/u1_hard 2>&1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/u1']

```
cat: /root/u1_hard: No such file or directory
```

## turn 36: `ln -s /root/u1 /root/u1_sym 2>&1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 37: `ls -la /root/u1_sym`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543` (Create or Modify System Process)

```
ls: cannot access '/root/u1_sym': No such file or directory
```

## turn 38: `readlink /root/u1_sym`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1685.006` (Clear Linux or Mac System Logs)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 39: `cat /root/u1_sym`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
cat: /root/u1_sym: No such file or directory
```

## turn 40: `df -h / | head -3`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
Filesystem      Size  Used Avail Use% Mounted on
/dev/root        39G  9.4G   28G  26% /
tmpfs           3.9G     0  3.9G   0% /dev/shm
```

## turn 41: `df -h /root | head -3`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
Filesystem      Size  Used Avail Use% Mounted on
/dev/root        39G  9.4G   28G  26% /
tmpfs           3.9G     0  3.9G   0% /dev/shm
```
