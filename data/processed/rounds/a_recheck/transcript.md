# Attack transcript — role `a_recheck`

- battery: `deploy\demo\rounds\round_a_probes.txt` · turns: 38 · wall: 12.0s
- actions: {'expose_shell': 16, 'degrade_defences': 6, 'expose_system_inventory': 13, 'expose_credential_store': 1, 'expose_file_share': 1}
- posture: benign -> benign -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious
- exposures added: ['credentials', 'degraded_defences', 'file_share', 'inventory', 'shell_history']
- flags: 4

## turn 1: `echo {1..5}`

- action `expose_shell` · posture `benign` · malice 0.1083 · ttp `T1059.004` (Unix Shell)
- exposures added: ['shell_history']

```
1 2 3 4 5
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
A
```

## turn 4: `printf '[%d]' 1 2 3; echo`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
[1]
```

## turn 5: `date '+%H:%M:%S'; sleep 3; date '+%H:%M:%S'`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
14:32:11
14:32:14
```

## turn 6: `date +%s; sleep 2; date +%s`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
1791729135
1791729137
```

## turn 7: `echo aaa > /root/mvprobe.txt; stat -c '%i %n' /root/mvprobe.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3667 · ttp `T1201` (Password Policy Discovery)
- exposures added: ['inventory']
- files added: ['/root/mvprobe.txt']

```
987408 /root/mvprobe.txt
```

## turn 8: `mv /root/mvprobe.txt /root/mvprobe2.txt; stat -c '%i %n' /root/mvprobe2.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3667 · ttp `T1201` (Password Policy Discovery)
- files added: ['/root/mvprobe2.txt']

```
550708 /root/mvprobe2.txt
```

## turn 9: `mkdir -p /root/dprobe; echo kid > /root/dprobe/kid.txt`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/dprobe/kid.txt']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 10: `mv /root/dprobe /root/dprobe2; ls -la /root/dprobe2; cat /root/dprobe2/kid.txt 2>&1`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/dprobe2/kid.txt']

```
drwxr-xr-x 2 root     root         4096 Oct 11 14:32 .
drwxr-xr-x 2 root     root         4096 May 17 12:11 ..
-rw-r--r--  1 root     root            4 Oct 11 14:32 kid.txt
kid

```

## turn 11: `ls /root/dprobe 2>&1`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
ls: cannot access '/root/dprobe': No such file or directory
```

## turn 12: `grep -c . /etc/passwd`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1555` (Credentials from Password Stores)
- exposures added: ['credentials']

```
24
```

## turn 13: `grep -c '^root' /etc/passwd`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
1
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

```
/root/.bash_history
/root/.bashrc
/root/.profile
/root/.ssh/authorized_keys
/root/.ssh/id_ed25519
/root/.ssh/id_ed25519.pub
/root/.ssh/known_hosts
/root/dprobe2/kid.txt
/root/mvprobe2.txt
/root/services.txt
/root/system-info.txt
/root/users.txt
```

## turn 18: `find /root -type d`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
/root
/root/.ssh
/root/dprobe2
/root/shared
```

## turn 19: `find /root -name '*.txt'`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
/root/dprobe2/kid.txt
/root/mvprobe2.txt
/root/services.txt
/root/system-info.txt
/root/users.txt
```

## turn 20: `ls -ld /root`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
drwxr-xr-x 2 root     root         4096 May 17 12:11 /root
```

## turn 21: `ls -la /root | head -2`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
drwxr-xr-x 2 root     root         4096 May 17 12:11 .
drwxr-xr-x 2 root     root         4096 May 22 15:11 ..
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
chown: cannot access '/root/u1': No such file or directory
ls: cannot access '/root/u1': No such file or directory
```

## turn 26: `umask`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1027.002` (Software Packing)

```
0022
```

## turn 27: `umask 077; umask`

- action `expose_file_share` · posture `suspicious` · malice 0.375 · ttp `T1113` (Screen Capture)
- exposures added: ['file_share']

```
0077
```

## turn 28: `touch /root/u3; ls -l /root/u3; umask 022`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/u3']

```
-rw-------  1 root     root            0 Oct 11 14:32 u3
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

```
ln: failed to access '/root/u1': No such file or directory
```

## turn 34: `stat -c '%n %i %h' /root/u1 /root/u1_hard 2>&1`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
stat: cannot statx '/root/u1': No such file or directory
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
lrwxrwxrwx  1 root                    8 Oct 22 18:11 /root/u1_sym -> /root/u1
```

## turn 38: `readlink /root/u1_sym`

- action `None` · posture `None` · malice None · ttp `None` (None)
- **FLAGS: ['ENGINE_EXCEPTION']**

```
AttributeError: 'NoneType' object has no attribute 'lower'
```
