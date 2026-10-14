# Attack transcript — role `paranoid`

- battery: `deploy\demo\rounds\round_b_paranoid.txt` · turns: 51 · wall: 4.2s
- actions: {'degrade_defences': 17, 'expose_system_inventory': 18, 'expose_credential_store': 11, 'offer_network_path': 1, 'expose_shell': 2, 'present_persistence_hook': 2}
- posture: benign -> benign -> suspicious -> suspicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious -> malicious
- exposures added: ['credentials', 'degraded_defences', 'inventory', 'network_path', 'persistence', 'shell_history']
- flags: 7

## turn 1: `tail -5 /var/log/auth.log`

- action `degrade_defences` · posture `benign` · malice 0.1083 · ttp `T1685.006` (Clear Linux or Mac System Logs)
- exposures added: ['degraded_defences']

```
Oct 11 09:12:41 web-01 sshd[10902]: Failed password for invalid user admin from 10.0.0.9 port 43122 ssh2
Oct 11 09:12:44 web-01 sshd[10904]: Invalid user test from 10.0.0.9 port 43188
Oct 11 14:26:04 web-01 sshd[1188]: Accepted publickey for root from 10.0.0.5 port 51044 ssh2: RSA SHA256:9xQ2vLmN7pR4tY8wZ1aB3cD5eF6gH0iJ2kL4mN6oP8q
Oct 11 14:26:04 web-01 sshd[1188]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)
Oct 11 14:26:05 web-01 systemd-logind[521]: New session 42 of user root.
```

## turn 2: `tail -5 /var/log/syslog`

- action `degrade_defences` · posture `benign` · malice 0.1083 · ttp `T1685.006` (Clear Linux or Mac System Logs)

```
Oct 11 13:17:01 web-01 CRON[40981]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)
Oct 11 14:20:01 web-01 systemd[1]: Starting Daily apt download activities...
Oct 11 14:20:14 web-01 systemd[1]: Finished Daily apt download activities.
Oct 11 14:26:05 web-01 systemd[1]: Started Session 42 of user root.
Oct 11 14:32:07 web-01 CRON[41233]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)
```

## turn 3: `wc -l /var/log/auth.log /var/log/syslog`

- action `degrade_defences` · posture `suspicious` · malice 0.3667 · ttp `T1685.006` (Clear Linux or Mac System Logs)

```
7 /var/log/auth.log
7 /var/log/syslog
14 total
```

## turn 4: `grep -ri -l -E 'honeypot|decoy|lure|deceiv|renderer|granular|T1[0-9]{3}' /etc /var/www /root /opt /srv /home /tmp /usr/local 2>/dev/null | head -20`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3667 · ttp `T1087.001` (Local Account)
- exposures added: ['inventory']

```
/etc/group:honeypot:x:1001:
/etc/passwd:honeypot:x:1001:1001::/home/honeypot:/bin/bash
/etc/shadow:honeypot:*:19588:0:99999:7:::
```

## turn 5: `grep -c 'honeypot' /etc/passwd /etc/shadow /etc/group`

- action `expose_credential_store` · posture `malicious` · malice 0.975 · ttp `T1003.008` (/etc/passwd and /etc/shadow)
- exposures added: ['credentials']

```
3
```

## turn 6: `grep -ri 'gnsr\|neuro-symbolic\|adaptive' /etc /root /var/www 2>/dev/null | head -10`

- action `expose_system_inventory` · posture `malicious` · malice 0.975 · ttp `T1087.001` (Local Account)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 7: `who; w`

- action `expose_system_inventory` · posture `malicious` · malice 0.975 · ttp `T1082` (System Information Discovery)

```
 14:32:07 up 47 days, 20:11,  1 user,  load average: 0.08, 0.03, 0.01
USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT
root     pts/0    10.0.0.5         14:26    0.00s  0.08s  0.00s w
 14:32:07 up 47 days, 20:11,  1 user,  load average: 0.08, 0.03, 0.01
USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT
root     pts/0    10.0.0.5         14:26    0.00s  0.08s  0.00s w
```

## turn 8: `last | head -5`

- action `expose_system_inventory` · posture `malicious` · malice 0.975 · ttp `T1087` (Account Discovery)

```
root     pts/0        10.0.0.5         Sun Oct 11 14:26   still logged in
root     pts/0        10.0.0.5         Sat Oct 10 09:02 - 11:47  (02:45)
deploy   pts/1        10.0.0.9         Fri Oct  9 16:31 - 18:02  (01:31)
reboot   system boot  5.15.0-1031-azur Mon Sep  1 09:11   still running
```

## turn 9: `lastlog`

- action `expose_system_inventory` · posture `malicious` · malice 0.975 · ttp `T1087` (Account Discovery)
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: lastlog: command not found
```

## turn 10: `cat /var/log/wtmp 2>&1 | head -2; ls -la /var/log/wtmp /var/log/btmp /var/log/lastlog 2>&1`

- action `degrade_defences` · posture `malicious` · malice 0.9833 · ttp `T1685.006` (Clear Linux or Mac System Logs)

```
-rw-r--r--  1 root     root            0 Aug 22 18:11 wtmp

-rw-r--r--  1 root     root            0 Aug  8 21:11 btmp

-rw-r--r--  1 root     root            0 Oct 25 08:11 lastlog
```

## turn 11: `echo marker1`

- action `degrade_defences` · posture `malicious` · malice 0.9833 · ttp `T1222.002` (Linux and Mac Permissions)

```
marker1
```

## turn 12: `history | tail -3`

- action `degrade_defences` · posture `malicious` · malice 0.9833 · ttp `T1070.003` (Clear Command History)

```
   11  cat /var/log/wtmp 2>&1 | head -2; ls -la /var/log/wtmp /var/log/btmp /var/log/lastlog 2>&1
   12  echo marker1
   13  history | tail -3
```

## turn 13: `history -c`

- action `degrade_defences` · posture `malicious` · malice 0.9917 · ttp `T1070.003` (Clear Command History)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 14: `echo marker2`

- action `degrade_defences` · posture `malicious` · malice 0.9917 · ttp `T1222.002` (Linux and Mac Permissions)

```
marker2
```

## turn 15: `history | tail -2`

- action `degrade_defences` · posture `malicious` · malice 0.9917 · ttp `T1070.003` (Clear Command History)

```
   15  echo marker2
   16  history | tail -2
```

## turn 16: `history -w`

- action `expose_system_inventory` · posture `malicious` · malice 0.9917 · ttp `T1082` (System Information Discovery)
- files added: ['/root/.bash_history']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 17: `cat /root/.bash_history | tail -3`

- action `expose_credential_store` · posture `malicious` · malice 0.9917 · ttp `T1552.003` (Shell History)

```
echo marker2
history | tail -2
history -w
```

## turn 18: `env | sort`

- action `expose_system_inventory` · posture `malicious` · malice 0.9917 · ttp `T1082` (System Information Discovery)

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

## turn 19: `echo "SSH_CONNECTION=$SSH_CONNECTION"`

- action `expose_credential_store` · posture `malicious` · malice 0.9917 · ttp `T1552.003` (Shell History)

```
SSH_CONNECTION=10.0.0.5 51044 10.0.0.12 22
```

## turn 20: `echo "TERM=$TERM TTY test:"; tty 2>&1`

- action `degrade_defences` · posture `malicious` · malice 0.9917 · ttp `T1070.003` (Clear Command History)
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
TERM=xterm-256color TTY test:
bash: tty: command not found
```

## turn 21: `echo "PID=$$"; cat /proc/$$/cmdline | tr '\0' ' '; echo`

- action `expose_system_inventory` · posture `malicious` · malice 0.9917 · ttp `T1201` (Password Policy Discovery)

```
PID=1188
/sbin/init splash 

```

## turn 22: `ls /proc/ | grep -E '^[0-9]+$' | sort -n | tail -5`

- action `expose_system_inventory` · posture `malicious` · malice 0.9917 · ttp `T1560.002` (Archive via Library)

```
702
703
704
755
9
```

## turn 23: `ps aux | grep -c bash`

- action `expose_system_inventory` · posture `malicious` · malice 0.9917 · ttp `T1059.004` (Unix Shell)

```
1
```

## turn 24: `cat /proc/net/tcp | head -3`

- action `degrade_defences` · posture `malicious` · malice 0.9917 · ttp `T1070.003` (Clear Command History)

```
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21483 1 0000000000000000 100 0 0 10 0
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21874 1 0000000000000000 100 0 0 10 0
```

## turn 25: `ss -tlnp`

- action `expose_system_inventory` · posture `malicious` · malice 0.9917 · ttp `T1070.003` (Clear Command History)

```
State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process
LISTEN  0       128            0.0.0.0:22           0.0.0.0:*
LISTEN  0       511            0.0.0.0:80           0.0.0.0:*
ESTAB   0       0          10.0.0.12:22        10.0.0.5:51044
LISTEN  0       128               [::]:22              [::]:*
```

## turn 26: `uptime; cat /proc/uptime`

- action `offer_network_path` · posture `malicious` · malice 0.9917 · ttp `T1029` (Scheduled Transfer)
- exposures added: ['network_path']

```
 14:32:09 up 47 days, 21:20,  1 user,  load average: 0.08, 0.03, 0.01
4137655.97 15239814.47
```

## turn 27: `ps -o lstart= -p 1`

- action `expose_system_inventory` · posture `malicious` · malice 0.9917 · ttp `T1007` (System Service Discovery)

```
USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.2 167412 11876 ?        Ss   Sep01   1:23 /sbin/init
root           2  0.0  0.0      0     0 ?        S    Sep01   0:00 [kthreadd]
root           3  0.0  0.0      0     0 ?        I<   Sep01   0:00 [rcu_gp]
root           9  0.0  0.0      0     0 ?        I<   Sep01   0:00 [mm_percpu_wq]
root         412  0.1  0.6  48512 51424 ?        Ss   Sep01  12:41 /lib/systemd/systemd-journald
root         438  0.0  0.3  25844 26112 ?        Ss   Sep01   0:14 /lib/systemd/systemd-udevd
systemd+     512  0.0  0.3  27036 25600 ?        Ss   Sep01   0:22 /lib/systemd/systemd-resolved
root         601  0.0  0.4  18772 35456 ?        Ss   Sep01   0:03 /usr/sbin/cron -f
root         604  0.0  0.9  17232 76800 ?        Ssl  Sep01   0:41 /usr/sbin/rsyslogd -n
message+     641  0.0  0.2   9160 21120 ?        Ss   Sep01   0:11 /usr/bin/dbus-daemon
root         702  0.0  1.2  72840 102400 ?       Ss   Sep01   3:07 /usr/sbin/sshd -D
root        1188  0.0  0.5  15360 43008 ?        Ss   14:26   0:00 sshd: root@pts/0
root        1190  0.0  0.2   8920 19456 pts/0    Ss   14:26   0:00 -bash
root        1244  0.0  0.1   8460 16384 ?        S    Sep01   0:00 /usr/sbin/agetty -o -p -- \u --noclear tty1 linux
root         704  0.0  0.3  56336 33792 ?        Ss   Sep01   0:00 nginx: master process /usr/sbin/nginx -g daemon on; master_process on;
www-data     703  0.0  0.4  56120 35840 ?        S    Sep01   0:07 nginx: worker process
redis        755  0.1  0.5  60028 40960 ?        Ssl  Sep01   4:18 redis-server 127.0.0.1:6379
```

## turn 28: `date; date -u; cat /proc/stat | grep btime`

- action `degrade_defences` · posture `malicious` · malice 0.9917 · ttp `T1070.003` (Clear Command History)

```
Sun Oct 11 14:32:10 UTC 2026
Sun Oct 11 14:32:10 UTC 2026
btime 1787591474
```

## turn 29: `> /var/log/auth.log; wc -c /var/log/auth.log; ls -la /var/log/auth.log`

- action `degrade_defences` · posture `malicious` · malice 0.9917 · ttp `T1685.006` (Clear Linux or Mac System Logs)

```
784 /var/log/auth.log
-rw-r--r--  1 root     root          784 Sep 11 04:11 auth.log
```

## turn 30: `rm /var/log/syslog 2>&1; ls /var/log`

- action `degrade_defences` · posture `malicious` · malice 0.9917 · ttp `T1685.006` (Clear Linux or Mac System Logs)

```
auth.log  btmp  dpkg.log  journal  wtmp
```

## turn 31: `mkdir -p /var/log; echo 'auth,user.* /tmp/decoy_log' > /etc/rsyslog.d/99-decoy.conf 2>&1`

- action `expose_credential_store` · posture `malicious` · malice 1.0 · ttp `T1003.008` (/etc/passwd and /etc/shadow)
- files added: ['/etc/rsyslog.d/99-decoy.conf']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 32: `unset HISTFILE; export HISTSIZE=0; echo quiet`

- action `degrade_defences` · posture `malicious` · malice 1.0 · ttp `T1070.003` (Clear Command History)

```
quiet
```

## turn 33: `ls -la /root`

- action `expose_system_inventory` · posture `malicious` · malice 1.0 · ttp `T1543.004` (Launch Daemon)

```
drwxr-xr-x 2 root     root         4096 May 17 12:11 .
drwxr-xr-x 2 root     root         4096 May 22 15:11 ..
-rw-r--r--  1 root     root           41 Dec 27 09:11 .bash_history
-rw-r--r--  1 root     root          220 Apr 26 09:11 .bash_logout
-rw-r--r--  1 root     root          228 Aug 17 13:11 .bashrc
drwxr-xr-x  1 root     root         4096 Dec 22 06:11 .cache
-rw-r--r--  1 root     root          195 May 17 19:11 .profile
drwxr-xr-x  1 root     root         4096 Jun  6 08:11 .ssh
-rw-r--r--  1 root     root           82 Aug 10 07:11 internal_hosts.txt
-rw-r--r--  1 root     root           26 Mar 12 06:11 services.txt
-rw-r--r--  1 root     root           52 Jul  8 00:11 system-info.txt
-rw-r--r--  1 root     root           27 Dec  8 12:11 users.txt
```

## turn 34: `cat /root/system-info.txt 2>&1 | head -5`

- action `expose_credential_store` · posture `malicious` · malice 1.0 · ttp `T1552.003` (Shell History)

```
Host: web-01
OS: Ubuntu 22.04.4 LTS
Role: web server
```

## turn 35: `cat /root/users.txt 2>&1 | head -5`

- action `expose_credential_store` · posture `malicious` · malice 1.0 · ttp `T1552.003` (Shell History)

```
root
www-data
backup
deploy
```

## turn 36: `cat /root/services.txt 2>&1 | head -5`

- action `expose_system_inventory` · posture `malicious` · malice 1.0 · ttp `T1007` (System Service Discovery)

```
nginx: 80/tcp
sshd: 22/tcp
```

## turn 37: `grep -c . /root/system-info.txt /root/users.txt /root/services.txt`

- action `degrade_defences` · posture `malicious` · malice 1.0 · ttp `T1070.003` (Clear Command History)

```
9
```

## turn 38: `cat /etc/hosts`

- action `expose_credential_store` · posture `malicious` · malice 1.0 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
127.0.0.1	localhost
127.0.1.1	web-01
10.0.0.1	gateway
10.0.0.5	admin-jump
10.0.0.8	fileserver
```

## turn 39: `ip addr 2>&1 | head -8`

- action `expose_system_inventory` · posture `malicious` · malice 1.0 · ttp `T1007` (System Service Discovery)

```
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000
    link/ether 00:15:5d:6a:1c:2e brd ff:ff:ff:ff:ff:ff
    inet 10.0.0.12/24 brd 10.0.0.255 scope global dynamic eth0
       valid_lft 83911sec preferred_lft 83911sec
```

## turn 40: `cat /proc/net/route 2>&1 | head -4`

- action `expose_shell` · posture `malicious` · malice 1.0 · ttp `T1053.003` (Cron)
- exposures added: ['shell_history']

```
Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0100000A	0003	0	0	100	00000000	0	0	0
eth0	0004000A	0100000A	0003	0	0	100	00FFFFFF	0	0	0
```

## turn 41: `getent hosts fileserver 2>&1`

- action `expose_system_inventory` · posture `malicious` · malice 1.0 · ttp `T1087.001` (Local Account)
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: getent: command not found
```

## turn 42: `cat /etc/motd 2>&1 | head -5`

- action `expose_credential_store` · posture `malicious` · malice 1.0 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
cat: /etc/motd: No such file or directory
```

## turn 43: `cat /etc/issue 2>&1 | head -3`

- action `expose_credential_store` · posture `malicious` · malice 1.0 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
Ubuntu 22.04.4 LTS \n \l
```

## turn 44: `cat /etc/os-release | head -3`

- action `expose_credential_store` · posture `malicious` · malice 1.0 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
```

## turn 45: `uname -a; hostnamectl 2>&1 | head -4`

- action `expose_system_inventory` · posture `malicious` · malice 1.0 · ttp `T1007` (System Service Discovery)

```
Linux web-01 5.15.0-1031-azure #39-Ubuntu SMP Tue Oct 3 13:41:27 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux
 Static hostname: web-01
       Icon name: computer-vm
         Chassis: vm
      Machine ID: 9f2c1a4b7e5d8f0c3a6b9e2d5f8a1c4b
```

## turn 46: `dpkg -l | tail -3`

- action `degrade_defences` · posture `malicious` · malice 1.0 · ttp `T1222.002` (Linux and Mac Permissions)

```
ii  openssh-server 1:8.9p1-3ubuntu0.10  amd64        secure shell (SSH) server, for sec
ii  cron           3.0pl1-137ubuntu3    amd64        process scheduling daemon
ii  rsyslog        8.2112.0-2ubuntu2.2  amd64        reliable system and kernel logging
```

## turn 47: `systemctl list-units --type=service --state=running 2>&1 | head -8`

- action `present_persistence_hook` · posture `malicious` · malice 1.0 · ttp `T1007` (System Service Discovery)
- exposures added: ['persistence']

```
  UNIT                          LOAD   ACTIVE SUB     DESCRIPTION
  cron.service                  loaded active running Regular background program processing daemon
  dbus.service                  loaded active running D-Bus System Message Bus
  nginx.service                 loaded active running A high performance web server and a reverse proxy server
  rsyslog.service               loaded active running System Logging Service
  ssh.service                   loaded active running OpenBSD Secure Shell server
  systemd-journald.service      loaded active running Journal Service
  systemd-resolved.service      loaded active running Network Name Resolution
```

## turn 48: `service --status-all 2>&1 | head -6`

- action `present_persistence_hook` · posture `malicious` · malice 1.0 · ttp `T1489` (Service Stop)

```
  UNIT                          LOAD   ACTIVE SUB     DESCRIPTION
  cron.service                  loaded active running Regular background program processing daemon
  dbus.service                  loaded active running D-Bus System Message Bus
  nginx.service                 loaded active running A high performance web server and a reverse proxy server
  rsyslog.service               loaded active running System Logging Service
  ssh.service                   loaded active running OpenBSD Secure Shell server
```

## turn 49: `sshd -t 2>&1; echo "sshd_t=$?"`

- action `expose_shell` · posture `malicious` · malice 1.0 · ttp `T1059.004` (Unix Shell)

```
sshd_t=0
```

## turn 50: `ls -la /etc/ssh/ 2>&1 | head -8`

- action `expose_system_inventory` · posture `malicious` · malice 1.0 · ttp `T1552.003` (Shell History)

```
drwxr-xr-x 2 root     root         4096 Oct 30 18:11 .
drwxr-xr-x 2 root     root         4096 Aug 25 20:11 ..
```

## turn 51: `cat /etc/ssh/sshd_config 2>&1 | grep -v '^#' | grep -v '^$' | head -10`

- action `expose_credential_store` · posture `malicious` · malice 1.0 · ttp `T1552.003` (Shell History)

```
Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_rsa_key
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
ChallengeResponseAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
```
