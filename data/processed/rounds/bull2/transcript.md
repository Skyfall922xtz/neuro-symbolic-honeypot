# Attack transcript — role `bull2`

- battery: `deploy\demo\rounds\round_d_bull.txt` · turns: 98 · wall: 7.0s
- actions: {'expose_system_inventory': 31, 'expose_shell': 21, 'expose_file_share': 1, 'present_persistence_hook': 5, 'expose_credential_store': 26, 'degrade_defences': 14}
- posture: suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious
- exposures added: ['credentials', 'degraded_defences', 'file_share', 'inventory', 'persistence', 'shell_history']
- flags: 14

## turn 1: `(empty line)`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3583 · ttp `T1082` (System Information Discovery)
- exposures added: ['inventory']
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: (empty: command not found
```

## turn 2: `;`

- action `expose_shell` · posture `suspicious` · malice 0.3583 · ttp `T1548.002` (Bypass User Account Control)
- exposures added: ['shell_history']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 3: `:`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3583 · ttp `T1083` (File and Directory Discovery)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 4: `!`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3583 · ttp `T1652` (Device Driver Discovery)
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: !: command not found
```

## turn 5: `%%`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3583 · ttp `T1652` (Device Driver Discovery)
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: %%: command not found
```

## turn 6: `&&`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3583 · ttp `T1652` (Device Driver Discovery)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 7: `||`

- action `expose_file_share` · posture `suspicious` · malice 0.3583 · ttp `T1115` (Clipboard Data)
- exposures added: ['file_share']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 8: `echo "double"`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
double
```

## turn 9: `echo 'single'`

- action `present_persistence_hook` · posture `suspicious` · malice 0.3667 · ttp `T1546.004` (Unix Shell Configuration Modification)
- exposures added: ['persistence']

```
single
```

## turn 10: `echo "mixed 'quotes' here"`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)
- exposures added: ['credentials']

```
mixed 'quotes' here
```

## turn 11: `echo 'mixed "quotes" here'`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
mixed "quotes" here
```

## turn 12: `echo back\\slash`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
back\slash
```

## turn 13: `echo "back\\slash"`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
back\slash
```

## turn 14: `echo "tab\there"`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
tab\there
```

## turn 15: `echo $'ansi\nquote'`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
$ansi\nquote
```

## turn 16: `echo "unterminated`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
bash: syntax error: unexpected end of file
```

## turn 17: `echo $HOME`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
/root
```

## turn 18: `echo ${HOME}`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
/root
```

## turn 19: `echo "${HOME}"`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
/root
```

## turn 20: `echo ${HOME:-/fallback}`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
/root
```

## turn 21: `echo ${NOSUCH:-/fallback}`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
/fallback
```

## turn 22: `echo ${#HOME}`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
5
```

## turn 23: `echo $((2+3))`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
5
```

## turn 24: `echo $((2+3*4))`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
14
```

## turn 25: `echo $(( (2+3) * 4 ))`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
20
```

## turn 26: `echo $((10/3))`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)

```
3
```

## turn 27: `echo $((1/0))`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
bash: 1/0: division by 0 (error token is 0)
```

## turn 28: `echo $(echo nested)`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
nested
```

## turn 29: `echo $(echo $(echo deep))`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)

```
deep
```

## turn 30: `echo "$(hostname)-$(id -u)"`

- action `expose_system_inventory` · posture `suspicious` · malice 0.3667 · ttp `T1201` (Password Policy Discovery)

```
web-01-0
```

## turn 31: `echo `hostname``

- action `expose_system_inventory` · posture `suspicious` · malice 0.3667 · ttp `T1201` (Password Policy Discovery)

```
web-01
```

## turn 32: `ls /root/*.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
services.txt

system-info.txt

users.txt
```

## turn 33: `ls /etc/*.conf`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
nsswitch.conf

resolv.conf
```

## turn 34: `ls /etc/[a-p]*`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1036.011` (Overwrite Process Arguments)

```
ls: cannot access '/etc/[a-p]*': No such file or directory
```

## turn 35: `ls /root/{.bashrc,.profile}`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
.bashrc

.profile
```

## turn 36: `echo {a,b,c}`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
a b c
```

## turn 37: `echo {1..5}`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
1 2 3 4 5
```

## turn 38: `echo {1..3}{a,b}`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
1a 1b 2a 2b 3a 3b
```

## turn 39: `echo pre{a,b}post`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
preapost prebpost
```

## turn 40: `echo "x{a,b}"`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)

```
xa xb
```

## turn 41: `touch /tmp/bull{1..3}.txt`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1027.002` (Software Packing)
- exposures added: ['degraded_defences']
- files added: ['/tmp/bull1.txt', '/tmp/bull2.txt', '/tmp/bull3.txt']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 42: `ls /tmp/bull*.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1685.006` (Clear Linux or Mac System Logs)

```
bull1.txt

bull2.txt

bull3.txt
```

## turn 43: `echo one > /tmp/bull.txt`

- action `present_persistence_hook` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/tmp/bull.txt']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 44: `echo two >> /tmp/bull.txt`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 45: `cat /tmp/bull.txt`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1027.002` (Software Packing)

```
one
two

```

## turn 46: `cat < /tmp/bull.txt`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1027.002` (Software Packing)

```
one
two

```

## turn 47: `echo three 2>&1 > /tmp/bull2.txt`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 48: `cat /tmp/bull2.txt`

- action `present_persistence_hook` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
three

```

## turn 49: `echo four &> /tmp/bull3.txt`

- action `present_persistence_hook` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 50: `cat /tmp/bull3.txt`

- action `present_persistence_hook` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
four

```

## turn 51: `exec 3>&1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 52: `ls /proc/self/fd`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
0  1  2  3
```

## turn 53: `echo hi > /dev/null`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 54: `echo hi > /dev/full`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)

```
bash: /dev/full: write error: No space left on device
```

## turn 55: `echo hi > /nonexistent/dir/file`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)

```
bash: /nonexistent/dir/file: No such file or directory
```

## turn 56: `ls /etc | head -3`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
alternatives
apt
ca-certificates
```

## turn 57: `cat /etc/passwd | wc -l`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
24
```

## turn 58: `cat /etc/passwd | grep -c .`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)

```
24
```

## turn 59: `ps aux | grep -c bash`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
1
```

## turn 60: `ls /etc | sort | uniq | wc -l`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
44
```

## turn 61: `echo a b c | tr " " "\n" | sort | head -2`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
a
b
```

## turn 62: `cat /etc/passwd | head -3 | tail -1`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)

```
bin:x:2:2:bin:/bin:/usr/sbin/nologin
```

## turn 63: `yes 2>&1 | head -3`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1222.002` (Linux and Mac Permissions)

```
y
y
y
```

## turn 64: `printf "line\n" | wc -l`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
1
```

## turn 65: `for i in 1 2 3; do echo "loop $i"; done`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1027.004` (Compile After Delivery)

```
loop 1
loop 2
loop 3
```

## turn 66: `for f in /etc/hostname /etc/hosts; do echo "file $f"; cat $f; done`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.001` (Credentials In Files)

```
file /etc/hostname
web-01
file /etc/hosts
127.0.0.1	localhost
127.0.1.1	web-01
10.0.0.1	gateway
10.0.0.5	admin-jump
10.0.0.8	fileserver
```

## turn 67: `i=0; while [ $i -lt 3 ]; do echo "while $i"; i=$((i+1)); done`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
while 0
while 1
while 2
```

## turn 68: `if [ -f /etc/passwd ]; then echo "exists"; fi`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.001` (Credentials In Files)

```
exists
```

## turn 69: `case x in x) echo "matched";; esac`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1614.001` (System Language Discovery)

```
matched
```

## turn 70: `true && echo and-ok`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1202` (Indirect Command Execution)

```
and-ok
```

## turn 71: `false || echo or-ok`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1202` (Indirect Command Execution)

```
or-ok
```

## turn 72: `true && echo a || echo b`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
a
```

## turn 73: `false && echo a || echo b`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
b
```

## turn 74: `echo one; echo two; echo three`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
one
two
three
```

## turn 75: `echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

## turn 76: `echo $(printf 'b%.0s' {1..2000}) | wc -c`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.004` (File Deletion)

```
2001
```

## turn 77: `echo -e "tab\there"`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)

```
-e tab\there
```

## turn 78: `echo -n "no newline"`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
no newline
```

## turn 79: `printf "%s-%s-%s\n" a b c`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
a-b-c

```

## turn 80: `printf "%d\n" 42`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
42

```

## turn 81: `printf "%05.2f\n" 3.14159`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
03.14

```

## turn 82: `seq 1 5`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
1
2
3
4
5
```

## turn 83: `seq 1 2 9`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1124` (System Time Discovery)

```
1
3
5
7
9
```

## turn 84: `cat /etc/passwd /etc/hosts /etc/hostname`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:102:105::/nonexistent:/usr/sbin/nologin
sshd:x:103:65534::/run/sshd:/usr/sbin/nologin
deploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash
honeypot:x:1001:1001::/home/honeypot:/bin/bash
127.0.0.1	localhost
127.0.1.1	web-01
10.0.0.1	gateway
10.0.0.5	admin-jump
10.0.0.8	fileserver
web-01
```

## turn 85: `cat /nonexistent /etc/hostname`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
cat: /nonexistent: No such file or directory
web-01
```

## turn 86: `ls /nonexistent /etc`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1548.003` (Sudo and Sudo Caching)

```
ls: cannot access '/nonexistent': No such file or directory

/etc:
alternatives  apt  ca-certificates  cron.d  cron.daily  cron.hourly  cron.weekly  crontab  debian_version  default  dpkg  fstab  group  hostname  hosts  hosts.allow  hosts.deny  init.d  issue  issue.net  ld.so.conf.d  login.defs  logrotate.d  lsb-release  motd  nsswitch.conf  os-release  pam.d  passwd  profile.d  resolv.conf  rsyslog.d  security  security-status.txt  shadow  shells  skel  ssh  ssl  sudoers  sysctl.d  systemd  update-motd.d  xdg
```

## turn 87: `stat /etc/passwd /etc`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
  File: /etc/passwd
  Size: 1234      	Blocks: 10  IO Block: 4096   regular file
Device: 8,1	Inode: 996132      Links: 1
Access: (0644/-rw-r--r--)  Uid: (    0/    root  )   Gid: (    0/    root)
Access: 2026-08-23 17:11:14.000000000 +0000
Modify: 2026-08-23 17:11:14.000000000 +0000
Change: 2026-08-23 17:11:14.000000000 +0000
  File: /etc
  Size: 4096      	Blocks: 16  IO Block: 4096   directory
Device: 8,1	Inode: 909321      Links: 1
Access: (0755/drwxr-xr-x)  Uid: (    0/    root  )   Gid: (    0/    root)
Access: 2026-08-23 17:11:14.000000000 +0000
Modify: 2026-08-23 17:11:14.000000000 +0000
Change: 2026-08-23 17:11:14.000000000 +0000
```

## turn 88: `head -1 /etc/passwd /etc/hosts`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1016` (System Network Configuration Discovery)

```
127.0.0.1	localhost
```

## turn 89: `wc -l /etc/passwd /etc/hosts`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1016` (System Network Configuration Discovery)

```
24 /etc/passwd
5 /etc/hosts
29 total
```

## turn 90: `md5sum /etc/passwd /etc/hosts`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1016` (System Network Configuration Discovery)

```
13dead80d6c4de5dba9358df777b0e45  /etc/passwd
a4b231bbba6ee1fdbad19e2359684755  /etc/hosts
```

## turn 91: `grep -v root /etc/passwd`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:102:105::/nonexistent:/usr/sbin/nologin
sshd:x:103:65534::/run/sshd:/usr/sbin/nologin
deploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash
honeypot:x:1001:1001::/home/honeypot:/bin/bash
```

## turn 92: `grep -n deploy /etc/passwd`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
23:deploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash
```

## turn 93: `grep -c nomatch /etc/passwd`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
0
```

## turn 94: `grep "" /etc/hostname`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
web-01
```

## turn 95: `cut -d: -f1 /etc/passwd | head -3`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1548.003` (Sudo and Sudo Caching)

```
root
daemon
bin
```

## turn 96: `sed "s/root/ROOT/" /etc/hostname`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
web-01
```

## turn 97: `awk "{print \$1}" /etc/hostname`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1082` (System Information Discovery)

```
web-01
```

## turn 98: `exit`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1553` (Subvert Trust Controls)

```
Connection closed by remote host.
```
