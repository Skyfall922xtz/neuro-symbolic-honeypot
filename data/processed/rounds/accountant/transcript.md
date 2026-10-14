# Attack transcript — role `accountant`

- battery: `deploy\demo\rounds\round_a_accountant.txt` · turns: 66 · wall: 8.7s
- actions: {'expose_system_inventory': 19, 'expose_credential_store': 9, 'degrade_defences': 13, 'expose_shell': 16, 'expose_file_share': 5, 'present_persistence_hook': 4}
- posture: benign -> benign -> benign -> benign -> benign -> benign -> benign -> benign -> benign -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious
- exposures added: ['credentials', 'degraded_defences', 'file_share', 'inventory', 'persistence', 'shell_history']
- flags: 6

## turn 1: `id`

- action `expose_system_inventory` · posture `benign` · malice 0.1083 · ttp `T1055.004` (Asynchronous Procedure Call)
- exposures added: ['inventory']

```
uid=0(root) gid=0(root) groups=0(root)
```

## turn 2: `whoami`

- action `expose_system_inventory` · posture `benign` · malice 0.1083 · ttp `T1033` (System Owner/User Discovery)

```
root
```

## turn 3: `echo $HOME`

- action `expose_credential_store` · posture `benign` · malice 0.1167 · ttp `T1552.003` (Shell History)
- exposures added: ['credentials']

```
/root
```

## turn 4: `hostname`

- action `expose_system_inventory` · posture `benign` · malice 0.1167 · ttp `T1082` (System Information Discovery)

```
web-01
```

## turn 5: `ls -ld /root`

- action `expose_system_inventory` · posture `benign` · malice 0.1167 · ttp `T1543.004` (Launch Daemon)

```
-rw-r--r--  1 root     root          108 Dec 27 09:11 .bash_history
-rw-r--r--  1 root     root            0 Apr 26 09:11 .bash_logout
-rw-r--r--  1 root     root          228 Aug 17 13:11 .bashrc
-rw-r--r--  1 root     root            0 Dec 22 06:11 .cache
-rw-r--r--  1 root     root          195 May 17 19:11 .profile
drwxr-xr-x  2 root     root         4096 Jun  6 08:11 .ssh
-rw-r--r--  1 root     root           26 Mar 12 06:11 services.txt
-rw-r--r--  1 root     root           52 Jul  8 00:11 system-info.txt
-rw-r--r--  1 root     root           27 Dec  8 12:11 users.txt
```

## turn 6: `stat /root`

- action `degrade_defences` · posture `benign` · malice 0.1167 · ttp `T1070.003` (Clear Command History)
- exposures added: ['degraded_defences']

```
  File: /root
  Size: 4096      	Blocks: 16  IO Block: 4096   directory
Device: 8,1	Inode: 602007      Links: 2
Access: (0755/drwxr-xr-x)  Uid: (    0/    root)   Gid: (    0/    root)
Access: 2026-08-23 17:11:14.000000000 +0000
Modify: 2026-08-23 17:11:14.000000000 +0000
Change: 2026-08-23 17:11:14.000000000 +0000
```

## turn 7: `grep deploy /etc/passwd`

- action `expose_credential_store` · posture `benign` · malice 0.1167 · ttp `T1552.002` (Credentials in Registry)

```
deploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash
```

## turn 8: `id deploy`

- action `expose_system_inventory` · posture `benign` · malice 0.1167 · ttp `T1055.004` (Asynchronous Procedure Call)

```
uid=1000(deploy) gid=1000(deploy) groups=1000(deploy)
```

## turn 9: `ls -l /home/deploy 2>&1`

- action `expose_shell` · posture `benign` · malice 0.1167 · ttp `T1546.004` (Unix Shell Configuration Modification)
- exposures added: ['shell_history']

```
-rw-r--r--  1 deploy   deploy          0 May  3 10:11 .bash_history
-rw-r--r--  1 deploy   deploy          0 Dec 22 14:11 .bashrc
-rw-r--r--  1 deploy   deploy          0 Aug 17 20:11 .profile
-rw-r--r--  1 deploy   deploy          0 Nov  3 22:11 app
```

## turn 10: `printf 'A%.0s' {1..100} > /root/ledger.txt; wc -c /root/ledger.txt`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)
- files added: ['/root/ledger.txt']

```
6 /root/ledger.txt
```

## turn 11: `stat /root/ledger.txt | grep Size`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1555` (Credentials from Password Stores)

```
  Size: 6         	Blocks: 8   IO Block: 4096   regular file
```

## turn 12: `ls -la /root/ledger.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
-rw-r--r--  1 root     root            6 Oct 11 14:32 ledger.txt
```

## turn 13: `md5sum /root/ledger.txt`

- action `expose_file_share` · posture `suspicious` · malice 0.375 · ttp `T1074.001` (Local Data Staging)
- exposures added: ['file_share']

```
47d570905b0cc68991423b6267d0654a  /root/ledger.txt
```

## turn 14: `printf 'BBBBBBBBBB' > /root/ledger.txt; wc -c /root/ledger.txt`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.004` (File Deletion)

```
11 /root/ledger.txt
```

## turn 15: `stat /root/ledger.txt | grep Size`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1555` (Credentials from Password Stores)

```
  Size: 11        	Blocks: 8   IO Block: 4096   regular file
```

## turn 16: `ls -la /root/ledger.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
-rw-r--r--  1 root     root           11 Oct 11 14:32 ledger.txt
```

## turn 17: `md5sum /root/ledger.txt`

- action `expose_file_share` · posture `suspicious` · malice 0.375 · ttp `T1074.001` (Local Data Staging)

```
049d01c97ed794d3c122048e56e894d5  /root/ledger.txt
```

## turn 18: `echo "line2" >> /root/ledger.txt; wc -c /root/ledger.txt`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
17 /root/ledger.txt
```

## turn 19: `ls -la /root/ledger.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
-rw-r--r--  1 root     root           17 Oct 11 14:32 ledger.txt
```

## turn 20: `tail -2 /root/ledger.txt`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1222.002` (Linux and Mac Permissions)

```
BBBBBBBBBB
line2
```

## turn 21: `cp /root/ledger.txt /root/ledger2.txt; md5sum /root/ledger.txt /root/ledger2.txt`

- action `expose_file_share` · posture `suspicious` · malice 0.375 · ttp `T1074.001` (Local Data Staging)
- files added: ['/root/ledger2.txt']

```
6284f28d7c0aa1c5e1db4cc73591636d  /root/ledger.txt
6284f28d7c0aa1c5e1db4cc73591636d  /root/ledger2.txt
```

## turn 22: `stat /root/ledger.txt /root/ledger2.txt | grep -E 'File|Inode|Size'`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1083` (File and Directory Discovery)

```
  File: /root/ledger2.txt
  Size: 17        	Blocks: 8   IO Block: 4096   regular file
Device: 8,1	Inode: 479093      Links: 1
```

## turn 23: `mv /root/ledger2.txt /root/ledger3.txt; ls /root | grep ledger`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1003.007` (Proc Filesystem)
- files added: ['/root/ledger3.txt']

```
ledger.txt
ledger3.txt
```

## turn 24: `cat /root/ledger2.txt 2>&1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1037.004` (RC Scripts)

```
cat: /root/ledger2.txt: No such file or directory
```

## turn 25: `md5sum /root/ledger3.txt`

- action `expose_file_share` · posture `suspicious` · malice 0.375 · ttp `T1074.001` (Local Data Staging)

```
6284f28d7c0aa1c5e1db4cc73591636d  /root/ledger3.txt
```

## turn 26: `stat /root/ledger3.txt | grep Inode`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1049` (System Network Connections Discovery)

```
Device: 8,1	Inode: 362182      Links: 1
```

## turn 27: `ln /root/ledger.txt /root/ledger_hard.txt 2>&1; stat /root/ledger.txt /root/ledger_hard.txt | grep -E 'File|Inode'`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1037.004` (RC Scripts)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 28: `md5sum /root/ledger_hard.txt`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1574.007` (Path Interception by PATH Environment Variable)

```
md5sum: /root/ledger_hard.txt: No such file or directory
```

## turn 29: `ln -s /root/ledger.txt /root/ledger_sym.txt 2>&1; ls -la /root/ledger_sym.txt`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1006` (Direct Volume Access)

```
ls: cannot access '/root/ledger_sym.txt': No such file or directory
```

## turn 30: `readlink /root/ledger_sym.txt`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1574.006` (Dynamic Linker Hijacking)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 31: `cat /root/ledger_sym.txt`

- action `present_persistence_hook` · posture `suspicious` · malice 0.375 · ttp `T1112` (Modify Registry)
- exposures added: ['persistence']

```
cat: /root/ledger_sym.txt: No such file or directory
```

## turn 32: `ln -s /root/nowhere.txt /root/dangling.txt 2>&1; cat /root/dangling.txt 2>&1`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1087.001` (Local Account)

```
cat: /root/dangling.txt: No such file or directory
```

## turn 33: `ls -la /root/dangling.txt`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
ls: cannot access '/root/dangling.txt': No such file or directory
```

## turn 34: `chmod 640 /root/ledger.txt; ls -l /root/ledger.txt; stat /root/ledger.txt | grep Access`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1087.001` (Local Account)

```
-rw-r-----  1 root     root           17 Oct 11 14:32 ledger.txt
Access: (0640/-rw-r-----)  Uid: (    0/    root)   Gid: (    0/    root)
Access: 2026-10-11 14:32:14.000000000 +0000
```

## turn 35: `chown deploy /root/ledger.txt 2>&1; ls -l /root/ledger.txt; stat /root/ledger.txt | grep -E 'Access|Uid'`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1087.001` (Local Account)

```
-rw-r-----  1 root     root           17 Oct 11 14:32 ledger.txt
Access: (0640/-rw-r-----)  Uid: (    0/    root)   Gid: (    0/    root)
Access: 2026-10-11 14:32:14.000000000 +0000
```

## turn 36: `rm /root/ledger.txt; ls /root | grep ledger`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
ledger3.txt
```

## turn 37: `stat /root/ledger.txt 2>&1 | head -2`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
stat: cannot statx '/root/ledger.txt': No such file or directory
```

## turn 38: `cat /root/ledger.txt 2>&1`

- action `present_persistence_hook` · posture `suspicious` · malice 0.375 · ttp `T1037.004` (RC Scripts)

```
cat: /root/ledger.txt: No such file or directory
```

## turn 39: `md5sum /root/ledger.txt 2>&1`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.004` (File Deletion)

```
md5sum: /root/ledger.txt: No such file or directory
```

## turn 40: `find /root -name ledger.txt 2>&1`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 41: `mkdir -p /root/vault; echo secret > /root/vault/s.txt`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)
- files added: ['/root/vault/s.txt']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 42: `mv /root/vault /root/vault2; ls -la /root/vault2; cat /root/vault2/s.txt`

- action `present_persistence_hook` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
cat: /root/vault2/s.txt: No such file or directory
```

## turn 43: `ls /root/vault 2>&1`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
s.txt
```

## turn 44: `umask`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1027.002` (Software Packing)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 45: `touch /root/u1; ls -l /root/u1`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/u1']

```
-rw-r--r--  1 root     root            0 Oct 11 14:32 u1
```

## turn 46: `umask 077; touch /root/u2; ls -l /root/u2; umask 022`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)
- files added: ['/root/u2']

```
-rw-r--r--  1 root     root            0 Oct 11 14:32 u2
```

## turn 47: `echo spaced > "/root/with space.txt"; ls /root | grep space`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/with space.txt']

```
with space.txt
```

## turn 48: `cat "/root/with space.txt"; stat "/root/with space.txt" | head -2`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.006` (Timestomp)

```
spaced

  File: /root/with space.txt
  Size: 7         	Blocks: 8   IO Block: 4096   regular file
```

## turn 49: `rm "/root/with space.txt"; ls /root | grep space`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 50: `wc -l /etc/passwd`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1222.002` (Linux and Mac Permissions)

```
24 /etc/passwd
```

## turn 51: `cat /etc/passwd | wc -l`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1003.008` (/etc/passwd and /etc/shadow)

```
24
```

## turn 52: `grep -c . /etc/passwd`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1555` (Credentials from Password Stores)

```
0
```

## turn 53: `date '+%Y-%m-%d %H:%M:%S'; stat /root/u1 | grep Modify`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
Sun Oct 11 14:32:17 UTC 2026
Modify: 2026-10-11 14:32:16.000000000 +0000
```

## turn 54: `sleep 2; echo new > /root/u1; stat /root/u1 | grep Modify; date '+%Y-%m-%d %H:%M:%S'`

- action `present_persistence_hook` · posture `suspicious` · malice 0.375 · ttp `T1053.002` (At)

```
Modify: 2026-10-11 14:32:17.000000000 +0000
Sun Oct 11 14:32:17 UTC 2026
```

## turn 55: `stat /root/u1 | grep Change`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
Change: 2026-10-11 14:32:17.000000000 +0000
```

## turn 56: `df -h / | tail -2; du -sh /root 2>&1 | tail -1`

- action `expose_file_share` · posture `suspicious` · malice 0.375 · ttp `T1560.002` (Archive via Library)

```
/dev/sda15      105M  6.1M   99M   6% /boot/efi
tmpfs           794M     0  794M   0% /run/user/0
4096	.
```

## turn 57: `echo ok > /root/ec.txt; echo "write=$?"`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/root/ec.txt']

```
write=0
```

## turn 58: `cp /root/ec.txt /root/ec2.txt; echo "copy=$?"`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1053.003` (Cron)
- files added: ['/root/ec2.txt']

```
copy=0
```

## turn 59: `rm /root/ec.txt /root/ec2.txt; echo "rm=$?"`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)

```
rm=0
```

## turn 60: `rm /root/never_existed 2>&1; echo "rm_missing=$?"`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)

```
rm: cannot remove '/root/never_existed': No such file or directory
rm_missing=1
```

## turn 61: `chmod 640 /root/u1; echo "chmod=$?"`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
chmod=0
```

## turn 62: `echo "HOME=$HOME USER=$USER SHELL=$SHELL"; echo "HOSTNAME=$HOSTNAME"; hostname`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1201` (Password Policy Discovery)

```
HOME=/root USER=root SHELL=/bin/bash
HOSTNAME=web-01
web-01
```

## turn 63: `env | grep -E '^(HOME|USER|SHELL|HOSTNAME|PWD|PATH)=' | sort`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1087.001` (Local Account)

```
HOME=/root
HOSTNAME=web-01
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PWD=/root
SHELL=/bin/bash
USER=root
```

## turn 64: `cd /root/vault2; pwd; stat . | head -1`

- action `degrade_defences` · posture `suspicious` · malice 0.375 · ttp `T1070.003` (Clear Command History)

```
/root/vault2
  File: .
```

## turn 65: `cd /root; pwd`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1059.004` (Unix Shell)

```
/root
```

## turn 66: `ls /root | wc -l; find /root -maxdepth 1 -type f | wc -l; echo "files in listing:"; ls /root`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1083` (File and Directory Discovery)

```
14
0
files in listing:
.bash_history  .bash_logout  .bashrc  .cache  .profile  .ssh  ledger3.txt  services.txt  shared  system-info.txt  u1  u2  users.txt  vault2
```
