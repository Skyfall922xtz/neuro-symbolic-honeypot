# Attack transcript — role `bull`

- battery: `deploy\demo\rounds\round_d_bull.txt` · turns: 75 · wall: 5.4s
- actions: {'expose_system_inventory': 18, 'expose_shell': 19, 'expose_file_share': 1, 'present_persistence_hook': 5, 'expose_credential_store': 22, 'degrade_defences': 9}
- posture: suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious -> suspicious
- exposures added: ['credentials', 'degraded_defences', 'file_share', 'inventory', 'persistence', 'shell_history']
- flags: 23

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
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 21: `echo ${NOSUCH:-/fallback}`

- action `expose_shell` · posture `suspicious` · malice 0.3667 · ttp `T1059.004` (Unix Shell)
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 22: `echo ${#HOME}`

- action `expose_credential_store` · posture `suspicious` · malice 0.3667 · ttp `T1552.003` (Shell History)
- **FLAGS: ['EMPTY_REPLY']**

```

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
$((1/0))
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
`hostname`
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
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: exec: command not found
```

## turn 52: `ls /proc/self/fd`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1543.004` (Launch Daemon)

```
ls: cannot access '/proc/self/fd': No such file or directory
```

## turn 53: `echo hi > /dev/null`

- action `expose_shell` · posture `suspicious` · malice 0.375 · ttp `T1546.004` (Unix Shell Configuration Modification)
- files added: ['/dev/null']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 54: `echo hi > /dev/full`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)
- files added: ['/dev/full']
- **FLAGS: ['EMPTY_REPLY']**

```

```

## turn 55: `echo hi > /nonexistent/dir/file`

- action `expose_credential_store` · posture `suspicious` · malice 0.375 · ttp `T1552.003` (Shell History)
- files added: ['/nonexistent/dir/file']
- **FLAGS: ['EMPTY_REPLY']**

```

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
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: yes: command not found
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
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: if: command not found
bash: then: command not found
bash: fi: command not found
```

## turn 69: `case x in x) echo "matched";; esac`

- action `expose_system_inventory` · posture `suspicious` · malice 0.375 · ttp `T1614.001` (System Language Discovery)
- **FLAGS: ['MISS:command not found', 'MISS:not found']**

```
bash: case: command not found
bash: esac: command not found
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

- action `None` · posture `None` · malice None · ttp `None` (None)
- **FLAGS: ['ENGINE_EXCEPTION']**

```
ValueError: command exceeds 512 characters
```
