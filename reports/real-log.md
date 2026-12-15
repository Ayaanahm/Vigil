# Vigil on a real SSH log

The log is the public OpenSSH sample from [Loghub](https://github.com/logpai/loghub) (He et al.): 2,000 lines
from an internet-facing server, about four hours on December 10. Syslog lines carry no year, so the scan uses
`--year 2026`; that only changes the dates printed. Get it with `scripts/fetch_loghub.sh`.

## Does the parser count attempts correctly?

sshd writes several lines for one attempt, so a naive line count overstates attacks. Loghub publishes a
hand-labelled template for every line, which makes the parser checkable:

| Line type (Loghub template) | Lines | Vigil counts as |
|---|---|---|
| `Failed password for <user> from ...` | 383 | 383 failures |
| `Failed password for invalid user <user> from ...` | 135 | 135 failures (unknown account) |
| `Failed none for invalid user <user> from ...` | 4 | 4 failures (unknown account) |
| `message repeated 5 times: [ Failed password ... ]` | 2 | 10 failures (syslog folded 5 into 1) |
| `Invalid user <user> from ...` | 113 | 113 probes of names that don't exist |
| `Accepted password for <user> from ...` | 1 | 1 successful login |
| `pam_unix(sshd:auth): authentication failure ...` and `PAM n more authentication failures` | 494 | skipped: they repeat the `Failed` lines |

Total: 532 failures, 113 unknown-name probes and 1 success, which matches the template counts exactly.

## What it found

6 of the 25 source IPs account for 567 of the 646 auth events, and every one of those 6 opened at least
one incident. The other 19 IPs tried between 1 and 10 times each and stayed under every threshold, which
is the intended behaviour: a scanner that knocks a few times is background noise on any public server.
The only successful login (`fztu`) had no failures before it from any IP and was not flagged.

There is no ground truth for this log, so these are findings to read, not a score. Each one can be
checked against the quoted line.

```
vigil: data/OpenSSH_2k.log
  646 auth events from 25 IPs for 64 account names, 2026-12-10T06:55 to 2026-12-10T11:04 UTC
  1 successful, 532 failed, 113 for names that don't exist
  13 incidents: 0 critical, 5 high, 3 medium, 5 low

  HIGH     #6    Dec 10 09:11  Password spraying  [T1110.003]
           103.99.0.122 tried 19 different accounts in 1 minute, about 1 try each
           line 346: Dec 10 09:11:21 LabSZ sshd[24439]: Failed password for invalid user admin from 103.99.0.122 port 55177 ssh2

  HIGH     #9    Dec 10 09:19  Password spraying  [T1110.003]
           187.141.143.180 tried 28 different accounts in 7 minutes, about 1 try each
           line 519: Dec 10 09:12:48 LabSZ sshd[24503]: Failed password for root from 187.141.143.180 port 33314 ssh2

  HIGH     #13   Dec 10 11:04  Password spraying  [T1110.003]
           103.99.0.122 tried 12 different accounts in 1 minute, about 1 try each
           line 1847: Dec 10 11:03:39 LabSZ sshd[25448]: Failed password for invalid user admin from 103.99.0.122 port 60150 ssh2

  HIGH     #7    Dec 10 09:13  Brute force on one account  [T1110.001]
           187.141.143.180 failed 46 logins as 'root' in 4 minutes
           line 519: Dec 10 09:12:48 LabSZ sshd[24503]: Failed password for root from 187.141.143.180 port 33314 ssh2

  HIGH     #10   Dec 10 10:54  Brute force on one account  [T1110.001]
           183.62.140.253 failed 271 logins as 'root' in 10 minutes
           line 1033: Dec 10 10:54:33 LabSZ sshd[24872]: Failed password for root from 183.62.140.253 port 34263 ssh2

  MEDIUM   #1    Dec 10 07:28  Brute force on one account  [T1110.001]
           112.95.230.3 failed 24 logins as 'root' in 1 minute
           line 35: Dec 10 07:27:52 LabSZ sshd[24235]: Failed password for root from 112.95.230.3 port 45378 ssh2

  MEDIUM   #2    Dec 10 08:25  Brute force on one account  [T1110.001]
           5.188.10.180 failed 12 logins as 'admin' in 1 minute
           line 206: Dec 10 08:24:58 LabSZ sshd[24367]: Failed none for invalid user admin from 5.188.10.180 port 52631 ssh2

  MEDIUM   #4    Dec 10 09:10  Brute force on one account  [T1110.001]
           185.190.58.151 failed 15 logins as 'admin' in 4 minutes
           line 310: Dec 10 09:08:40 LabSZ sshd[24419]: Failed password for invalid user admin from 185.190.58.151 port 49673 ssh2

  LOW      #3    Dec 10 08:25  Username enumeration  [T1589.001]
           5.188.10.180 probed 6 account names that don't exist (0, 0101, 1234, admin, default, ...)
           line 185: Dec 10 08:24:32 LabSZ sshd[24361]: Invalid user  0101 from 5.188.10.180

  LOW      #5    Dec 10 09:11  Username enumeration  [T1589.001]
           103.99.0.122 probed 15 account names that don't exist (1234, Management, PlcmSpIp, admin, anonymous, ...)
           line 342: Dec 10 09:11:20 LabSZ sshd[24439]: Invalid user admin from 103.99.0.122

  LOW      #8    Dec 10 09:17  Username enumeration  [T1589.001]
           187.141.143.180 probed 24 account names that don't exist (abc, bssh, butter, cyrus, deploy, ...)
           line 705: Dec 10 09:16:48 LabSZ sshd[24595]: Invalid user eoor from 187.141.143.180

  LOW      #11   Dec 10 10:55  Username enumeration  [T1589.001]
           183.62.140.253 probed 8 account names that don't exist (123, 123456, boot, dff, oracle, ...)
           line 1020: Dec 10 10:54:27 LabSZ sshd[24868]: Invalid user zhangyan from 183.62.140.253

  LOW      #12   Dec 10 11:04  Username enumeration  [T1589.001]
           103.99.0.122 probed 9 account names that don't exist (1234, admin, anonymous, cisco, guest, ...)
           line 1840: Dec 10 11:03:37 LabSZ sshd[25448]: Invalid user admin from 103.99.0.122
```

Two of the "password spraying" incidents come from IPs that also brute-forced `root`. Both patterns are
real in this log: `187.141.143.180` tried `root` 46 times and 28 other names once each.
