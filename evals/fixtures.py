# Copyright 2026 Kiddaland ehf. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied. See the License for the specific language governing
# permissions and limitations under the License.
"""Builders for synthetic, Plaso-shaped fixture events.

All fixture data is synthetic and authored in this repository. Event
shapes follow Plaso's output as indexed by Timesketch (``data_type``,
``event_identifier``, ``computer_name``, ``strings``, ...). Ground
truth is held in ``Fixture.truth`` keyed by opaque ``_id`` values and
is never written into the events themselves, so the model under test
cannot see which events are relevant.
"""

from __future__ import annotations

import datetime
import hashlib
import random
from typing import Any


TRUTH_KEY = 'key'
TRUTH_SUPPORTING = 'supporting'

_SECURITY_EVTX = r'C:\Windows\System32\winevt\Logs\Security.evtx'
_SYSTEM_EVTX = r'C:\Windows\System32\winevt\Logs\System.evtx'

_LOGON_TYPE_NAMES = {
    2: 'Interactive', 3: 'Network', 4: 'Batch', 5: 'Service',
    7: 'Unlock', 10: 'RemoteInteractive', 11: 'CachedInteractive',
}


def parse_time(text: str) -> datetime.datetime:
    """Parse an ISO timestamp as UTC."""
    moment = datetime.datetime.fromisoformat(text.replace('Z', '+00:00'))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.astimezone(datetime.timezone.utc)


class Fixture:
    """An ordered collection of fixture events plus hidden ground truth."""

    def __init__(self, name: str, timeline_id: int = 1):
        self._name = name
        self._timeline_id = timeline_id
        self.events: list[dict] = []
        self.truth: dict[str, str] = {}

    def add(
        self, moment: datetime.datetime | str, event: dict,
        truth: str | None = None,
    ) -> str:
        """Append an event and return its opaque ``_id``.

        Args:
            moment: Event time (UTC).
            event: Event fields (without time fields).
            truth: ``TRUTH_KEY`` / ``TRUTH_SUPPORTING`` / None.

        Returns:
            The event's ``_id``.
        """
        if isinstance(moment, str):
            moment = parse_time(moment)
        digest = hashlib.sha256(
            '{0:s}:{1:d}'.format(self._name, len(self.events)).encode(),
        ).hexdigest()[:20]
        stored = {
            '_id': digest,
            'datetime': moment.isoformat(),
            'timestamp': int(moment.timestamp() * 1_000_000),
            '__ts_timeline_id': self._timeline_id,
            **event,
        }
        self.events.append(stored)
        if truth:
            self.truth[digest] = truth
        return digest

    def ids(self, truth: str) -> list[str]:
        """Return the ``_id``s tagged with a truth class."""
        return [i for i, t in self.truth.items() if t == truth]


# ---------------------------------------------------------------------
# Windows event log records.
# ---------------------------------------------------------------------


def evtx(
    event_identifier: int,
    computer_name: str,
    message: str,
    strings: list[str] | None = None,
    source_name: str = 'Microsoft-Windows-Security-Auditing',
    log: str = _SECURITY_EVTX,
    **extra: Any,
) -> dict:
    """Return a Plaso ``windows:evtx:record`` event body."""
    return {
        'data_type': 'windows:evtx:record',
        'parser': 'winevtx',
        'timestamp_desc': 'Creation Time',
        'source_name': source_name,
        'event_identifier': event_identifier,
        'event_level': 0,
        'computer_name': computer_name,
        'filename': log,
        'display_name': 'OS:' + log,
        'strings': list(strings or []),
        'message': message,
        **extra,
    }


def logon(
    computer: str, user: str, domain: str, logon_type: int,
    source_ip: str = '-', workstation: str = '-',
    logon_id: str = '0x3e7', user_sid: str = 'S-1-5-18',
    process: str = r'C:\Windows\System32\svchost.exe',
) -> dict:
    """Return a 4624 (successful logon) record."""
    type_name = _LOGON_TYPE_NAMES.get(logon_type, str(logon_type))
    message = (
        '[4624 / 0x1210] An account was successfully logged on. '
        'Logon Type: {0:d} ({1:s}) New Logon: Security ID: {2:s} '
        'Account Name: {3:s} Account Domain: {4:s} Logon ID: {5:s} '
        'Network Information: Workstation Name: {6:s} '
        'Source Network Address: {7:s} Process Name: {8:s}'
    ).format(
        logon_type, type_name, user_sid, user, domain, logon_id,
        workstation, source_ip, process,
    )
    return evtx(4624, computer, message, [
        'S-1-5-18', computer + '$', domain, '0x3e7', user_sid, user,
        domain, logon_id, str(logon_type), 'NtLmSsp', 'NTLM',
        workstation, source_ip, process,
    ], user_sid=user_sid)


def failed_logon(
    computer: str, user: str, domain: str, logon_type: int,
    source_ip: str, workstation: str = '-',
) -> dict:
    """Return a 4625 (failed logon) record."""
    message = (
        '[4625 / 0x1211] An account failed to log on. Logon Type: '
        '{0:d} Account For Which Logon Failed: Account Name: {1:s} '
        'Account Domain: {2:s} Failure Reason: Unknown user name or bad '
        'password. Status: 0xc000006d Sub Status: 0xc000006a Network '
        'Information: Workstation Name: {3:s} Source Network Address: '
        '{4:s}'
    ).format(logon_type, user, domain, workstation, source_ip)
    return evtx(4625, computer, message, [
        'S-1-0-0', '-', '-', '0x0', 'S-1-0-0', user, domain,
        '0xc000006d', '%%2313', '0xc000006a', str(logon_type),
        workstation, source_ip,
    ])


def logoff(computer: str, user: str, domain: str, logon_id: str) -> dict:
    """Return a 4634 (logoff) record."""
    return evtx(4634, computer, (
        '[4634 / 0x121a] An account was logged off. Account Name: {0:s} '
        'Account Domain: {1:s} Logon ID: {2:s}'
    ).format(user, domain, logon_id), [user, domain, logon_id])


def special_privileges(
    computer: str, user_sid: str, logon_id: str,
) -> dict:
    """Return a 4672 record that only carries the SID (as on real hosts)."""
    return evtx(4672, computer, (
        '[4672 / 0x1220] Special privileges assigned to new logon. '
        'Subject: Security ID: {0:s} Logon ID: {1:s} Privileges: '
        'SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege '
        'SeTakeOwnershipPrivilege SeDebugPrivilege '
        'SeImpersonatePrivilege'
    ).format(user_sid, logon_id), [user_sid, '-', '-', logon_id],
        user_sid=user_sid)


def process_creation(
    computer: str, user: str, domain: str, image: str,
    command_line: str, parent: str = r'C:\Windows\explorer.exe',
) -> dict:
    """Return a 4688 (process creation) record."""
    return evtx(4688, computer, (
        '[4688 / 0x1250] A new process has been created. Creator '
        'Subject: Account Name: {0:s} Account Domain: {1:s} New Process '
        'Name: {2:s} Process Command Line: {3:s} Creator Process Name: '
        '{4:s}'
    ).format(user, domain, image, command_line, parent), [
        user, domain, image, command_line, parent,
    ])


def service_installed(
    computer: str, service_name: str, image_path: str,
    account: str = 'LocalSystem',
) -> dict:
    """Return a System.evtx 7045 (service installed) record."""
    return evtx(7045, computer, (
        '[7045 / 0x1b85] A service was installed in the system. Service '
        'Name: {0:s} Service File Name: {1:s} Service Type: user mode '
        'service Service Start Type: auto start Service Account: {2:s}'
    ).format(service_name, image_path, account), [
        service_name, image_path, 'user mode service', 'auto start',
        account,
    ], source_name='Service Control Manager', log=_SYSTEM_EVTX)


def service_state(computer: str, service: str, state: str) -> dict:
    """Return a System.evtx 7036 (service state change) record."""
    return evtx(7036, computer, (
        '[7036 / 0x1b7c] The {0:s} service entered the {1:s} state.'
    ).format(service, state), [service, state],
        source_name='Service Control Manager', log=_SYSTEM_EVTX)


def user_created(
    computer: str, actor: str, domain: str, new_user: str,
) -> dict:
    """Return a 4720 (user account created) record."""
    return evtx(4720, computer, (
        '[4720 / 0x1270] A user account was created. Subject: Account '
        'Name: {0:s} Account Domain: {1:s} New Account: Account Name: '
        '{2:s} Account Domain: {3:s}'
    ).format(actor, domain, new_user, computer), [
        new_user, computer, actor, domain,
    ])


def group_member_added(
    computer: str, actor: str, domain: str, member: str, group: str,
) -> dict:
    """Return a 4732 (member added to local group) record."""
    return evtx(4732, computer, (
        '[4732 / 0x127c] A member was added to a security-enabled local '
        'group. Subject: Account Name: {0:s} Account Domain: {1:s} '
        'Member: Account Name: {2:s} Group: Group Name: {3:s}'
    ).format(actor, domain, member, group), [
        member, group, actor, domain,
    ])


def log_cleared(computer: str, actor: str, domain: str) -> dict:
    """Return a 1102 (audit log cleared) record."""
    return evtx(1102, computer, (
        '[1102 / 0x044e] The audit log was cleared. Subject: Account '
        'Name: {0:s} Domain Name: {1:s}'
    ).format(actor, domain), [actor, domain],
        source_name='Microsoft-Windows-Eventlog')


# ---------------------------------------------------------------------
# Linux artefacts.
# ---------------------------------------------------------------------


def ssh_login(
    hostname: str, user: str, address: str, method: str = 'password',
    port: int = 22, pid: int = 1000,
) -> dict:
    """Return a Plaso ``syslog:ssh:login`` event body."""
    return {
        'data_type': 'syslog:ssh:login',
        'parser': 'syslog/ssh',
        'timestamp_desc': 'Content Modification Time',
        'hostname': hostname,
        'reporter': 'sshd',
        'pid': pid,
        'username': user,
        'address': address,
        'port': port,
        'authentication_method': method,
        'message': (
            'Successful login of user: {0:s} from {1:s}:{2:d} using '
            'authentication method: {3:s}'
        ).format(user, address, port, method),
    }


def ssh_failed(
    hostname: str, user: str, address: str, port: int = 22,
    pid: int = 1000,
) -> dict:
    """Return a syslog line for a failed SSH password attempt."""
    body = 'Failed password for {0:s} from {1:s} port {2:d} ssh2'.format(
        user, address, port,
    )
    return {
        'data_type': 'syslog:line',
        'parser': 'syslog',
        'timestamp_desc': 'Content Modification Time',
        'hostname': hostname,
        'reporter': 'sshd',
        'pid': pid,
        'body': body,
        'message': '[sshd, pid: {0:d}] {1:s}'.format(pid, body),
    }


def bash_command(command: str) -> dict:
    """Return a Plaso ``bash:history:command`` event body."""
    return {
        'data_type': 'bash:history:command',
        'parser': 'bash_history',
        'timestamp_desc': 'Last Time Executed',
        'command': command,
        'message': 'Command executed: {0:s}'.format(command),
    }


def cron_run(hostname: str, user: str, command: str, pid: int) -> dict:
    """Return a Plaso ``syslog:cron:task_run`` event body."""
    return {
        'data_type': 'syslog:cron:task_run',
        'parser': 'syslog/cron',
        'timestamp_desc': 'Content Modification Time',
        'hostname': hostname,
        'reporter': 'CRON',
        'pid': pid,
        'username': user,
        'command': command,
        'message': 'Cron ran: {0:s} for user: {1:s} pid: {2:d}'.format(
            command, user, pid,
        ),
    }


def file_stat(path: str, desc: str = 'Content Modification Time') -> dict:
    """Return a Plaso ``fs:stat`` event body."""
    return {
        'data_type': 'fs:stat',
        'parser': 'filestat',
        'timestamp_desc': desc,
        'filename': path,
        'display_name': 'OS:' + path,
        'message': '{0:s} Type: file'.format(path),
    }


# ---------------------------------------------------------------------
# Benign background noise.
# ---------------------------------------------------------------------


def windows_background(
    fixture: Fixture,
    seed: int,
    hosts: list[str],
    users: list[str],
    start: str,
    days: int,
    per_day: int = 40,
    domain: str = 'CORP',
) -> None:
    """Add deterministic benign Windows activity.

    Mix: service logons, user interactive/network logons and logoffs,
    common process creations, service state changes, and occasional
    single mistyped passwords from internal addresses.
    """
    rng = random.Random(seed)
    origin = parse_time(start)
    common = [
        (r'C:\Program Files\Google\Chrome\Application\chrome.exe',
         'chrome.exe --type=renderer'),
        (r'C:\Windows\System32\notepad.exe', 'notepad.exe report.txt'),
        (r'C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE',
         'OUTLOOK.EXE /recycle'),
        (r'C:\Windows\System32\svchost.exe', 'svchost.exe -k netsvcs'),
        (r'C:\Windows\System32\taskhostw.exe', 'taskhostw.exe'),
    ]
    services = ['Windows Update', 'BITS', 'Print Spooler', 'WinHTTP']
    for day in range(days):
        for _ in range(per_day):
            moment = origin + datetime.timedelta(
                days=day, seconds=rng.randint(6 * 3600, 19 * 3600),
            )
            host = rng.choice(hosts)
            user = rng.choice(users)
            logon_id = '0x{0:x}'.format(rng.randint(0x10000, 0xfffff))
            roll = rng.random()
            if roll < 0.2:
                fixture.add(moment, logon(
                    host, 'SYSTEM', 'NT AUTHORITY', 5,
                ))
            elif roll < 0.45:
                fixture.add(moment, logon(
                    host, user, domain, rng.choice([2, 3, 3, 7]),
                    source_ip='10.0.{0:d}.{1:d}'.format(
                        rng.randint(1, 5), rng.randint(10, 200),
                    ),
                    workstation='WS-{0:02d}'.format(rng.randint(1, 30)),
                    logon_id=logon_id,
                    user_sid='S-1-5-21-1-2-3-{0:d}'.format(
                        1000 + users.index(user),
                    ),
                ))
            elif roll < 0.6:
                fixture.add(moment, logoff(host, user, domain, logon_id))
            elif roll < 0.85:
                image, command = rng.choice(common)
                fixture.add(moment, process_creation(
                    host, user, domain, image, command,
                ))
            elif roll < 0.97:
                fixture.add(moment, service_state(
                    host, rng.choice(services),
                    rng.choice(['running', 'stopped']),
                ))
            else:
                fixture.add(moment, failed_logon(
                    host, user, domain, 2, '10.0.1.{0:d}'.format(
                        rng.randint(10, 200),
                    ),
                ))


def linux_background(
    fixture: Fixture,
    seed: int,
    hostname: str,
    start: str,
    days: int,
    per_day: int = 25,
) -> None:
    """Add deterministic benign Linux activity.

    Mix: admin publickey SSH logins from the bastion, logrotate and
    backup cron jobs, routine shell history, and package-file stats.
    """
    rng = random.Random(seed)
    origin = parse_time(start)
    commands = [
        'sudo systemctl status nginx', 'tail -n 100 /var/log/nginx/error.log',
        'df -h', 'git -C /srv/app pull', 'ls -la /srv/app',
        'sudo journalctl -u app --since today', 'htop',
    ]
    for day in range(days):
        for _ in range(per_day):
            moment = origin + datetime.timedelta(
                days=day, seconds=rng.randint(0, 86399),
            )
            roll = rng.random()
            if roll < 0.2:
                fixture.add(moment, ssh_login(
                    hostname, 'ops', '10.0.0.5', 'publickey',
                    port=rng.randint(40000, 60000),
                    pid=rng.randint(2000, 9000),
                ))
            elif roll < 0.5:
                fixture.add(moment, cron_run(
                    hostname, 'root',
                    rng.choice([
                        '/usr/sbin/logrotate /etc/logrotate.conf',
                        '/usr/local/bin/backup.sh --daily',
                    ]),
                    rng.randint(2000, 9000),
                ))
            elif roll < 0.85:
                fixture.add(moment, bash_command(rng.choice(commands)))
            else:
                fixture.add(moment, file_stat(rng.choice([
                    '/var/log/nginx/access.log', '/srv/app/config.yml',
                    '/etc/nginx/nginx.conf',
                ])))
