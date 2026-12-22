"""W08 offline draft queue. One SQLite file per synthetic tenant, virtual seconds."""

import json
import math
import sqlite3


def _check_time(now):
    if type(now) not in (int, float) or now < 0 or not math.isfinite(now):
        raise ValueError('expected finite nonnegative virtual seconds')


def _check_key(name):
    # JSON object keys and SQLite TEXT columns both coerce numeric names.
    if type(name) is not str or not name.strip():
        raise ValueError('expected nonblank job key')


def _check_owner(owner):
    if type(owner) is not str or not owner.strip():
        raise ValueError('expected nonblank lease owner')


def _check_generation(generation):
    # SQLite numeric affinity and Python equality both accept aliases for 1.
    if type(generation) is not int or not 1 <= generation <= 2**63 - 1:
        raise ValueError('expected positive SQLite lease generation')


def _check_version(version):
    if type(version) is not int or not 1 <= version <= 2**63 - 1:
        raise ValueError('invalid dependency version')


def _cycle_members(graph, name):
    # The previous unblocked graph was acyclic. Every new cycle crosses name,
    # possibly through several independent branches of a diamond.
    reverse = {}
    for job, dependencies in graph.items():
        for dep in dependencies:
            reverse.setdefault(dep, set()).add(job)

    def reachable(edges):
        pending = list(edges.get(name, ()))
        seen = set()
        while pending:
            node = pending.pop()
            if node not in seen:
                seen.add(node)
                pending.extend(edges.get(node, ()))
        return seen

    return reachable(graph) & reachable(reverse)


class Queue:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS jobs (
                name TEXT PRIMARY KEY NOT NULL, snapshot TEXT NOT NULL,
                needs TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'PLANNED',
                generation INTEGER NOT NULL DEFAULT 0, owner TEXT, expiry INTEGER,
                retry_at INTEGER, draft TEXT);
            CREATE TABLE IF NOT EXISTS accepted (
                name TEXT, version INTEGER, PRIMARY KEY(name, version));
            CREATE TABLE IF NOT EXISTS outbox (
                seq INTEGER PRIMARY KEY, name TEXT, state TEXT, generation INTEGER);
            CREATE TRIGGER IF NOT EXISTS record_state AFTER UPDATE OF state ON jobs
            BEGIN
                INSERT INTO outbox(name,state,generation)
                VALUES (NEW.name, NEW.state, NEW.generation);
            END;
        ''')

    def get(self, name):
        _check_key(name)
        return self.db.execute('SELECT * FROM jobs WHERE name=?', (name,)).fetchone()

    def submit(self, name, snapshot, needs):
        """Name is the idempotency key. Requirements map job names to versions."""
        for dependency, version in needs.items():
            _check_key(dependency)
            _check_version(version)
        encoded = json.dumps(needs, sort_keys=True)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            old = self.get(name)
            if old:
                if (old['snapshot'], old['needs']) != (snapshot, encoded):
                    raise ValueError('conflicting replay')
                return old
            self.db.execute('INSERT INTO jobs(name,snapshot,needs) VALUES(?,?,?)',
                            (name, snapshot, encoded))
            self.db.execute("INSERT INTO outbox(name,state,generation) VALUES(?,'PLANNED',0)",
                            (name,))
            graph = {k: json.loads(v) for k, v in self.db.execute(
                "SELECT name,needs FROM jobs WHERE state != 'BLOCKED'")}
            # Late edges can close a cycle through historical jobs. Only queued
            # work may be blocked; never rewrite outcomes or revoke active leases.
            self.db.executemany("""UPDATE jobs SET state='BLOCKED', retry_at=NULL
                                   WHERE name=? AND state IN ('PLANNED','RETRY_WAIT')""",
                                [(k,) for k in sorted(_cycle_members(graph, name))])
            return self.get(name)

    def seed_accepted(self, name, version):
        """Replay a trusted fixture input; workers cannot approve their own drafts."""
        _check_key(name)
        _check_version(version)
        with self.db:
            self.db.execute('INSERT OR IGNORE INTO accepted VALUES(?,?)', (name, version))

    def claim(self, name, owner, now):
        _check_owner(owner)
        _check_time(now)
        # Serialize eligibility and all three transitions across connections.
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            job = self.get(name)
            if job['state'] not in ('PLANNED', 'RETRY_WAIT'):
                return None
            if now >= 30:
                self.db.execute("UPDATE jobs SET state='FAILED', retry_at=NULL WHERE name=?", (name,))
                return None
            if job['retry_at'] is not None and now < job['retry_at']:
                return None
            for dep in json.loads(job['needs']).items():
                if not self.db.execute('SELECT 1 FROM accepted WHERE name=? AND version=?',
                                       dep).fetchone():
                    return None
            self.db.execute("UPDATE jobs SET state='READY' WHERE name=?", (name,))
            self.db.execute('''UPDATE jobs SET state='LEASED', owner=?, expiry=?,
                               generation=generation+1, retry_at=NULL WHERE name=?''',
                            (owner, min(now + 10, 30), name))
            self.db.execute("UPDATE jobs SET state='RUNNING' WHERE name=?", (name,))
            return self.get(name)['generation']  # One lease per attempt.

    def finish(self, name, owner, generation, now, draft):
        _check_key(name)
        _check_owner(owner)
        _check_generation(generation)
        _check_time(now)
        with self.db:
            return self.db.execute('''UPDATE jobs SET state='REVIEW_PENDING', draft=?,
                owner=NULL, expiry=NULL WHERE name=? AND owner=? AND generation=?
                AND state='RUNNING' AND expiry>?''',
                (draft, name, owner, generation, now)).rowcount == 1

    def reconcile(self, name, generation, now, observation):
        _check_generation(generation)
        _check_time(now)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            job = self.get(name)
            if (job['generation'] != generation or job['state'] != 'RUNNING'
                    or now < job['expiry']):
                return
            retry_at = None
            if observation != 'not_sent':
                state = 'UNKNOWN_EXTERNAL'
            elif generation >= 2 or now + 2 >= 30:
                state = 'FAILED'
            else:
                state, retry_at = 'RETRY_WAIT', now + 2
            self.db.execute('''UPDATE jobs SET state=?, retry_at=?, owner=NULL,
                               expiry=NULL WHERE name=?''', (state, retry_at, name))

    def cancel(self, name):
        _check_key(name)
        with self.db:
            self.db.execute('''UPDATE jobs SET state='CANCELLED', owner=NULL, expiry=NULL, retry_at=NULL
                WHERE name=? AND state IN ('PLANNED','RUNNING','RETRY_WAIT')''', (name,))
