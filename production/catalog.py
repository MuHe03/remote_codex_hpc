"""Quiesced r1 snapshot and copy verification. No command line database access."""
from contextlib import closing
from hashlib import sha256
import json
import os
import sqlite3

R1 = {"origins": "id hostId instanceId heartbeat serverId profileId nodeId defaultProject",
      "instances": "origin instanceId firstSeen heartbeat", "labels": "id name",
      "sources": "id origin sessionId title updated candidate confirmed proof reportedBy",
      "notes": "id data seq", "version": "v"}
EXTRA = {"meta_stream", "meta_batch", "meta_observation"}
DB = "portal-library.sqlite"


def require(cond):
    if not cond:
        raise ValueError("catalogue or release guard refused")


def reader(file):
    require(file.resolve() == file and file.is_file() and file.stat().st_nlink == 1)
    for suffix in ("-wal","-shm","-journal"):
        part = file.with_name(file.name+suffix)
        if os.path.lexists(part):
            require(part.resolve()==part and part.is_file() and part.stat().st_nlink==1)
    db = sqlite3.connect(file.as_uri() + "?mode=ro", uri=True, timeout=4)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    return db


def digest(file, upgraded=False):
    with closing(reader(file)) as db:
        db.execute("BEGIN")
        schema = dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type='table'"))
        require(schema.keys() == (R1.keys() | EXTRA if upgraded else R1.keys()))
        require(not db.execute("SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view')").fetchone())
        require(db.execute("PRAGMA integrity_check").fetchall() == [('ok',)])
        require(not db.execute("PRAGMA foreign_key_check").fetchone())
        require(db.execute("SELECT count(*) FROM version").fetchone()[0] == 1)
        h = sha256()
        for table, fields in R1.items():
            require([r[1] for r in db.execute('PRAGMA table_info('+table+')')] == fields.split())
            h.update(schema[table].encode())
            for row in db.execute('SELECT * FROM '+table+' ORDER BY rowid'):
                h.update(json.dumps(row, separators=(',', ':')).encode() + b'\n')
        return h.hexdigest()


def copy(source, target):
    # Never use a raw copy of a SQLite main file, including on a WAL deployment.
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    with closing(reader(source)) as src, closing(sqlite3.connect(target)) as dst:
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")
    with target.open("rb") as f:
        os.fsync(f.fileno())


def prepare(source, backup, candidate, migrate):
    before = digest(source)
    copy(source, backup)
    require(digest(backup) == before)
    copy(backup, candidate)
    require(digest(candidate) == before)
    migrate(candidate)
    require(digest(candidate, upgraded=True) == before)
    require(digest(backup) == digest(source) == before)
    return before
