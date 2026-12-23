CREATE TABLE files (
    id      INTEGER PRIMARY KEY,
    path    TEXT    NOT NULL UNIQUE,
    role    TEXT    NOT NULL,
    size    INTEGER NOT NULL,
    lines   INTEGER NOT NULL,
    sha256  TEXT    NOT NULL,
    note    TEXT    NOT NULL,
    step    INTEGER NOT NULL,
    time    TEXT,
    log     TEXT    NOT NULL,
    intent  TEXT
);

CREATE TABLE intents (
    id       TEXT    PRIMARY KEY,
    number   INTEGER,
    task     TEXT    NOT NULL,
    forms    TEXT    NOT NULL,
    first    TEXT,
    last     TEXT,
    files    INTEGER NOT NULL,
    requests INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE indicators (
    file  INTEGER NOT NULL,
    seq   INTEGER NOT NULL,
    type  TEXT    NOT NULL,
    value TEXT    NOT NULL,
    start INTEGER NOT NULL,
    line  INTEGER NOT NULL,
    flags INTEGER NOT NULL,
    first TEXT,
    last  TEXT,
    PRIMARY KEY (file, seq)
) WITHOUT ROWID;

CREATE INDEX indicators_by_value ON indicators (type, value, file);

CREATE TABLE exposures (
    file    INTEGER NOT NULL,
    seq     INTEGER NOT NULL,
    kind    TEXT    NOT NULL,
    value   TEXT    NOT NULL,
    account TEXT    NOT NULL,
    form    TEXT    NOT NULL,
    service TEXT    NOT NULL,
    line    INTEGER NOT NULL,
    PRIMARY KEY (file, seq)
) WITHOUT ROWID;
