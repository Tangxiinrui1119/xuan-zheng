-- 哈希标识合成 JSONL 的原始字节。相同内容即使改名，也只登记一次。
CREATE TABLE IF NOT EXISTS source_file (
    sha256 VARCHAR PRIMARY KEY CHECK (length(sha256) = 64),
    filename VARCHAR NOT NULL,
    input_type VARCHAR NOT NULL CHECK (input_type = 'synthetic_sysmon_jsonl')
);

CREATE TABLE IF NOT EXISTS import_batch (
    batch_id UUID PRIMARY KEY,
    source_sha256 VARCHAR NOT NULL REFERENCES source_file(sha256),
    input_name VARCHAR NOT NULL,
    imported_at TIMESTAMPTZ NOT NULL DEFAULT current_timestamp,
    inserted_count INTEGER NOT NULL CHECK (inserted_count >= 0),
    failed_count INTEGER NOT NULL CHECK (failed_count >= 0),
    duplicate_count INTEGER NOT NULL CHECK (duplicate_count >= 0)
);

CREATE TABLE IF NOT EXISTS event (
    source_sha256 VARCHAR NOT NULL REFERENCES source_file(sha256),
    line_no INTEGER NOT NULL CHECK (line_no > 0),
    raw_json VARCHAR NOT NULL,
    computer VARCHAR NOT NULL,
    channel VARCHAR NOT NULL,
    provider VARCHAR NOT NULL,
    event_id USMALLINT NOT NULL CHECK (event_id = 1),
    event_record_id UBIGINT NOT NULL,
    time_raw VARCHAR NOT NULL,
    time_utc TIMESTAMPTZ NOT NULL,
    process_guid UUID,
    pid UINTEGER NOT NULL,
    image VARCHAR NOT NULL,
    command_line VARCHAR,
    parent_process_guid UUID,
    parent_pid UINTEGER,
    user_name VARCHAR,
    -- 相同 PID、GUID 或记录号都可能出现在多行证据里。
    PRIMARY KEY (source_sha256, line_no)
);

CREATE TABLE IF NOT EXISTS import_error (
    batch_id UUID NOT NULL REFERENCES import_batch(batch_id),
    line_no INTEGER NOT NULL CHECK (line_no > 0),
    reason VARCHAR NOT NULL,
    raw_line BLOB NOT NULL,
    PRIMARY KEY (batch_id, line_no)
);

CREATE INDEX IF NOT EXISTS event_time_idx ON event(time_utc);
CREATE INDEX IF NOT EXISTS event_guid_idx ON event(process_guid);
