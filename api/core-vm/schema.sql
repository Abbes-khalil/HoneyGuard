-- Run as the postgres superuser, passing passwords on the command line so they stay out of Git:
--   sudo -u postgres psql -v api_pw="'<api-password>'" -v grafana_pw="'<grafana-password>'" -f schema.sql
CREATE DATABASE honeyguard;
\c honeyguard

CREATE ROLE hg_api     LOGIN PASSWORD :api_pw;      -- write user, used by FastAPI
CREATE ROLE hg_grafana LOGIN PASSWORD :grafana_pw;  -- read-only user, used by Grafana

CREATE TABLE events (
    event_id    UUID PRIMARY KEY,
    timestamp   TIMESTAMPTZ NOT NULL,
    source_ip   INET        NOT NULL,
    service     TEXT        NOT NULL CHECK (service IN ('ssh', 'http')),
    event_type  TEXT        NOT NULL,
    details     JSONB       NOT NULL DEFAULT '{}',
    risk_score  TEXT        CHECK (risk_score IN ('faible', 'moyen', 'élevé')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE alerts (
    id               BIGSERIAL PRIMARY KEY,
    event_id         UUID REFERENCES events(event_id),
    source_ip        INET        NOT NULL,
    rule             TEXT        NOT NULL,
    risk_level       TEXT        NOT NULL CHECK (risk_level IN ('faible', 'moyen', 'élevé')),
    mitre_technique  TEXT,
    description      TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE ip_intelligence (
    ip            INET PRIMARY KEY,
    abuse_score   INTEGER,
    total_reports INTEGER,
    last_checked  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_events_source_ip  ON events (source_ip);
CREATE INDEX idx_events_timestamp  ON events (timestamp DESC);
CREATE INDEX idx_events_service    ON events (service);
CREATE INDEX idx_events_risk       ON events (risk_score);
CREATE INDEX idx_alerts_risk       ON alerts (risk_level);
CREATE INDEX idx_alerts_created    ON alerts (created_at DESC);

GRANT CONNECT ON DATABASE honeyguard TO hg_api, hg_grafana;
GRANT USAGE ON SCHEMA public TO hg_api, hg_grafana;

GRANT SELECT, INSERT         ON events          TO hg_api;
GRANT SELECT, INSERT, UPDATE ON alerts          TO hg_api;
GRANT SELECT, INSERT, UPDATE ON ip_intelligence TO hg_api;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO hg_api;

GRANT SELECT ON events, alerts, ip_intelligence TO hg_grafana;
