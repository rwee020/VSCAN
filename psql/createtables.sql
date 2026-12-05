-- VSCAN LIFF member schema.
-- Apply manually after review; the application never runs DDL automatically.
-- Legacy users and upload_file tables and their existing relationship are
-- intentionally unchanged and remain dedicated to the LINE Bot upload flow.

CREATE TABLE member (
    mid SERIAL PRIMARY KEY,
    line_user_id VARCHAR NOT NULL CONSTRAINT member_line_user_id_key UNIQUE,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    display_name TEXT,
    picture_url TEXT,
    updated_at TIMESTAMP WITHOUT TIME ZONE,
    last_login_at TIMESTAMP WITHOUT TIME ZONE
);

SELECT *
FROM public.member;

ALTER TABLE public.member RENAME COLUMN id TO mid;