-- Run this in the Supabase SQL Editor.
create extension if not exists pgcrypto;
create table if not exists public.access_keys (
  id uuid primary key default gen_random_uuid(),
  key_hash text not null unique,
  plan_days integer not null check (plan_days in (365, 730)),
  created_at timestamptz not null default now(),
  activated_at timestamptz,
  expires_at timestamptz,
  revoked_at timestamptz
);
alter table public.access_keys enable row level security;
-- Do not create anon/authenticated policies. Only the server-side service-role key may access this table.
