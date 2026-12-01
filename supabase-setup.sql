-- كورساتي: accounts (username + password, no email) and cross-device sync.
-- Run this whole file once: Supabase dashboard -> SQL Editor -> New query -> paste -> Run.
-- It is safe to run again.
--
-- How it is protected: the tables live in a private schema ("kursati") that the public API cannot
-- reach. The website can only call the six app_* functions at the bottom, and every function that
-- reads or writes progress first checks the caller's session token.

create extension if not exists pgcrypto with schema extensions;
create schema if not exists kursati;

create table if not exists kursati.users (
  username     text primary key,
  pass_hash    text not null,                 -- bcrypt, never the password itself
  fails        int not null default 0,
  locked_until timestamptz,
  created_at   timestamptz not null default now()
);
create table if not exists kursati.sessions (
  token_hash text primary key,                -- sha256 of the token the browser keeps
  username   text not null references kursati.users on delete cascade,
  created_at timestamptz not null default now()
);
create table if not exists kursati.state (
  username   text primary key references kursati.users on delete cascade,
  data       text not null,
  dev        text,
  updated_at timestamptz not null default now()
);
create table if not exists kursati.courses (
  username   text not null references kursati.users on delete cascade,
  cid        text not null,
  data       text not null,
  dev        text,
  updated_at timestamptz not null default now(),
  primary key (username, cid)
);

-- ---------- private helpers (not callable from the website) ----------

create or replace function kursati.token_hash(p text) returns text
language sql immutable set search_path = '' as $$
  select encode(sha256(convert_to(p, 'UTF8')), 'hex')
$$;

create or replace function kursati.new_session(p_username text) returns text
language plpgsql set search_path = '' as $$
declare
  t text := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
begin
  delete from kursati.sessions where username = p_username and created_at < now() - interval '180 days';
  insert into kursati.sessions (token_hash, username) values (kursati.token_hash(t), p_username);
  return t;
end
$$;

create or replace function kursati.who(p_token text) returns text
language plpgsql set search_path = '' as $$
declare
  u text;
begin
  select s.username into u from kursati.sessions s where s.token_hash = kursati.token_hash(coalesce(p_token, ''));
  if u is null then
    raise exception 'invalid_session';
  end if;
  return u;
end
$$;

-- ---------- functions the website calls ----------

create or replace function public.app_signup(p_username text, p_password text) returns json
language plpgsql security definer set search_path = '' as $$
declare
  u text := lower(trim(coalesce(p_username, '')));
begin
  if u !~ '^[a-z0-9_]{3,20}$' then
    raise exception 'bad_username';
  end if;
  if length(coalesce(p_password, '')) < 6 or length(p_password) > 72 then
    raise exception 'weak_password';
  end if;
  begin
    insert into kursati.users (username, pass_hash)
    values (u, extensions.crypt(p_password, extensions.gen_salt('bf', 10)));
  exception when unique_violation then
    raise exception 'username_taken';
  end;
  return json_build_object('token', kursati.new_session(u));
end
$$;

-- Returns {"token": ...} or {"error": ...}. Wrong passwords are returned, not raised, so that the
-- failed-attempt counter is saved: five wrong passwords in a row lock the account for five minutes.
create or replace function public.app_login(p_username text, p_password text) returns json
language plpgsql security definer set search_path = '' as $$
declare
  u text := lower(trim(coalesce(p_username, '')));
  r kursati.users%rowtype;
begin
  select * into r from kursati.users where username = u;
  if not found then
    perform extensions.crypt(coalesce(p_password, ''), extensions.gen_salt('bf', 10));
    return json_build_object('error', 'invalid_credentials');
  end if;
  if r.locked_until is not null and r.locked_until > now() then
    return json_build_object('error', 'too_many_attempts');
  end if;
  if r.pass_hash = extensions.crypt(coalesce(p_password, ''), r.pass_hash) then
    update kursati.users set fails = 0, locked_until = null where username = u;
    return json_build_object('token', kursati.new_session(u));
  end if;
  update kursati.users set
    fails = case when fails >= 5 then 1 else fails + 1 end,
    locked_until = case when fails + 1 = 5 then now() + interval '5 minutes' else null end
  where username = u;
  return json_build_object('error', 'invalid_credentials');
end
$$;

create or replace function public.app_logout(p_token text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  delete from kursati.sessions where token_hash = kursati.token_hash(coalesce(p_token, ''));
end
$$;

-- The main state plus a list of the courses and when each last changed.
create or replace function public.app_pull(p_token text) returns json
language plpgsql security definer set search_path = '' as $$
declare
  u text := kursati.who(p_token);
begin
  return json_build_object(
    'main', (select json_build_object('data', s.data, 'dev', s.dev, 'updated_at', s.updated_at)
             from kursati.state s where s.username = u),
    'courses', coalesce((select json_agg(json_build_object('cid', c.cid, 'dev', c.dev, 'updated_at', c.updated_at))
                         from kursati.courses c where c.username = u), '[]'::json)
  );
end
$$;

create or replace function public.app_pull_courses(p_token text, p_cids text[]) returns json
language plpgsql security definer set search_path = '' as $$
declare
  u text := kursati.who(p_token);
begin
  return coalesce((select json_agg(json_build_object('cid', c.cid, 'data', c.data))
                   from kursati.courses c where c.username = u and c.cid = any (p_cids)), '[]'::json);
end
$$;

-- p_main may be null to save only courses. p_courses is a JSON array of {"cid": ..., "data": ...}.
create or replace function public.app_push(
  p_token text, p_dev text, p_main text default null, p_courses jsonb default '[]'::jsonb, p_deleted text[] default '{}'
) returns void
language plpgsql security definer set search_path = '' as $$
declare
  u text := kursati.who(p_token);
  c jsonb;
begin
  if p_main is not null then
    if length(p_main) > 3000000 then
      raise exception 'too_large';
    end if;
    insert into kursati.state (username, data, dev, updated_at) values (u, p_main, p_dev, now())
    on conflict (username) do update set data = excluded.data, dev = excluded.dev, updated_at = now();
  end if;
  if p_deleted is not null then
    delete from kursati.courses where username = u and cid = any (p_deleted);
  end if;
  for c in select * from jsonb_array_elements(coalesce(p_courses, '[]'::jsonb)) loop
    if c->>'cid' is null or c->>'data' is null or length(c->>'data') > 500000 then
      raise exception 'too_large';
    end if;
    insert into kursati.courses (username, cid, data, dev, updated_at) values (u, c->>'cid', c->>'data', p_dev, now())
    on conflict (username, cid) do update set data = excluded.data, dev = excluded.dev, updated_at = now();
  end loop;
  if (select count(*) from kursati.courses where username = u) > 500 then
    raise exception 'too_many_courses';
  end if;
end
$$;

-- ---------- permissions ----------

revoke all on schema kursati from public, anon, authenticated;
revoke all on all tables in schema kursati from public, anon, authenticated;
revoke execute on all functions in schema kursati from public, anon, authenticated;

grant execute on function
  public.app_signup(text, text),
  public.app_login(text, text),
  public.app_logout(text),
  public.app_pull(text),
  public.app_pull_courses(text, text[]),
  public.app_push(text, text, text, jsonb, text[])
to anon, authenticated;

notify pgrst, 'reload schema';
