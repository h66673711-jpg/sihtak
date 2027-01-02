-- SEHTAK | صحتك — Supabase Schema, RLS, MFA/AAL2 & Admin RPC
create extension if not exists "pgcrypto";

create table if not exists public.user_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'user' check (role in ('user', 'admin', 'super_admin')),
  updated_at timestamptz not null default now()
);

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  bio text not null default '',
  daily_water_target int not null default 8 check (daily_water_target between 1 and 30),
  preferred_lang text not null default 'ar' check (preferred_lang in ('ar', 'en')),
  updated_at timestamptz not null default now()
);

create table if not exists public.health_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  log_type text not null check (log_type in ('habit', 'water', 'meal', 'activity', 'sleep', 'appointment')),
  title text not null check (char_length(trim(title)) > 0),
  value_num numeric not null default 0,
  log_date date not null default current_date,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists idx_health_logs_user_date on public.health_logs(user_id, log_date desc);

create table if not exists public.articles (
  id uuid primary key default gen_random_uuid(),
  title_ar text not null,
  title_en text not null default '',
  category text not null default 'توعية',
  read_time text not null default '3 دقائق',
  summary text not null default '',
  body text not null default '',
  published boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.recipes (
  id uuid primary key default gen_random_uuid(),
  title_ar text not null,
  title_en text not null default '',
  category text not null default 'متوازن',
  prep_time text not null default '15 دقيقة',
  ingredients jsonb not null default '[]'::jsonb,
  steps jsonb not null default '[]'::jsonb,
  published boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.ads_config (
  id int primary key check (id = 1),
  enabled boolean not null default true,
  headline text not null default 'SEHTAK | صحتك',
  body text not null default 'منصة توعية صحية مجانية بالكامل.',
  cta text not null default 'استكشف المقالات',
  cta_route text not null default '#/articles',
  updated_at timestamptz not null default now()
);
insert into public.ads_config (id) values (1) on conflict (id) do nothing;

create table if not exists public.audit_logs (
  id bigserial primary key,
  actor_user_id uuid references auth.users(id) on delete set null,
  action text not null,
  target_table text not null,
  target_id text not null default '',
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create or replace function public.is_aal2()
returns boolean language sql stable set search_path = public, auth
as $$ select coalesce((auth.jwt() ->> 'aal') = 'aal2', false); $$;

create or replace function public.user_role(p_uid uuid)
returns text language sql stable security definer set search_path = public
as $$ select coalesce((select role from public.user_roles where user_id = p_uid), 'user'); $$;

create or replace function public.is_admin_aal2()
returns boolean language sql stable security definer set search_path = public, auth
as $$ select (auth.uid() is not null and public.is_aal2() and public.user_role(auth.uid()) in ('admin', 'super_admin')); $$;

create or replace function public.is_super_admin_aal2()
returns boolean language sql stable security definer set search_path = public, auth
as $$ select (auth.uid() is not null and public.is_aal2() and public.user_role(auth.uid()) = 'super_admin'); $$;

create or replace function public.guard_last_super_admin()
returns trigger language plpgsql security definer set search_path = public
as $$
declare v_remaining int;
begin
  perform pg_advisory_xact_lock(918273645);
  if tg_op = 'DELETE' then
    if old.role = 'super_admin' then
      select count(*) into v_remaining from public.user_roles where role = 'super_admin' and user_id <> old.user_id;
      if v_remaining < 1 then raise exception 'CANNOT_REMOVE_LAST_SUPER_ADMIN'; end if;
    end if;
    return old;
  elsif tg_op = 'UPDATE' then
    if old.role = 'super_admin' and new.role <> 'super_admin' then
      select count(*) into v_remaining from public.user_roles where role = 'super_admin' and user_id <> old.user_id;
      if v_remaining < 1 then raise exception 'CANNOT_DEMOTE_LAST_SUPER_ADMIN'; end if;
    end if;
    return new;
  end if;
  return null;
end;
$$;

drop trigger if exists trg_guard_last_super_admin on public.user_roles;
create trigger trg_guard_last_super_admin before update or delete on public.user_roles
for each row execute function public.guard_last_super_admin();

alter table public.user_roles enable row level security;
alter table public.profiles enable row level security;
alter table public.health_logs enable row level security;
alter table public.articles enable row level security;
alter table public.recipes enable row level security;
alter table public.ads_config enable row level security;
alter table public.audit_logs enable row level security;

drop policy if exists "user_roles_select_own_or_admin" on public.user_roles;
create policy "user_roles_select_own_or_admin" on public.user_roles for select using (user_id = auth.uid() or public.is_admin_aal2());

drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own" on public.profiles for select using (id = auth.uid());
drop policy if exists "profiles_insert_own" on public.profiles;
create policy "profiles_insert_own" on public.profiles for insert with check (id = auth.uid());
drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own" on public.profiles for update using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists "health_logs_all_own" on public.health_logs;
create policy "health_logs_all_own" on public.health_logs for all using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists "articles_select_published" on public.articles;
create policy "articles_select_published" on public.articles for select using (published = true or public.is_admin_aal2());

drop policy if exists "recipes_select_published" on public.recipes;
create policy "recipes_select_published" on public.recipes for select using (published = true or public.is_admin_aal2());

drop policy if exists "ads_config_select_public" on public.ads_config;
create policy "ads_config_select_public" on public.ads_config for select using (true);

drop policy if exists "audit_logs_select_admin_aal2" on public.audit_logs;
create policy "audit_logs_select_admin_aal2" on public.audit_logs for select using (public.is_admin_aal2());

create or replace function public.admin_get_stats()
returns jsonb language plpgsql security definer set search_path = public, auth
as $$
declare v_stats jsonb;
begin
  if not public.is_admin_aal2() then raise exception 'FORBIDDEN_ADMIN_AAL2_REQUIRED'; end if;
  select jsonb_build_object(
    'profiles_count', (select count(*) from public.profiles),
    'health_logs_count', (select count(*) from public.health_logs),
    'articles_published', (select count(*) from public.articles where published = true),
    'recipes_published', (select count(*) from public.recipes where published = true),
    'audit_logs_count', (select count(*) from public.audit_logs)
  ) into v_stats;
  insert into public.audit_logs (actor_user_id, action, target_table, target_id, details)
  values (auth.uid(), 'admin_get_stats', 'system', 'stats', '{}'::jsonb);
  return v_stats;
end;
$$;

create or replace function public.admin_set_user_role(p_target_user_id uuid, p_role text)
returns void language plpgsql security definer set search_path = public, auth
as $$
begin
  if not public.is_super_admin_aal2() then raise exception 'FORBIDDEN_SUPER_ADMIN_AAL2_REQUIRED'; end if;
  if p_role not in ('user', 'admin', 'super_admin') then raise exception 'INVALID_ROLE'; end if;
  perform pg_advisory_xact_lock(918273645);
  insert into public.user_roles (user_id, role, updated_at) values (p_target_user_id, p_role, now())
  on conflict (user_id) do update set role = excluded.role, updated_at = now();
  insert into public.audit_logs (actor_user_id, action, target_table, target_id, details)
  values (auth.uid(), 'admin_set_user_role', 'user_roles', p_target_user_id::text, jsonb_build_object('role', p_role));
end;
$$;

create or replace function public.admin_upsert_ad_config(p_enabled boolean, p_headline text, p_body text, p_cta text, p_cta_route text)
returns void language plpgsql security definer set search_path = public, auth
as $$
begin
  if not public.is_admin_aal2() then raise exception 'FORBIDDEN_ADMIN_AAL2_REQUIRED'; end if;
  update public.ads_config
  set enabled = coalesce(p_enabled, true),
      headline = coalesce(nullif(trim(p_headline), ''), 'SEHTAK | صحتك'),
      body = coalesce(p_body, ''),
      cta = coalesce(nullif(trim(p_cta), ''), 'استكشف المقالات'),
      cta_route = coalesce(nullif(trim(p_cta_route), ''), '#/articles'),
      updated_at = now()
  where id = 1;
  insert into public.audit_logs (actor_user_id, action, target_table, target_id, details)
  values (auth.uid(), 'admin_upsert_ad_config', 'ads_config', '1', jsonb_build_object('enabled', p_enabled));
end;
$$;

create or replace function public.admin_upsert_article(p_id uuid, p_title_ar text, p_title_en text, p_category text, p_read_time text, p_summary text, p_body text, p_published boolean)
returns uuid language plpgsql security definer set search_path = public, auth
as $$
declare v_id uuid;
begin
  if not public.is_admin_aal2() then raise exception 'FORBIDDEN_ADMIN_AAL2_REQUIRED'; end if;
  if p_id is null then
    insert into public.articles (title_ar, title_en, category, read_time, summary, body, published)
    values (trim(p_title_ar), coalesce(p_title_en, ''), coalesce(p_category, 'توعية'), coalesce(p_read_time, '3 دقائق'), coalesce(p_summary, ''), coalesce(p_body, ''), coalesce(p_published, true))
    returning id into v_id;
  else
    update public.articles set title_ar = trim(p_title_ar), title_en = coalesce(p_title_en, ''), category = coalesce(p_category, 'توعية'), read_time = coalesce(p_read_time, '3 دقائق'), summary = coalesce(p_summary, ''), body = coalesce(p_body, ''), published = coalesce(p_published, true), updated_at = now()
    where id = p_id returning id into v_id;
  end if;
  insert into public.audit_logs (actor_user_id, action, target_table, target_id, details)
  values (auth.uid(), 'admin_upsert_article', 'articles', coalesce(v_id::text, ''), jsonb_build_object('published', p_published));
  return v_id;
end;
$$;

create or replace function public.admin_upsert_recipe(p_id uuid, p_title_ar text, p_title_en text, p_category text, p_prep_time text, p_ingredients jsonb, p_steps jsonb, p_published boolean)
returns uuid language plpgsql security definer set search_path = public, auth
as $$
declare v_id uuid;
begin
  if not public.is_admin_aal2() then raise exception 'FORBIDDEN_ADMIN_AAL2_REQUIRED'; end if;
  if p_id is null then
    insert into public.recipes (title_ar, title_en, category, prep_time, ingredients, steps, published)
    values (trim(p_title_ar), coalesce(p_title_en, ''), coalesce(p_category, 'متوازن'), coalesce(p_prep_time, '15 دقيقة'), coalesce(p_ingredients, '[]'::jsonb), coalesce(p_steps, '[]'::jsonb), coalesce(p_published, true))
    returning id into v_id;
  else
    update public.recipes set title_ar = trim(p_title_ar), title_en = coalesce(p_title_en, ''), category = coalesce(p_category, 'متوازن'), prep_time = coalesce(p_prep_time, '15 دقيقة'), ingredients = coalesce(p_ingredients, '[]'::jsonb), steps = coalesce(p_steps, '[]'::jsonb), published = coalesce(p_published, true), updated_at = now()
    where id = p_id returning id into v_id;
  end if;
  insert into public.audit_logs (actor_user_id, action, target_table, target_id, details)
  values (auth.uid(), 'admin_upsert_recipe', 'recipes', coalesce(v_id::text, ''), jsonb_build_object('published', p_published));
  return v_id;
end;
$$;

revoke all on all tables in schema public from anon, authenticated;
grant select on public.articles, public.recipes, public.ads_config to anon, authenticated;
grant select, insert, update on public.profiles to authenticated;
grant select, insert, update, delete on public.health_logs to authenticated;
grant select on public.user_roles to authenticated;
grant select on public.audit_logs to authenticated;

revoke all on all functions in schema public from public, anon;
grant execute on function public.admin_get_stats() to authenticated;
grant execute on function public.admin_set_user_role(uuid, text) to authenticated;
grant execute on function public.admin_upsert_ad_config(boolean, text, text, text, text) to authenticated;
grant execute on function public.admin_upsert_article(uuid, text, text, text, text, text, text, boolean) to authenticated;
grant execute on function public.admin_upsert_recipe(uuid, text, text, text, text, jsonb, jsonb, boolean) to authenticated;
