-- =====================================================================
-- SEHTAK | صحتك — Supabase Schema & Row Level Security (Idempotent)
-- آمن للتشغيل المتكرر: لا يحذف أي جداول أو بيانات موجودة
-- =====================================================================

-- 1. جدول الأدوار (منفصل عن البروفايل لمنع التصعيد الذاتي للصلاحيات)
create table if not exists public.user_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'user' check (role in ('user', 'admin', 'super_admin')),
  updated_at timestamptz not null default now()
);

-- دالة آمنة للتحقق من الدور داخل سياسات RLS
create or replace function public.has_role(required_roles text[])
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.user_roles
    where user_id = auth.uid()
      and role = any(required_roles)
  );
$$;

-- 2. الملفات الشخصية
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  bio text default '',
  daily_water_target int not null default 8 check (daily_water_target between 4 and 20),
  preferred_lang text not null default 'ar' check (preferred_lang in ('ar', 'en')),
  updated_at timestamptz not null default now()
);

-- 3. سجلات المتابعة الخاصة بالمستخدم (العادات، المياه، الوجبات، النشاط، النوم، المواعيد)
create table if not exists public.health_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  log_type text not null check (log_type in ('habit', 'water', 'meal', 'activity', 'sleep', 'appointment')),
  title text not null,
  value_num numeric,
  log_date date not null default current_date,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- 4. المحتوى العام (المقالات، الوصفات، الإعلانات الداخلية)
create table if not exists public.articles (
  id uuid primary key default gen_random_uuid(),
  title_ar text not null,
  title_en text not null default '',
  category text not null default 'توعية',
  read_time text not null default '3 دقائق',
  summary text not null default '',
  body text not null,
  published boolean not null default true,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.recipes (
  id uuid primary key default gen_random_uuid(),
  title_ar text not null,
  title_en text not null default '',
  category text not null default 'متوازن',
  prep_time text not null default '15 دقيقة',
  ingredients jsonb not null default '[]'::jsonb,
  steps jsonb not null default '[]'::jsonb,
  published boolean not null default true,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.ads_config (
  id int primary key default 1,
  enabled boolean not null default true,
  headline text not null default 'منصة SEHTAK | صحتك مجانية بالكامل',
  body text not null default 'محتوى توعوي آمن لإدارة عاداتك اليومية والماء والنوم والنشاط بخصوصية كاملة.',
  cta text not null default 'استكشف المقالات',
  cta_route text not null default '#/articles',
  updated_by uuid references auth.users(id) on delete set null,
  updated_at timestamptz not null default now()
);

-- 5. سجل المراقبة والأمان (Audit Logs)
create table if not exists public.audit_logs (
  id bigserial primary key,
  actor_id uuid references auth.users(id) on delete set null,
  event_type text not null,
  target_table text,
  target_id text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- تفعيل RLS على جميع الجداول
alter table public.user_roles enable row level security;
alter table public.profiles enable row level security;
alter table public.health_logs enable row level security;
alter table public.articles enable row level security;
alter table public.recipes enable row level security;
alter table public.ads_config enable row level security;
alter table public.audit_logs enable row level security;

-- سياسات user_roles
drop policy if exists "roles_select_own_or_admin" on public.user_roles;
create policy "roles_select_own_or_admin" on public.user_roles
  for select using (user_id = auth.uid() or public.has_role(array['admin', 'super_admin']));

drop policy if exists "roles_super_admin_manage" on public.user_roles;
create policy "roles_super_admin_manage" on public.user_roles
  for all using (public.has_role(array['super_admin']))
  with check (public.has_role(array['super_admin']));

-- سياسات profiles
drop policy if exists "profiles_owner_all" on public.profiles;
create policy "profiles_owner_all" on public.profiles
  for all using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists "profiles_admin_read" on public.profiles;
create policy "profiles_admin_read" on public.profiles
  for select using (public.has_role(array['admin', 'super_admin']));

-- سياسات health_logs (خصوصية تامة: كل مستخدم يرى ويعدّل سجلاته فقط)
drop policy if exists "logs_owner_all" on public.health_logs;
create policy "logs_owner_all" on public.health_logs
  for all using (user_id = auth.uid()) with check (user_id = auth.uid());

-- سياسات articles (قراءة عامة للمنشور، كتابة للإدارة فقط)
drop policy if exists "articles_public_read" on public.articles;
create policy "articles_public_read" on public.articles
  for select using (published = true or public.has_role(array['admin', 'super_admin']));

drop policy if exists "articles_admin_write" on public.articles;
create policy "articles_admin_write" on public.articles
  for all using (public.has_role(array['admin', 'super_admin']))
  with check (public.has_role(array['admin', 'super_admin']));

-- سياسات recipes
drop policy if exists "recipes_public_read" on public.recipes;
create policy "recipes_public_read" on public.recipes
  for select using (published = true or public.has_role(array['admin', 'super_admin']));

drop policy if exists "recipes_admin_write" on public.recipes;
create policy "recipes_admin_write" on public.recipes
  for all using (public.has_role(array['admin', 'super_admin']))
  with check (public.has_role(array['admin', 'super_admin']));

-- سياسات ads_config
drop policy if exists "ads_public_read" on public.ads_config;
create policy "ads_public_read" on public.ads_config
  for select using (true);

drop policy if exists "ads_admin_write" on public.ads_config;
create policy "ads_admin_write" on public.ads_config
  for all using (public.has_role(array['admin', 'super_admin']))
  with check (public.has_role(array['admin', 'super_admin']));

-- سياسات audit_logs
drop policy if exists "audit_admin_read" on public.audit_logs;
create policy "audit_admin_read" on public.audit_logs
  for select using (public.has_role(array['admin', 'super_admin']));

drop policy if exists "audit_auth_insert" on public.audit_logs;
create policy "audit_auth_insert" on public.audit_logs
  for insert with check (auth.uid() is not null and (actor_id = auth.uid() or actor_id is null));

-- إدراج إعلان افتراضي آمن إن لم يكن موجوداً
insert into public.ads_config (id, enabled, headline, body, cta, cta_route)
values (
  1, true,
  'SEHTAK | صحتك — مجانية بالكامل 100%',
  'تابع عاداتك، المياه، الوجبات المتوازنة، النوم، والمواعيد في بيئة آمنة ومحمية بـ Supabase RLS.',
  'استكشف المقالات', '#/articles'
)
on conflict (id) do nothing;

-- بعد تسجيل أول حساب، عيّن نفسك super_admin يدوياً من SQL Editor:
-- insert into public.user_roles (user_id, role)
-- select id, 'super_admin' from auth.users where email = 'your-email@example.com'
-- on conflict (user_id) do update set role = 'super_admin';
