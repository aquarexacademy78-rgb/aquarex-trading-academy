-- Aquarex Trading Academy: Supabase PostgreSQL schema
-- Run this in Supabase Dashboard > SQL Editor after creating a project.
-- This migration does NOT create a Supabase cloud project by itself.

create extension if not exists pgcrypto;

do $$ begin
  create type public.aquarex_user_role as enum ('student', 'admin');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.aquarex_registration_status as enum ('pending', 'approved', 'rejected');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.aquarex_enrollment_status as enum ('pending', 'active', 'revoked');
exception when duplicate_object then null; end $$;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  phone text not null default '',
  role public.aquarex_user_role not null default 'student',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.courses (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  title text not null,
  description text not null default '',
  is_premium boolean not null default true,
  is_published boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.registrations (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  course_id uuid references public.courses(id) on delete set null,
  note text not null default '',
  status public.aquarex_registration_status not null default 'pending',
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references public.profiles(id) on delete set null
);

create table if not exists public.enrollments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  course_id uuid not null references public.courses(id) on delete cascade,
  status public.aquarex_enrollment_status not null default 'pending',
  enrolled_at timestamptz not null default now(),
  unique(user_id, course_id)
);

create table if not exists public.lessons (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  title text not null,
  description text not null default '',
  video_url text,
  sort_order integer not null default 0,
  is_published boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.lesson_progress (
  user_id uuid not null references public.profiles(id) on delete cascade,
  lesson_id uuid not null references public.lessons(id) on delete cascade,
  completed boolean not null default false,
  updated_at timestamptz not null default now(),
  primary key(user_id, lesson_id)
);

create table if not exists public.live_sessions (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text not null default '',
  zoom_join_url text not null,
  starts_at timestamptz,
  is_published boolean not null default false,
  created_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now()
);

-- Keep updated_at current.
create or replace function public.aquarex_set_updated_at()
returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end; $$;

drop trigger if exists profiles_set_updated_at on public.profiles;
create trigger profiles_set_updated_at before update on public.profiles
for each row execute function public.aquarex_set_updated_at();

-- Automatically create a student profile whenever a user signs up through Supabase Auth.
create or replace function public.aquarex_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, phone, role)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', ''),
    coalesce(new.raw_user_meta_data ->> 'phone', ''),
    'student'
  ) on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists aquarex_on_auth_user_created on auth.users;
create trigger aquarex_on_auth_user_created
after insert on auth.users
for each row execute procedure public.aquarex_handle_new_user();

-- Security helper: checked by RLS policies; role cannot be self-assigned by students.
create or replace function public.aquarex_is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'admin'
  );
$$;

-- Seed the academy's initial course catalogue.
insert into public.courses (slug, title, description, is_premium, is_published) values
 ('ict', 'ICT', 'Market Structure, Liquidity, FVG, Order Blocks and Entry Models.', true, true),
 ('msnr', 'MSNR', 'Key Levels, QML, SBR, RBS, Support and Resistance.', true, true),
 ('smc', 'SMC', 'Smart Money, BOS, CHoCH, Liquidity and institutional concepts.', true, true),
 ('chart-patterns', 'Chart Patterns', 'Head and Shoulders, Double Tops, Triangles, Flags and Candlesticks.', true, true),
 ('risk-management', 'Risk Management', 'Position sizing, risk-to-reward, drawdown and trading journals.', true, true),
 ('trading-psychology', 'Trading Psychology', 'Discipline, FOMO, fear, greed and emotional control.', true, true)
on conflict (slug) do nothing;

-- Enable Row Level Security on all application tables.
alter table public.profiles enable row level security;
alter table public.courses enable row level security;
alter table public.registrations enable row level security;
alter table public.enrollments enable row level security;
alter table public.lessons enable row level security;
alter table public.lesson_progress enable row level security;
alter table public.live_sessions enable row level security;

-- Profiles: students see/update only their own profile; only admins can manage roles.
drop policy if exists "profile read own or admin" on public.profiles;
create policy "profile read own or admin" on public.profiles
for select to authenticated using (id = (select auth.uid()) or public.aquarex_is_admin());
drop policy if exists "profile update own safe fields or admin" on public.profiles;
create policy "profile update own safe fields or admin" on public.profiles
for update to authenticated
using (id = (select auth.uid()) or public.aquarex_is_admin())
with check ((id = (select auth.uid()) and role = 'student') or public.aquarex_is_admin());

-- Courses: published catalogue is visible; admins can manage all courses.
drop policy if exists "published courses readable" on public.courses;
create policy "published courses readable" on public.courses
for select to anon, authenticated using (is_published or public.aquarex_is_admin());
drop policy if exists "admins manage courses" on public.courses;
create policy "admins manage courses" on public.courses
for all to authenticated using (public.aquarex_is_admin()) with check (public.aquarex_is_admin());

-- Registration: signed-in students can submit and view their own requests; admins review all.
drop policy if exists "students create own registration" on public.registrations;
create policy "students create own registration" on public.registrations
for insert to authenticated with check (user_id = (select auth.uid()));
drop policy if exists "students view own registrations or admin" on public.registrations;
create policy "students view own registrations or admin" on public.registrations
for select to authenticated using (user_id = (select auth.uid()) or public.aquarex_is_admin());
drop policy if exists "admins manage registrations" on public.registrations;
create policy "admins manage registrations" on public.registrations
for update to authenticated using (public.aquarex_is_admin()) with check (public.aquarex_is_admin());

-- Enrollments: students can see their own; admins grant/revoke access.
drop policy if exists "students view own enrollments or admin" on public.enrollments;
create policy "students view own enrollments or admin" on public.enrollments
for select to authenticated using (user_id = (select auth.uid()) or public.aquarex_is_admin());
drop policy if exists "admins manage enrollments" on public.enrollments;
create policy "admins manage enrollments" on public.enrollments
for all to authenticated using (public.aquarex_is_admin()) with check (public.aquarex_is_admin());

-- Lessons: published free lessons are visible; premium lessons require active enrollment.
drop policy if exists "published accessible lessons" on public.lessons;
create policy "published accessible lessons" on public.lessons
for select to authenticated using (
  public.aquarex_is_admin() or (
    is_published and exists (
      select 1 from public.courses c
      where c.id = lessons.course_id and c.is_published
        and (not c.is_premium or exists (
          select 1 from public.enrollments e
          where e.course_id = c.id and e.user_id = (select auth.uid()) and e.status = 'active'
        ))
    )
  )
);
drop policy if exists "admins manage lessons" on public.lessons;
create policy "admins manage lessons" on public.lessons
for all to authenticated using (public.aquarex_is_admin()) with check (public.aquarex_is_admin());

-- Students manage their own progress only for lessons they can access; admins can view/manage all.
drop policy if exists "students read own progress or admin" on public.lesson_progress;
create policy "students read own progress or admin" on public.lesson_progress
for select to authenticated using (user_id = (select auth.uid()) or public.aquarex_is_admin());
drop policy if exists "students write own progress" on public.lesson_progress;
create policy "students write own progress" on public.lesson_progress
for insert to authenticated with check (
  user_id = (select auth.uid()) and exists (
    select 1 from public.lessons l join public.courses c on c.id = l.course_id
    where l.id = lesson_id and l.is_published and c.is_published
      and (not c.is_premium or exists (
        select 1 from public.enrollments e where e.course_id = c.id
        and e.user_id = (select auth.uid()) and e.status = 'active'
      ))
  )
);
drop policy if exists "students update own progress" on public.lesson_progress;
create policy "students update own progress" on public.lesson_progress
for update to authenticated using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));
drop policy if exists "admins manage progress" on public.lesson_progress;
create policy "admins manage progress" on public.lesson_progress
for all to authenticated using (public.aquarex_is_admin()) with check (public.aquarex_is_admin());

-- Zoom: only published sessions are visible to signed-in students; admins manage sessions.
drop policy if exists "students read published live sessions" on public.live_sessions;
create policy "students read published live sessions" on public.live_sessions
for select to authenticated using (is_published or public.aquarex_is_admin());
drop policy if exists "admins manage live sessions" on public.live_sessions;
create policy "admins manage live sessions" on public.live_sessions
for all to authenticated using (public.aquarex_is_admin()) with check (public.aquarex_is_admin());

-- IMPORTANT: Do not expose the Supabase service_role key in browser code.
-- After your own account signs up, promote it once from the SQL Editor:
-- update public.profiles set role = 'admin' where id = 'YOUR_AUTH_USER_UUID';
