-- BENKUM SHS LMS database schema
create extension if not exists pgcrypto;

do $$ begin
  create type public.school_role as enum ('owner','super_admin','admin','academic_admin','teacher','student','parent');
exception when duplicate_object then null; end $$;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  email text,
  role public.school_role,
  created_at timestamptz not null default now()
);

create table if not exists public.registration_codes (
  id uuid primary key default gen_random_uuid(),
  code_hash text not null unique,
  role public.school_role not null check (role in ('admin','academic_admin','teacher','student','parent')),
  max_uses integer not null default 1 check (max_uses between 1 and 100),
  uses integer not null default 0 check (uses >= 0),
  expires_at timestamptz not null,
  created_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);
create table if not exists public.classes (
  id uuid primary key default gen_random_uuid(), name text not null, level text, description text,
  created_by uuid references auth.users(id), created_at timestamptz default now()
);
create table if not exists public.subjects (
  id uuid primary key default gen_random_uuid(), name text not null, code text, class_name text,
  created_by uuid references auth.users(id), created_at timestamptz default now()
);
create table if not exists public.resources (
  id uuid primary key default gen_random_uuid(), title text not null, subject text, class_name text,
  resource_type text, url text, description text, created_by uuid references auth.users(id), created_at timestamptz default now()
);
create table if not exists public.assignments (
  id uuid primary key default gen_random_uuid(), title text not null, subject text, class_name text,
  due_date date, instructions text, created_by uuid references auth.users(id), created_at timestamptz default now()
);
create table if not exists public.assessments (
  id uuid primary key default gen_random_uuid(), title text not null, subject text, class_name text,
  assessment_type text, duration_minutes integer, total_marks numeric, instructions text,
  created_by uuid references auth.users(id), created_at timestamptz default now()
);
create table if not exists public.announcements (
  id uuid primary key default gen_random_uuid(), title text not null, audience text, body text,
  created_by uuid references auth.users(id), created_at timestamptz default now()
);
create table if not exists public.attendance (
  id uuid primary key default gen_random_uuid(), class_name text, attendance_date date,
  student_id uuid references auth.users(id), student_name text, status text, created_by uuid references auth.users(id),
  created_at timestamptz default now()
);
create table if not exists public.results (
  id uuid primary key default gen_random_uuid(), student_id uuid not null references auth.users(id),
  student_name text, subject text, assessment text, score numeric, total_marks numeric, feedback text,
  published boolean not null default false, created_by uuid references auth.users(id), created_at timestamptz default now()
);
create table if not exists public.parent_links (
  id uuid primary key default gen_random_uuid(), parent_id uuid not null references auth.users(id),
  student_id uuid not null references auth.users(id), relationship text, verified boolean not null default false,
  created_at timestamptz default now(), unique(parent_id,student_id)
);
create table if not exists public.questions (
  id uuid primary key default gen_random_uuid(), assessment_id uuid not null references public.assessments(id) on delete cascade,
  question_text text not null, question_type text not null, options jsonb, marks numeric not null default 1,
  answer_key jsonb, created_by uuid references auth.users(id), created_at timestamptz default now()
);
create table if not exists public.submissions (
  id uuid primary key default gen_random_uuid(), assessment_id uuid not null references public.assessments(id),
  student_id uuid not null references auth.users(id), answers jsonb not null default '{}',
  score numeric, submitted_at timestamptz, graded_at timestamptz, feedback text,
  unique(assessment_id,student_id)
);

create or replace function public.current_school_role()
returns public.school_role language sql stable security definer set search_path=public
as $$ select role from public.profiles where id=auth.uid() $$;

create or replace function public.is_staff()
returns boolean language sql stable security definer set search_path=public
as $$ select coalesce(public.current_school_role() in ('owner','super_admin','admin','academic_admin','teacher'),false) $$;

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path=public
as $$ select coalesce(public.current_school_role() in ('owner','super_admin','admin','academic_admin'),false) $$;

create or replace function public.create_registration_code(p_role public.school_role,p_max_uses integer default 1,p_expires_in_days integer default 14)
returns text language plpgsql security definer set search_path=public
as $$
declare raw_code text; safe_uses integer;
begin
  if public.current_school_role() not in ('owner','super_admin') then raise exception 'Only Super Administrators can create registration codes'; end if;
  if p_role not in ('admin','academic_admin','teacher','student','parent') then raise exception 'This role cannot be issued by registration code'; end if;
  safe_uses := greatest(1,least(coalesce(p_max_uses,1),100));
  raw_code := 'BENK-' || upper(substr(encode(gen_random_bytes(12),'hex'),1,12));
  insert into public.registration_codes(code_hash,role,max_uses,expires_at,created_by)
  values(encode(digest(raw_code,'sha256'),'hex'),p_role,safe_uses,now()+make_interval(days=>greatest(1,least(coalesce(p_expires_in_days,14),90))),auth.uid());
  return raw_code;
end $$;

create or replace function public.redeem_registration_code(p_code text)
returns public.school_role language plpgsql security definer set search_path=public
as $$
declare c public.registration_codes%rowtype; assigned_role public.school_role;
begin
  if auth.uid() is null then raise exception 'Sign in before redeeming a registration code'; end if;
  if exists(select 1 from public.profiles where id=auth.uid() and role is not null) then raise exception 'This account already has a school role'; end if;
  select * into c from public.registration_codes
  where code_hash=encode(digest(upper(trim(p_code)),'sha256'),'hex')
  for update;
  if not found then raise exception 'Invalid registration code'; end if;
  if c.revoked_at is not null then raise exception 'This registration code has been revoked'; end if;
  if c.expires_at <= now() then raise exception 'This registration code has expired'; end if;
  if c.uses >= c.max_uses then raise exception 'This registration code has reached its usage limit'; end if;
  update public.registration_codes set uses=uses+1 where id=c.id;
  insert into public.profiles(id,full_name,email,role)
  values(auth.uid(),coalesce(auth.jwt()->'user_metadata'->>'full_name',''),auth.jwt()->>'email',c.role)
  on conflict(id) do update set role=excluded.role;
  return c.role;
end $$;

alter table public.profiles enable row level security;
alter table public.registration_codes enable row level security;
do $$ declare t text; begin
 foreach t in array array['classes','subjects','resources','assignments','assessments','announcements','attendance','results','parent_links','questions','submissions'] loop
  execute format('alter table public.%I enable row level security',t);
 end loop;
end $$;

drop policy if exists profile_read_self_or_admin on public.profiles;
create policy profile_read_self_or_admin on public.profiles for select using (id=auth.uid() or public.current_school_role() in ('owner','super_admin','admin','academic_admin'));
drop policy if exists profile_update_self on public.profiles;
create policy profile_update_self on public.profiles for update using (id=auth.uid()) with check (id=auth.uid());

drop policy if exists registration_admin_read on public.registration_codes;
create policy registration_admin_read on public.registration_codes for select using (public.current_school_role() in ('owner','super_admin'));

-- Shared academic catalogue: authenticated school members can read; staff can create/update.
do $$ declare t text; begin
 foreach t in array array['classes','subjects','resources','assignments','assessments','announcements'] loop
  execute format('drop policy if exists %I on public.%I','school_read_'||t,t);
  execute format('create policy %I on public.%I for select to authenticated using (public.current_school_role() is not null)','school_read_'||t,t);
  execute format('drop policy if exists %I on public.%I','staff_insert_'||t,t);
  execute format('create policy %I on public.%I for insert to authenticated with check (public.is_staff() and created_by=auth.uid())','staff_insert_'||t,t);
  execute format('drop policy if exists %I on public.%I','staff_update_'||t,t);
  execute format('create policy %I on public.%I for update to authenticated using (public.is_staff()) with check (public.is_staff())','staff_update_'||t,t);
 end loop;
end $$;

drop policy if exists attendance_read on public.attendance;
create policy attendance_read on public.attendance for select to authenticated using (
 public.is_staff() or student_id=auth.uid() or exists(select 1 from public.parent_links l where l.parent_id=auth.uid() and l.student_id=attendance.student_id and l.verified)
);
drop policy if exists attendance_insert on public.attendance;
create policy attendance_insert on public.attendance for insert to authenticated with check(public.is_staff() and created_by=auth.uid());

drop policy if exists results_read on public.results;
create policy results_read on public.results for select to authenticated using (
 (public.is_staff()) or (student_id=auth.uid() and published) or exists(select 1 from public.parent_links l where l.parent_id=auth.uid() and l.student_id=results.student_id and l.verified and results.published)
);
drop policy if exists results_insert on public.results;
create policy results_insert on public.results for insert to authenticated with check(public.is_staff() and created_by=auth.uid());

drop policy if exists parent_links_read on public.parent_links;
create policy parent_links_read on public.parent_links for select to authenticated using(parent_id=auth.uid() or student_id=auth.uid() or public.is_admin());
drop policy if exists parent_links_admin on public.parent_links;
create policy parent_links_admin on public.parent_links for all to authenticated using(public.is_admin()) with check(public.is_admin());

drop policy if exists questions_read on public.questions;
create policy questions_read on public.questions for select to authenticated using(public.is_staff());
drop policy if exists questions_insert on public.questions;
create policy questions_insert on public.questions for insert to authenticated with check(public.is_staff() and created_by=auth.uid());

drop policy if exists submissions_student_or_staff_read on public.submissions;
create policy submissions_student_or_staff_read on public.submissions for select to authenticated using(student_id=auth.uid() or public.is_staff());
drop policy if exists submissions_student_insert on public.submissions;
create policy submissions_student_insert on public.submissions for insert to authenticated with check(student_id=auth.uid() and public.current_school_role()='student');
drop policy if exists submissions_staff_update on public.submissions;
create policy submissions_staff_update on public.submissions for update to authenticated using(public.is_staff()) with check(public.is_staff());

grant execute on function public.create_registration_code(public.school_role,integer,integer) to authenticated;
grant execute on function public.redeem_registration_code(text) to authenticated;

-- Create a profile row on new auth account creation. Role remains NULL until a valid invitation code is redeemed.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path=public
as $$ begin
 insert into public.profiles(id,full_name,email) values(new.id,coalesce(new.raw_user_meta_data->>'full_name',''),new.email)
 on conflict(id) do nothing;
 return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users for each row execute procedure public.handle_new_user();
