# BENKUM SHS Learning Management System

A configurable full-stack LMS starter for Benkum Senior High School.

## Included
- React + Vite web application
- Supabase authentication and PostgreSQL database integration
- School roles: owner, super_admin, admin, academic_admin, teacher, student, parent
- Super-admin-issued registration codes with role, usage limit and expiry
- Classes, subjects, resources, assignments, assessments, announcements, attendance, results and parent-child links
- Role-aware dashboard and navigation
- SQL schema and row-level security policies

## Important
This is a source-code package, not a hosted website. It has not been deployed and it does not contain live database credentials. A Supabase project and hosting account must be configured before public use.

## Setup
1. Install Node.js 20 or newer.
2. Create a Supabase project.
3. In Supabase SQL Editor, run `supabase/schema.sql`.
4. Copy `.env.example` to `.env` and enter your Supabase project URL and anon key.
5. Run:

   ```bash
   npm install
   npm run dev
   ```

6. For production, build with `npm run build` and deploy the `dist` folder to a hosting provider.

## First Super Administrator
For security, the SQL does not create a public Super Admin registration path. Create the first trusted account through Supabase Authentication, then use the Supabase SQL Editor as the project owner to assign the role:

```sql
insert into public.profiles (id, full_name, email, role)
select id, 'Benkum LMS Super Administrator', email, 'super_admin'
from auth.users
where email = 'YOUR-ADMIN-EMAIL'
on conflict (id) do update set role = 'super_admin';
```

Replace the email with the verified administrator account. Never share the Supabase service-role key in the browser or with ordinary users.

## Registration-code workflow
- Super Admin signs in.
- Super Admin creates a code and selects the role, maximum uses and expiry.
- The intended member creates/signs into their Supabase account.
- The member enters the code in the registration panel.
- The database function validates and redeems it atomically, then assigns the approved role.

## Production checklist
- Configure email confirmation and password reset in Supabase Auth.
- Restrict Super Admin assignment to trusted project owners.
- Configure backups, SMTP, school domain, privacy notice and retention policy.
- Test all role-based access policies using separate test accounts.
- Add a secure exam delivery workflow and server-side grading before conducting high-stakes examinations.
