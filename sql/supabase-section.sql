-- Run once in a new, dedicated Supabase project, not on a shared CARIZON database.
begin;
create table public.section_private_documents (
    scope text primary key check (scope = 'admission' or scope ~ '^report:[0-9a-f]{64}$'),
    revision uuid not null,
    snapshot text not null check (octet_length(snapshot) <= 4194304 and jsonb_typeof(snapshot::jsonb) = 'object')
);
alter table public.section_private_documents enable row level security;
revoke all on table public.section_private_documents from public, anon, authenticated, service_role;
grant select, insert, update on table public.section_private_documents to service_role;
commit;
