create type api_status as enum ('pendente', 'calibrando', 'ativa', 'pausada');
create type metodo_verificacao as enum ('dns_txt', 'header');
create type endpoint_fase as enum ('calibracao', 'ativo', 'pausado');
create type metodo_http as enum ('GET', 'HEAD');

create table apis (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references auth.users(id) on delete cascade,
  nome text not null,
  base_url text not null check (base_url like 'https://%'),
  host text not null,
  status api_status not null default 'pendente',
  metodo_verificacao metodo_verificacao not null default 'dns_txt',
  token_verificacao text not null,
  verificado_em timestamptz,
  criado_em timestamptz not null default now()
);
create index apis_tenant_idx on apis (tenant_id);

create table api_credentials (
  id uuid primary key default gen_random_uuid(),
  api_id uuid not null references apis(id) on delete cascade,
  header_name text not null,
  valor_cifrado bytea not null,
  sufixo_visivel text not null,
  criado_em timestamptz not null default now()
);
create unique index api_credentials_api_idx on api_credentials (api_id);

create table endpoints (
  id uuid primary key default gen_random_uuid(),
  api_id uuid not null references apis(id) on delete cascade,
  metodo metodo_http not null default 'GET',
  caminho text not null,
  query jsonb not null default '{}'::jsonb,
  intervalo_seg int not null default 60 check (intervalo_seg >= 60),
  fase endpoint_fase not null default 'calibracao',
  calibracao_ate timestamptz not null default now() + interval '7 days',
  proxima_coleta_em timestamptz not null default now(),
  criado_em timestamptz not null default now()
);
create index endpoints_devidos_idx on endpoints (proxima_coleta_em) where fase <> 'pausado';

create table observations (
  id bigserial primary key,
  endpoint_id uuid not null references endpoints(id) on delete cascade,
  coletado_em timestamptz not null default now(),
  status_code int,
  latencia_ms int,
  tamanho_bytes int,
  truncado boolean not null default false,
  headers jsonb not null default '{}'::jsonb,
  shape jsonb,
  shape_hash text,
  erro_rede text
);
create index observations_endpoint_tempo_idx on observations (endpoint_id, coletado_em desc);

alter table apis enable row level security;
alter table api_credentials enable row level security;
alter table endpoints enable row level security;
alter table observations enable row level security;

create policy apis_do_dono on apis
  for all using (tenant_id = auth.uid());

create policy endpoints_do_dono on endpoints
  for all using (exists (select 1 from apis a where a.id = endpoints.api_id and a.tenant_id = auth.uid()));

create policy observations_do_dono on observations
  for select using (exists (
    select 1 from endpoints e join apis a on a.id = e.api_id
    where e.id = observations.endpoint_id and a.tenant_id = auth.uid()));

-- Credencial nunca é legível por cliente. Só o coletor, com service role.
create policy credenciais_nenhum_acesso on api_credentials
  for all using (false);
