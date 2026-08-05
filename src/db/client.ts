import postgres from 'postgres';

export type Sql = ReturnType<typeof postgres>;

export function criarClienteDb(url: string): Sql {
  return postgres(url, { max: 5, idle_timeout: 20, transform: { undefined: null } });
}
