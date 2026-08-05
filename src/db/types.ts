import type { Shape } from '../normalize/shape.js';

export interface ApiRow {
  id: string;
  tenant_id: string;
  nome: string;
  base_url: string;
  host: string;
  status: 'pendente' | 'calibrando' | 'ativa' | 'pausada';
  metodo_verificacao: 'dns_txt' | 'header';
  token_verificacao: string;
  verificado_em: Date | null;
}

export interface EndpointRow {
  id: string;
  api_id: string;
  metodo: 'GET' | 'HEAD';
  caminho: string;
  query: Record<string, string>;
  intervalo_seg: number;
  fase: 'calibracao' | 'ativo' | 'pausado';
  proxima_coleta_em: Date;
}

export interface CredentialRow {
  id: string;
  api_id: string;
  header_name: string;
  valor_cifrado: Buffer;
  sufixo_visivel: string;
}

export interface ObservationInsert {
  endpoint_id: string;
  status_code: number | null;
  latencia_ms: number | null;
  tamanho_bytes: number | null;
  truncado: boolean;
  headers: Record<string, string>;
  shape: Shape | null;
  shape_hash: string | null;
  erro_rede: string | null;
}

export function montarUrlDoEndpoint(api: ApiRow, endpoint: EndpointRow): string {
  const base = api.base_url.replace(/\/+$/, '');
  const caminho = endpoint.caminho.startsWith('/') ? endpoint.caminho : `/${endpoint.caminho}`;
  const url = new URL(`${base}${caminho}`);
  for (const [chave, valor] of Object.entries(endpoint.query)) {
    url.searchParams.set(chave, valor);
  }
  return url.toString();
}
