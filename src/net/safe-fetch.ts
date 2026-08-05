import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { LookupFunction } from 'node:net';
import { CollectorError } from './errors.js';
import { isPublicIp } from './ip-classifier.js';

const STATUS_REDIRECT = new Set([301, 302, 303, 307, 308]);

export const HEADERS_PERSISTIDOS = [
  'content-type',
  'content-length',
  'cache-control',
  'strict-transport-security',
  'access-control-allow-origin',
  'x-ratelimit-limit',
  'x-ratelimit-remaining',
  'retry-after',
  'location',
] as const;

export interface SafeFetchInput {
  url: string;
  metodo: 'GET' | 'HEAD';
  headers?: Record<string, string>;
}

export interface SafeFetchResult {
  statusCode: number;
  latenciaMs: number;
  tamanhoBytes: number;
  headers: Record<string, string>;
  body: string | null;
  truncado: boolean;
}

export interface SafeFetchConfig {
  lookup: LookupFunction;
  protocolosPermitidos?: string[];
  timeoutConexaoMs?: number;
  timeoutTotalMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
}

export type SafeFetch = (input: SafeFetchInput) => Promise<SafeFetchResult>;

export function createSafeFetch(config: SafeFetchConfig): SafeFetch {
  const protocolos = config.protocolosPermitidos ?? ['https:'];
  const timeoutConexaoMs = config.timeoutConexaoMs ?? 5_000;
  const timeoutTotalMs = config.timeoutTotalMs ?? 15_000;
  const maxBytes = config.maxBytes ?? 2_097_152;

  async function executarUmSalto(input: SafeFetchInput): Promise<SafeFetchResult> {
    let url: URL;
    try {
      url = new URL(input.url);
    } catch {
      throw new CollectorError('url_invalida', `URL não parseável: ${input.url}`);
    }

    if (!protocolos.includes(url.protocol)) {
      throw new CollectorError('bloqueado', `protocolo ${url.protocol} não permitido`);
    }

    // Host em IP literal não passa pelo `lookup` nenhuma vez (medido: 0 chamadas),
    // então sem esta checagem a política de endereço simplesmente não se aplica a
    // esses destinos e `https://169.254.169.254/…` conectaria no serviço de
    // metadados da nuvem. Fica aqui dentro, e não no laço, para valer em todo
    // salto de redirect e não só no primeiro.
    const literal = url.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(literal) !== 0) {
      if (!isPublicIp(literal)) {
        throw new CollectorError('bloqueado', `IP literal não permitido: ${literal}`);
      }
    } else {
      const ultimoRotulo = literal.split('.').pop() ?? '';
      if (/^(\d+|0x[0-9a-f]+)$/i.test(ultimoRotulo)) {
        throw new CollectorError('url_invalida', `hostname numérico não canônico: ${literal}`);
      }
    }

    const transporte = url.protocol === 'https:' ? https : http;
    // `autoSelectFamily` (default true no Node 22) chama o lookup com `all: true`
    // e espera um array de endereços; o guarded lookup responde um endereço só, e
    // sem isto todo destino com hostname morre em `Invalid IP address: undefined`.
    // Não é ajuste de performance: queremos um IP validado, não uma corrida entre
    // famílias — fixar um endereço é o objetivo do pin.
    const agente =
      url.protocol === 'https:'
        ? new https.Agent({ autoSelectFamily: false })
        : new http.Agent({ autoSelectFamily: false });
    const inicio = Date.now();

    return await new Promise<SafeFetchResult>((resolve, reject) => {
      // Compartilhada entre a resposta e a requisição: o desfecho é um só, e as
      // duas pontas emitem erro em fases diferentes da mesma coleta.
      let finalizado = false;

      const falhar = (err: Error) => {
        if (finalizado) return;
        finalizado = true;
        clearTimeout(temporizadorTotal);
        reject(
          err instanceof CollectorError
            ? err
            : new CollectorError('rede', `${err.name}: ${err.message} em ${url.hostname}`),
        );
      };

      const req = transporte.request(
        {
          protocol: url.protocol,
          hostname: url.hostname,
          port: url.port || (url.protocol === 'https:' ? 443 : 80),
          path: `${url.pathname}${url.search}`,
          method: input.metodo,
          headers: { host: url.host, ...(input.headers ?? {}) },
          lookup: config.lookup,
          agent: agente,
          servername: url.hostname,
          timeout: timeoutConexaoMs,
          // Nunca seguir redirecionamento automaticamente — Task 6 trata cada salto.
        },
        (res) => {
          const pedacos: Buffer[] = [];
          let bytes = 0;
          let truncado = false;

          const finalizar = () => {
            if (finalizado) return;
            finalizado = true;
            clearTimeout(temporizadorTotal);
            resolve({
              statusCode: res.statusCode ?? 0,
              latenciaMs: Date.now() - inicio,
              tamanhoBytes: bytes,
              headers: filtrarHeaders(res.headers),
              body: input.metodo === 'GET' ? Buffer.concat(pedacos).toString('utf8') : null,
              truncado,
            });
          };

          res.on('data', (pedaco: Buffer) => {
            bytes += pedaco.length;
            if (bytes > maxBytes) {
              truncado = true;
              res.destroy();
              finalizar();
              return;
            }
            if (input.metodo === 'GET') pedacos.push(pedaco);
          });

          res.on('end', finalizar);
          // `close` só finaliza no corte proposital. Incondicional, uma conexão
          // que cai no meio do corpo resolveria com corpo parcial e
          // `truncado: false` — observação que parece legítima e faz o detector
          // acusar campo sumido sem nada ter mudado na API. A idempotência do
          // corte é da flag `finalizado`, não daqui.
          res.on('close', () => {
            if (truncado) finalizar();
          });
          // Corpo interrompido é falha, nunca observação parcial. Medido no Node
          // 22.14: num corte no meio do corpo o `req` emite só 'close' — quem
          // carrega o ECONNRESET é o `res`. Sem este handler a promise fica
          // pendurada para sempre, porque `req.destroy()` depois do 'close' do
          // `req` é no-op e nem o timeout total a resgata.
          res.on('error', falhar);
        },
      );

      const temporizadorTotal = setTimeout(() => {
        req.destroy(new CollectorError('timeout', `estourou ${timeoutTotalMs}ms em ${url.hostname}`));
      }, timeoutTotalMs);

      req.on('timeout', () => {
        req.destroy(new CollectorError('timeout', `conexão não estabelecida em ${timeoutConexaoMs}ms`));
      });

      req.on('error', falhar);

      req.end();
    });
  }

  return async function safeFetch(input: SafeFetchInput): Promise<SafeFetchResult> {
    const maxRedirects = config.maxRedirects ?? 3;
    let urlAtual = input.url;
    let headersAtuais = input.headers ?? {};

    for (let salto = 0; salto <= maxRedirects; salto += 1) {
      const resultado = await executarUmSalto({ ...input, url: urlAtual, headers: headersAtuais });

      if (!STATUS_REDIRECT.has(resultado.statusCode)) return resultado;

      const destino = resultado.headers['location'];
      if (!destino) return resultado;

      let proxima: URL;
      try {
        proxima = new URL(destino, urlAtual);
      } catch {
        throw new CollectorError('url_invalida', `location não parseável: ${destino}`);
      }

      // Troca de host derruba credencial — nunca vazar token para destino novo.
      // Compara o host do salto que vem contra o host de AGORA: comparar contra o
      // host do salto anterior deixaria o primeiro pulo cross-host levar o token.
      if (proxima.host !== new URL(urlAtual).host) {
        headersAtuais = Object.fromEntries(
          Object.entries(headersAtuais).filter(([k]) => k.toLowerCase() !== 'authorization'),
        );
      }
      urlAtual = proxima.toString();
    }

    throw new CollectorError('bloqueado', `excedeu ${maxRedirects} redirecionamentos`);
  };
}

function filtrarHeaders(brutos: http.IncomingHttpHeaders): Record<string, string> {
  const saida: Record<string, string> = {};
  for (const nome of HEADERS_PERSISTIDOS) {
    const valor = brutos[nome];
    if (typeof valor === 'string') saida[nome] = valor;
  }
  return saida;
}
