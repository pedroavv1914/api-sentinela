// ATENÇÃO: os lookups deste arquivo desviam da política de endereço para
// alcançar o servidor local (loopback é bloqueado em produção). Eles testam o
// TRANSPORTE do safeFetch, não a política. A política é testada em
// ip-classifier.test.ts e guarded-lookup.test.ts, sempre com o lookup real.

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createSafeFetch } from '../../src/net/safe-fetch.js';
import { createGuardedLookup } from '../../src/net/guarded-lookup.js';
import { CollectorError } from '../../src/net/errors.js';

const lookupSemPolitica = (endereco: string) =>
  ((_h: string, _o: unknown, cb: (e: null, a: string, fam: number) => void) =>
    cb(null, endereco, 4)) as never;

let servidor: http.Server;
let base: string;
// O método chega ao servidor? Sem isto nada na suíte prova que `metodo` sai do
// input e entra na requisição — uma implementação que manda sempre GET passava.
let metodoRecebido: string | null = null;

beforeAll(async () => {
  servidor = http.createServer((req, res) => {
    metodoRecebido = req.method ?? null;
    if (req.url === '/ok') {
      res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'a=b' });
      res.end(JSON.stringify({ id: 1 }));
      return;
    }
    if (req.url === '/demora') {
      setTimeout(() => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
      }, 80);
      return;
    }
    if (req.url === '/eco-host') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ host: req.headers.host, auth: req.headers.authorization ?? null }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => servidor.listen(0, '127.0.0.1', r));
  // Hostname, não `127.0.0.1`: a Task 6 passou a validar host em IP literal
  // contra o classificador, e loopback literal é recusado na entrada, antes de
  // qualquer conexão. O lookup sem política fixa este nome em 127.0.0.1, então o
  // transporte segue exercido do mesmo jeito e nenhuma asserção muda.
  base = `http://alvo.exemplo.com:${(servidor.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => servidor.close(() => r()));
});

// Lookup real de política: usado só nos casos que falham antes de qualquer
// resolução (protocolo recusado, URL malformada) ou que provam o bloqueio.
const lookupDeTeste = createGuardedLookup((_h, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]));
const fetchDeTeste = createSafeFetch({
  lookup: lookupSemPolitica('127.0.0.1'),
  protocolosPermitidos: ['http:'],
});

describe('safeFetch — núcleo', () => {
  it('devolve status, tamanho e corpo', async () => {
    metodoRecebido = null;
    const r = await fetchDeTeste({ url: `${base}/ok`, metodo: 'GET' });
    expect(r.statusCode).toBe(200);
    expect(r.body).toBe('{"id":1}');
    expect(r.tamanhoBytes).toBe(8);
    expect(r.truncado).toBe(false);
    expect(metodoRecebido).toBe('GET');
  });

  it('mede a latência real da resposta', async () => {
    // `toBeGreaterThanOrEqual(0)` não testava nada: `latenciaMs: 0` fixo passava.
    // Contra um servidor que demora 80ms o número tem que refletir a espera.
    const r = await fetchDeTeste({ url: `${base}/demora`, metodo: 'GET' });
    expect(r.latenciaMs).toBeGreaterThanOrEqual(70);
    expect(r.latenciaMs).toBeLessThan(5_000);
  });

  it('persiste apenas headers da allowlist', async () => {
    const r = await fetchDeTeste({ url: `${base}/ok`, metodo: 'GET' });
    expect(r.headers['content-type']).toBe('application/json');
    expect(r.headers['set-cookie']).toBeUndefined();
  });

  it('envia o hostname no header Host mesmo conectando pelo IP', async () => {
    // Com um `base` em IP literal este teste não dizia nada: o Host esperado
    // era o próprio IP. Aqui o host da URL é um nome, o lookup fixa 127.0.0.1, e
    // o servidor local só responde se a conexão foi para o IP fixado — então uma
    // asserção prova as duas metades do contrato.
    const porta = (servidor.address() as AddressInfo).port;
    const r = await fetchDeTeste({ url: `http://alvo.exemplo.com:${porta}/eco-host`, metodo: 'GET' });
    expect(JSON.parse(r.body!).host).toBe(`alvo.exemplo.com:${porta}`);
  });

  it('repassa headers de requisição informados', async () => {
    const r = await fetchDeTeste({
      url: `${base}/eco-host`,
      metodo: 'GET',
      headers: { Authorization: 'Bearer x' },
    });
    expect(JSON.parse(r.body!).auth).toBe('Bearer x');
  });

  it('não devolve corpo em HEAD, e manda HEAD de verdade na requisição', async () => {
    metodoRecebido = null;
    const r = await fetchDeTeste({ url: `${base}/ok`, metodo: 'HEAD' });
    expect(r.body).toBeNull();
    expect(metodoRecebido).toBe('HEAD');
  });

  it('recusa http quando só https é permitido', async () => {
    const f = createSafeFetch({ lookup: lookupDeTeste });
    await expect(f({ url: 'http://exemplo.com', metodo: 'GET' })).rejects.toMatchObject({
      code: 'bloqueado',
    });
  });

  it('recusa URL malformada', async () => {
    const f = createSafeFetch({ lookup: lookupDeTeste });
    await expect(f({ url: 'não é url', metodo: 'GET' })).rejects.toMatchObject({
      code: 'url_invalida',
    });
  });

  it('bloqueia destino que resolve para IP interno', async () => {
    const lookupInterno = createGuardedLookup((_h, cb) => cb(null, [{ address: '10.0.0.5', family: 4 }]));
    const f = createSafeFetch({ lookup: lookupInterno, protocolosPermitidos: ['http:'] });
    const erro = await f({ url: 'http://interno.exemplo.com/x', metodo: 'GET' }).catch((e) => e);
    expect(erro).toBeInstanceOf(CollectorError);
    expect(erro.code).toBe('bloqueado');
  });

  it('resolve o DNS uma única vez por requisição (sem rebinding)', async () => {
    let chamadas = 0;
    const f = createSafeFetch({
      lookup: ((_h: string, _o: unknown, cb: (e: null, a: string, fam: number) => void) => {
        chamadas += 1;
        cb(null, '127.0.0.1', 4);
      }) as never,
      protocolosPermitidos: ['http:'],
    });
    const porta = (servidor.address() as AddressInfo).port;
    const r = await f({ url: `http://alvo.exemplo.com:${porta}/ok`, metodo: 'GET' });
    expect(r.statusCode).toBe(200);
    expect(chamadas).toBe(1);
  });

  it('não reconsulta o DNS mesmo com resolver que alterna público→interno', async () => {
    let chamadas = 0;
    const lookupAlternante = createGuardedLookup((_h, cb) => {
      chamadas += 1;
      cb(null, [{ address: chamadas === 1 ? '8.8.8.8' : '10.0.0.1', family: 4 }]);
    });
    const f = createSafeFetch({
      lookup: lookupAlternante,
      protocolosPermitidos: ['http:'],
      timeoutConexaoMs: 300,
    });
    const porta = (servidor.address() as AddressInfo).port;
    // Conexão para 8.8.8.8:porta falha (rede), e é isso que queremos: o ponto é
    // que o guarded lookup foi chamado UMA vez e o IP alternado nunca foi usado.
    await f({ url: `http://alvo.exemplo.com:${porta}/ok`, metodo: 'GET' }).catch(() => {});
    expect(chamadas).toBe(1);
  });
});
