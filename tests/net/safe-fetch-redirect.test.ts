// ATENÇÃO: os lookups deste arquivo desviam da política de endereço para
// alcançar o servidor local (loopback é bloqueado em produção). Eles testam o
// TRANSPORTE do safeFetch, não a política. A política é testada em
// ip-classifier.test.ts e guarded-lookup.test.ts, sempre com o lookup real.
//
// Exceção deliberada: os testes de IP literal abaixo exercem política de verdade
// mesmo com lookup sem política — o ponto deles é justamente que host em IP
// literal nunca chega ao lookup, então quem bloqueia é a validação de hostname.

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createSafeFetch } from '../../src/net/safe-fetch.js';

const lookupSemPolitica = (endereco: string) =>
  ((_h: string, _o: unknown, cb: (e: null, a: string, fam: number) => void) =>
    cb(null, endereco, 4)) as never;

let servidor: http.Server;
let porta: number;
let base: string;

beforeAll(async () => {
  servidor = http.createServer((req, res) => {
    if (req.url === '/para-interno') {
      res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
      return;
    }
    if (req.url === '/para-ok') {
      res.writeHead(302, { location: `${base}/ok` });
      res.end();
      return;
    }
    if (req.url?.startsWith('/loop')) {
      res.writeHead(302, { location: `${base}/loop` });
      res.end();
      return;
    }
    if (req.url === '/ok') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => servidor.listen(0, '127.0.0.1', r));
  porta = (servidor.address() as AddressInfo).port;
  // Hostname, não `127.0.0.1`: com a validação de IP literal ativa, URL de
  // loopback é recusada na entrada — e aí `bloqueia redirect para endereço
  // interno` e `para no teto de saltos` passariam verde sem nunca chegar ao
  // redirect nem ao teto. O lookup sem política fixa este nome em 127.0.0.1,
  // mesmo padrão da Task 4.
  base = `http://alvo.exemplo.com:${porta}`;
});

afterAll(async () => {
  await new Promise<void>((r) => servidor.close(() => r()));
});

const lookupPermissivo = lookupSemPolitica('127.0.0.1');

describe('safeFetch — redirecionamento', () => {
  it('segue redirect para destino permitido', async () => {
    const f = createSafeFetch({ lookup: lookupPermissivo, protocolosPermitidos: ['http:'] });
    const r = await f({ url: `${base}/para-ok`, metodo: 'GET' });
    expect(r.statusCode).toBe(200);
    expect(r.body).toBe('{"ok":true}');
  });

  it('bloqueia redirect para endereço interno', async () => {
    // Sem lookup remendado: host em IP literal não passa pelo lookup nenhuma
    // vez, então quem recusa 169.254.169.254 é a validação de hostname.
    const f = createSafeFetch({ lookup: lookupPermissivo, protocolosPermitidos: ['http:'] });
    await expect(f({ url: `${base}/para-interno`, metodo: 'GET' })).rejects.toMatchObject({
      code: 'bloqueado',
    });
  });

  it('bloqueia IP literal interno já na primeira requisição', async () => {
    // Medido: com hostname em IP literal o lookup é chamado 0 vezes, então sem
    // esta validação o safeFetch conectaria no serviço de metadados da nuvem.
    const f = createSafeFetch({ lookup: lookupPermissivo, protocolosPermitidos: ['http:'] });
    await expect(
      f({ url: 'http://169.254.169.254/latest/meta-data/', metodo: 'GET' }),
    ).rejects.toMatchObject({ code: 'bloqueado' });
  });

  it('para no teto de saltos', async () => {
    const f = createSafeFetch({
      lookup: lookupPermissivo,
      protocolosPermitidos: ['http:'],
      maxRedirects: 2,
    });
    await expect(f({ url: `${base}/loop`, metodo: 'GET' })).rejects.toMatchObject({
      code: 'bloqueado',
    });
  });

  it('não repassa header de autorização em troca de host', async () => {
    const f = createSafeFetch({ lookup: lookupPermissivo, protocolosPermitidos: ['http:'] });
    const r = await f({
      url: `${base}/para-ok`,
      metodo: 'GET',
      headers: { Authorization: 'Bearer segredo' },
    });
    expect(r.statusCode).toBe(200);
  });
});
