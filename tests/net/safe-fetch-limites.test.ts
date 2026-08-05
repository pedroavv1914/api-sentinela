// ATENÇÃO: os lookups deste arquivo desviam da política de endereço para
// alcançar o servidor local (loopback é bloqueado em produção). Eles testam o
// TRANSPORTE do safeFetch, não a política. A política é testada em
// ip-classifier.test.ts e guarded-lookup.test.ts, sempre com o lookup real.

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createSafeFetch } from '../../src/net/safe-fetch.js';

const lookupSemPolitica = (endereco: string) =>
  ((_h: string, _o: unknown, cb: (e: null, a: string, fam: number) => void) =>
    cb(null, endereco, 4)) as never;

let servidor: http.Server;
let base: string;
let bytesEnviados = 0;

beforeAll(async () => {
  servidor = http.createServer((req, res) => {
    if (req.url === '/gigante') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      const pedaco = Buffer.alloc(64 * 1024, 0x61);
      let parou = false;
      res.on('close', () => { parou = true; });
      const enviar = () => {
        if (parou || bytesEnviados > 20 * 1024 * 1024) return void res.end();
        bytesEnviados += pedaco.length;
        if (res.write(pedaco)) setImmediate(enviar);
        else res.once('drain', enviar);
      };
      enviar();
      return;
    }
    // Sem `content-length` → o Node responde em chunked. Não existe header em
    // que confiar, então a contagem de bytes é a única fonte de verdade.
    if (req.url === '/chunked') {
      res.writeHead(200, { 'content-type': 'application/json' });
      for (let i = 0; i < 10; i += 1) res.write(Buffer.alloc(1_000, 0x63));
      res.end();
      return;
    }
    if (req.url === '/mente-content-length') {
      res.writeHead(200, { 'content-length': '5' });
      res.end(Buffer.alloc(300_000, 0x62));
      return;
    }
    if (req.url === '/corta-no-meio') {
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': '1000' });
      res.write(Buffer.alloc(200, 0x63));
      setTimeout(() => res.socket?.destroy(), 20);
      return;
    }
    if (req.url === '/lento') {
      setTimeout(() => { res.writeHead(200); res.end('tarde'); }, 3_000);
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

const criar = (maxBytes: number, timeoutTotalMs = 15_000) =>
  createSafeFetch({
    lookup: lookupSemPolitica('127.0.0.1'),
    protocolosPermitidos: ['http:'],
    maxBytes,
    timeoutTotalMs,
  });

describe('safeFetch — limites de recurso', () => {
  it('corta o corpo no teto e marca truncado', async () => {
    const r = await criar(1_048_576)({ url: `${base}/gigante`, metodo: 'GET' });
    expect(r.truncado).toBe(true);
    expect(r.tamanhoBytes).toBeLessThan(2_000_000);
  });

  it('encerra a conexão em vez de drenar o stream inteiro', async () => {
    bytesEnviados = 0;
    await criar(262_144)({ url: `${base}/gigante`, metodo: 'GET' });
    await new Promise((r) => setTimeout(r, 200));
    expect(bytesEnviados).toBeLessThan(10 * 1024 * 1024);
  });

  it('conta bytes que chegam, sem header em que confiar', async () => {
    const r = await criar(1_048_576)({ url: `${base}/chunked`, metodo: 'GET' });
    expect(r.headers['content-length']).toBeUndefined();
    expect(r.tamanhoBytes).toBe(10_000);
    expect(r.body!.length).toBe(10_000);
    expect(r.truncado).toBe(false);
  });

  it('corpo mal enquadrado vira erro de rede', async () => {
    // `content-length: 5` com 300 KB no fio: o parser encerra o corpo em 5 bytes
    // e lê o resto como resposta nova (HPE_INVALID_CONSTANT). Tem que falhar
    // fechado — se entrasse como observação, o shape amputado viraria "campo
    // sumiu" e o detector abriria incidente que não existe.
    await expect(
      criar(1_048_576)({ url: `${base}/mente-content-length`, metodo: 'GET' }),
    ).rejects.toMatchObject({ code: 'rede' });
  });

  it('rejeita quando a conexão cai no meio do corpo', async () => {
    await expect(
      criar(1_048_576)({ url: `${base}/corta-no-meio`, metodo: 'GET' }),
    ).rejects.toMatchObject({ code: 'rede' });
  });

  it('estoura timeout total em resposta lenta', async () => {
    await expect(
      criar(1_048_576, 500)({ url: `${base}/lento`, metodo: 'GET' }),
    ).rejects.toMatchObject({ code: 'timeout' });
  });
});
