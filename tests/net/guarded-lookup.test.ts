import { describe, expect, it } from 'vitest';
import { createGuardedLookup, type DnsResolver } from '../../src/net/guarded-lookup.js';
import { CollectorError, MENSAGEM_PUBLICA } from '../../src/net/errors.js';

function resolverFalso(addrs: Array<{ address: string; family: number }>): DnsResolver {
  return (_hostname, cb) => cb(null, addrs);
}

describe('createGuardedLookup', () => {
  it('devolve o primeiro endereço público', async () => {
    const lookup = createGuardedLookup(resolverFalso([{ address: '8.8.8.8', family: 4 }]));
    const resultado = await new Promise<string>((resolve, reject) => {
      lookup('exemplo.com', {}, (err, address) => (err ? reject(err) : resolve(String(address))));
    });
    expect(resultado).toBe('8.8.8.8');
  });

  it('descarta endereços internos e usa o público restante', async () => {
    const lookup = createGuardedLookup(
      resolverFalso([
        { address: '127.0.0.1', family: 4 },
        { address: '1.1.1.1', family: 4 },
      ]),
    );
    const resultado = await new Promise<string>((resolve, reject) => {
      lookup('exemplo.com', {}, (err, address) => (err ? reject(err) : resolve(String(address))));
    });
    expect(resultado).toBe('1.1.1.1');
  });

  it('falha com CollectorError bloqueado quando só há endereço interno', async () => {
    const lookup = createGuardedLookup(resolverFalso([{ address: '169.254.169.254', family: 4 }]));
    const erro = await new Promise<Error>((resolve) => {
      lookup('metadata.interno', {}, (err) => resolve(err as Error));
    });
    expect(erro).toBeInstanceOf(CollectorError);
    expect((erro as CollectorError).code).toBe('bloqueado');
    expect(erro.message).toBe(MENSAGEM_PUBLICA);
  });

  it('propaga falha de resolução como CollectorError rede', async () => {
    const lookup = createGuardedLookup((_h, cb) => cb(new Error('ENOTFOUND'), []));
    const erro = await new Promise<Error>((resolve) => {
      lookup('nao-existe.invalid', {}, (err) => resolve(err as Error));
    });
    expect((erro as CollectorError).code).toBe('rede');
  });

  it('bloqueia literal IPv6 entre colchetes classificando o endereço de dentro', async () => {
    const vistos: string[] = [];
    const lookup = createGuardedLookup((hostname, cb) => {
      vistos.push(hostname);
      cb(null, [{ address: hostname, family: 6 }]);
    });
    const erro = await new Promise<Error>((resolve) => {
      lookup('[::1]', {}, (err) => resolve(err as Error));
    });
    expect(vistos).toEqual(['::1']);
    expect(erro).toBeInstanceOf(CollectorError);
    expect((erro as CollectorError).code).toBe('bloqueado');
  });

  // Sem este teste, uma implementação que remove os colchetes e recusa *todo*
  // literal IPv6 — inclusive público — passa em toda a suíte. O bloqueio tem de
  // vir da classificação do endereço, não do formato em que ele foi escrito.
  it('aceita literal IPv6 público entre colchetes', async () => {
    const lookup = createGuardedLookup((hostname, cb) =>
      cb(null, [{ address: hostname, family: 6 }]),
    );
    const resultado = await new Promise<string>((resolve, reject) => {
      lookup('[2001:4860:4860::8888]', {}, (err, address) =>
        err ? reject(err) : resolve(String(address)),
      );
    });
    expect(resultado).toBe('2001:4860:4860::8888');
  });

  it('bloqueia quando a resolução não devolve endereço nenhum', async () => {
    const lookup = createGuardedLookup(resolverFalso([]));
    const erro = await new Promise<Error>((resolve) => {
      lookup('sem-registro.exemplo.com', {}, (err) => resolve(err as Error));
    });
    expect(erro).toBeInstanceOf(CollectorError);
    expect((erro as CollectorError).code).toBe('bloqueado');
  });

  // O resolver default (dns.lookup) é o que roda em produção e não era exercido
  // por nenhum teste — todos injetavam resolver falso. 'localhost' resolve pelo
  // arquivo de hosts, sem rede, e cai em faixa interna nas duas famílias.
  it('usa dns.lookup quando nenhum resolver é injetado', async () => {
    const lookup = createGuardedLookup();
    const erro = await new Promise<Error>((resolve) => {
      lookup('localhost', {}, (err) => resolve(err as Error));
    });
    expect(erro).toBeInstanceOf(CollectorError);
    expect((erro as CollectorError).code).toBe('bloqueado');
  });
});
