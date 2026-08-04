import dns from 'node:dns';
import type { LookupFunction } from 'node:net';
import { isPublicIp } from './ip-classifier.js';
import { CollectorError } from './errors.js';

export type DnsResolver = (
  hostname: string,
  cb: (err: NodeJS.ErrnoException | null, addrs: Array<{ address: string; family: number }>) => void,
) => void;

const resolverPadrao: DnsResolver = (hostname, cb) => {
  dns.lookup(hostname, { all: true }, (err, addrs) => cb(err, addrs ?? []));
};

/**
 * Literal IPv6 chega de `new URL()` com colchetes — `new URL('http://[::1]/x').hostname`
 * é `'[::1]'`. Sem isto o bloqueio até acontece, mas por acidente: `ipaddr.isValid`
 * rejeita os colchetes e o endereço vira 'invalido'. Removemos de propósito para que
 * o endereço de dentro seja classificado e o bloqueio seja uma decisão.
 */
function semColchetes(hostname: string): string {
  return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
}

/**
 * Lookup que só devolve endereço público. Usado como `lookup` do http.request,
 * o que garante que a conexão é aberta no IP validado — e não em um IP
 * resolvido de novo depois da checagem (DNS rebinding).
 */
export function createGuardedLookup(resolver: DnsResolver = resolverPadrao): LookupFunction {
  return ((hostname, _options, callback) => {
    const alvo = semColchetes(hostname);
    resolver(alvo, (err, addrs) => {
      if (err) {
        callback(new CollectorError('rede', `falha de DNS para ${alvo}: ${err.message}`), '', 4);
        return;
      }
      const permitido = addrs.find((a) => isPublicIp(a.address));
      if (!permitido) {
        const vistos = addrs.map((a) => a.address).join(', ') || 'nenhum';
        callback(
          new CollectorError('bloqueado', `nenhum IP público para ${alvo}; vistos: ${vistos}`),
          '',
          4,
        );
        return;
      }
      callback(null, permitido.address, permitido.family);
    });
  }) as LookupFunction;
}
