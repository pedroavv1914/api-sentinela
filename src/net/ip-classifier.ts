import ipaddr from 'ipaddr.js';

export type IpClass = 'publico' | 'bloqueado' | 'invalido';

/**
 * Única fonte de verdade sobre "este endereço pode ser acessado".
 * Só 'unicast' é permitido — qualquer outra faixa da classificação do ipaddr.js
 * (privada, loopback, link-local, CGNAT, multicast, reservada) é bloqueada.
 */
export function classifyIp(ip: string): IpClass {
  if (!ipaddr.isValid(ip)) return 'invalido';

  // IPv4 só é aceito em notação decimal de quatro partes. Octal, hexadecimal e
  // inteiro longo são lidos de forma diferente por cada parser — vetor clássico
  // de diferencial em SSRF. Fail-closed.
  if (ipaddr.IPv4.isValid(ip) && !ipaddr.IPv4.isValidFourPartDecimal(ip)) {
    return 'invalido';
  }

  const addr = ipaddr.parse(ip);

  if (addr.kind() === 'ipv6') {
    const v6 = addr as ipaddr.IPv6;
    if (v6.isIPv4MappedAddress()) {
      return classifyIp(v6.toIPv4Address().toString());
    }
  }

  return addr.range() === 'unicast' ? 'publico' : 'bloqueado';
}

export function isPublicIp(ip: string): boolean {
  return classifyIp(ip) === 'publico';
}
