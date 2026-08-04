import { describe, expect, it } from 'vitest';
import { classifyIp, isPublicIp } from '../../src/net/ip-classifier.js';

describe('classifyIp', () => {
  it('aceita endereços públicos', () => {
    expect(classifyIp('8.8.8.8')).toBe('publico');
    expect(classifyIp('2001:4860:4860::8888')).toBe('publico');
  });

  it.each([
    ['ipv4 público', '8.8.8.8'],
    ['ipv6 público', '2001:4860:4860::8888'],
    ['ipv4 público mapeado em ipv6', '::ffff:8.8.8.8'],
  ])('isPublicIp devolve true para %s', (_nome, ip) => {
    expect(isPublicIp(ip)).toBe(true);
  });

  it.each([
    ['loopback v4', '127.0.0.1'],
    ['loopback v6', '::1'],
    ['privado 10/8', '10.0.0.1'],
    ['privado 172.16/12', '172.16.0.1'],
    ['privado 192.168/16', '192.168.1.1'],
    ['metadados de nuvem', '169.254.169.254'],
    ['link-local v6', 'fe80::1'],
    ['unique local v6', 'fc00::1'],
    ['CGNAT', '100.64.0.1'],
    ['multicast', '224.0.0.1'],
    ['broadcast', '255.255.255.255'],
    ['não especificado', '0.0.0.0'],
    ['ipv4 mapeado em ipv6', '::ffff:127.0.0.1'],
    ['ipv4 mapeado privado', '::ffff:10.0.0.1'],
  ])('bloqueia %s', (_nome, ip) => {
    expect(classifyIp(ip)).toBe('bloqueado');
    expect(isPublicIp(ip)).toBe(false);
  });

  it('marca entrada inválida como invalido', () => {
    expect(classifyIp('não-é-ip')).toBe('invalido');
    expect(classifyIp('')).toBe('invalido');
  });

  it.each(['010.0.0.1', '0177.0.0.1', '2130706433', '127.1', '0x7f.0.0.1'])(
    'recusa notação IPv4 não canônica: %s',
    (ip) => {
      expect(classifyIp(ip)).toBe('invalido');
      expect(isPublicIp(ip)).toBe(false);
    },
  );

  it('aceita ipv4 público mapeado em ipv6', () => {
    expect(classifyIp('::ffff:8.8.8.8')).toBe('publico');
  });
});
