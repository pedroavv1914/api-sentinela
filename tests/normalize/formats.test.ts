import { describe, expect, it } from 'vitest';
import { detectFormat } from '../../src/normalize/formats.js';

describe('detectFormat', () => {
  it('reconhece uuid', () => {
    expect(detectFormat('9f3c1e5a-1b2c-4d3e-8f90-abcdef123456')).toBe('uuid');
  });

  it('reconhece iso8601', () => {
    expect(detectFormat('2026-08-04T10:00:00Z')).toBe('iso8601');
    expect(detectFormat('2026-08-04T10:00:00.123-03:00')).toBe('iso8601');
  });

  it('reconhece email e url', () => {
    expect(detectFormat('pedro@aithos.com.br')).toBe('email');
    expect(detectFormat('https://exemplo.com/a')).toBe('url');
  });

  it('distingue epoch em segundos de milissegundos', () => {
    expect(detectFormat(1_754_308_800)).toBe('epoch_s');
    expect(detectFormat(1_754_308_800_000)).toBe('epoch_ms');
  });

  it('não confunde valor monetário com epoch', () => {
    expect(detectFormat(149.9)).toBeUndefined();
    expect(detectFormat(42)).toBeUndefined();
  });

  it('reconhece número em string', () => {
    expect(detectFormat('149.90')).toBe('numerico_string');
  });

  it('devolve undefined para texto comum', () => {
    expect(detectFormat('pedido confirmado')).toBeUndefined();
  });
});
