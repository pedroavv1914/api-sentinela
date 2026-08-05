import { describe, expect, it } from 'vitest';
import { normalizeShape, shapeHash, parseBodySeguro } from '../../src/normalize/shape.js';

const pedido = {
  id: '9f3c1e5a-1b2c-4d3e-8f90-abcdef123456',
  total: 149.9,
  criado_em: '2026-08-04T10:00:00Z',
  cliente: { email: 'a@b.com' },
  itens: [{ sku: 'X1' }, { sku: 'X2' }],
};

describe('normalizeShape', () => {
  it('achata caminhos com tipo e formato', () => {
    const s = normalizeShape(pedido);
    expect(s['id']).toEqual({ tipo: 'string', formato: 'uuid' });
    expect(s['total']).toEqual({ tipo: 'number' });
    expect(s['criado_em']).toEqual({ tipo: 'string', formato: 'iso8601' });
    expect(s['cliente.email']).toEqual({ tipo: 'string', formato: 'email' });
  });

  it('registra array com cardinalidade e mescla elementos', () => {
    const s = normalizeShape(pedido);
    expect(s['itens[]']).toEqual({ tipo: 'array', cardinalidade: 2 });
    expect(s['itens[].sku']).toEqual({ tipo: 'string' });
  });

  it('não guarda nenhum valor', () => {
    const serializado = JSON.stringify(normalizeShape(pedido));
    expect(serializado).not.toContain('a@b.com');
    expect(serializado).not.toContain('X1');
    expect(serializado).not.toContain('149.9');
  });

  it('marca tipo mixed quando elementos do array divergem', () => {
    const s = normalizeShape({ itens: [{ sku: 'A' }, { sku: 7 }] });
    expect(s['itens[].sku']).toEqual({ tipo: 'mixed' });
  });

  it('trata null e array vazio', () => {
    const s = normalizeShape({ cupom: null, tags: [] });
    expect(s['cupom']).toEqual({ tipo: 'null' });
    expect(s['tags[]']).toEqual({ tipo: 'array', cardinalidade: 0 });
  });
});

describe('shapeHash', () => {
  it('é igual para mesma estrutura com valores diferentes', () => {
    const a = normalizeShape({ id: '9f3c1e5a-1b2c-4d3e-8f90-abcdef123456', n: 1 });
    const b = normalizeShape({ id: '11111111-2222-4333-8444-555555555555', n: 2 });
    expect(shapeHash(a)).toBe(shapeHash(b));
  });

  it('ignora ordem das chaves', () => {
    expect(shapeHash(normalizeShape({ a: 1, b: 'x' }))).toBe(
      shapeHash(normalizeShape({ b: 'x', a: 1 })),
    );
  });

  it('muda quando um campo some', () => {
    const antes = normalizeShape({ a: 1, b: 'x' });
    const depois = normalizeShape({ a: 1 });
    expect(shapeHash(antes)).not.toBe(shapeHash(depois));
  });

  it('muda quando o formato muda', () => {
    const antes = normalizeShape({ d: '2026-08-04T10:00:00Z' });
    const depois = normalizeShape({ d: 1_754_308_800_000 });
    expect(shapeHash(antes)).not.toBe(shapeHash(depois));
  });
});

describe('parseBodySeguro', () => {
  it('devolve undefined para corpo não-JSON', () => {
    expect(parseBodySeguro('<html></html>')).toBeUndefined();
    expect(parseBodySeguro(null)).toBeUndefined();
  });
});
