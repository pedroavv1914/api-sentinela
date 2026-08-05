import { describe, expect, it } from 'vitest';
import { montarUrlDoEndpoint } from '../../src/db/types.js';

describe('montarUrlDoEndpoint', () => {
  it('junta base, caminho e query', () => {
    const url = montarUrlDoEndpoint(
      { base_url: 'https://api.exemplo.com' } as never,
      { caminho: '/v1/pedidos', query: { limite: '10' } } as never,
    );
    expect(url).toBe('https://api.exemplo.com/v1/pedidos?limite=10');
  });

  it('evita barra duplicada', () => {
    const url = montarUrlDoEndpoint(
      { base_url: 'https://api.exemplo.com/' } as never,
      { caminho: '/v1/x', query: {} } as never,
    );
    expect(url).toBe('https://api.exemplo.com/v1/x');
  });
});
